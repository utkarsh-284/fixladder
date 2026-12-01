"""Adapters — turn each scanner's own output into Findings.

This is where "every scanner speaks one language" actually happens. Each adapter is the
ONE place that knows a scanner's private shape; nothing downstream may look at raw
scanner output again.

That constraint comes from two rules we already committed to:

- Tool handlers translate raw output into plain findings, so a model never has to parse
  a scanner's dialect (docs/HARNESS-PRACTICES.md 17).
- Workers pass finding ids and paths, never raw contents (AGENTS.md convention 7).

Adapters never invent severity, reachability or a fix. They translate what the scanner
said, and leave everything it did not say as None.
"""

from __future__ import annotations

from collections.abc import Iterator
from typing import Any

from fixladder.finding import Finding, Provenance

# Bumped when an adapter changes what it emits for the same input. Part of provenance, so
# a verdict can be traced to the translation that produced it.
ADAPTER_VERSION = "1"


# The scanner names passed below ("security_pipeline.build_actions", ".stage_secrets",
# ".stage_live") are IDENTIFIERS, not import paths. The module moved into the package
# (fixladder/security_pipeline.py) in v0.1, and the names were kept exactly as they were on
# purpose: they are recorded in the ledger, so changing them would make the same producer
# look like a different one in old and new history. Do not "correct" them to match the path.


def _pipeline_provenance(scanner: str, epss_snapshot: str | None = None) -> Provenance:
    return Provenance(
        scanner=scanner,
        scanner_version=ADAPTER_VERSION,
        epss_snapshot=epss_snapshot,
    )


# ── dependencies (OSV, via build_actions) ────────────────────────────────────


def from_dependency_action(
    action: dict[str, Any],
    *,
    asset_id: str,
    manifest: str = "unknown",
    epss_snapshot: str | None = None,
) -> Finding:
    """One ranked upgrade action from build_actions becomes one Finding.

    The action is already grouped - build_actions collapsed every advisory against one
    package+version into a single decision. That grouping IS the unit of work, so it is
    the unit of finding too. Individual CVE ids are kept in `detail`.

    rule_id is the package coordinate rather than a CVE, because the action's identity is
    "this package at this version needs upgrading" - which survives a new advisory
    landing against the same package tomorrow.
    """
    package = action["package"]
    version = action["version"]
    ecosystem = action.get("ecosystem", "unknown")

    cves = list(action.get("cves") or [])
    in_kev = list(action.get("in_kev") or [])
    epss = action.get("max_epss")

    return Finding(
        source="osv",
        rule_id=f"dependency/{ecosystem}/{package}",
        asset_id=asset_id,
        location={
            "kind": "package",
            "manifest": manifest,
            "package": package,
            "version": version,
        },
        provenance=_pipeline_provenance("security_pipeline.build_actions", epss_snapshot),
        severity=_severity_from_rank(action.get("rank")),
        epss=float(epss) if epss is not None else None,
        kev=bool(in_kev),
        reachable=None,  # nothing here proves the vulnerable path is called
        detail={
            "ecosystem": ecosystem,
            "cves": cves,
            "n_cves": action.get("n_cves", len(cves)),
            "in_kev": in_kev,
            "advisories": action.get("advisories"),
            "upgrade_to": action.get("upgrade_to"),
            "context": action.get("context", ""),
            "rank": action.get("rank"),
            "why": action.get("why", ""),
            "amplifiers": list(action.get("amplifiers") or []),
            "dev_only": bool(action.get("dev_only", False)),
        },
    )


def _severity_from_rank(rank: int | None) -> str:
    """Map the prioritisation engine's rank onto the shared severity vocabulary.

    The rank ladder is the measured, backtested judgement; severity is only a label for
    consumers that expect one. Rank stays in `detail` because it carries more meaning.
    """
    return {
        0: "critical",  # confirmed exploited in the wild
        1: "high",  # auth/crypto, attacker-facing, or high EPSS
        2: "medium",  # many advisories on one component
        3: "low",  # routine hygiene
        4: "low",  # build tooling only
    }.get(rank, "unknown")


# ── secrets ──────────────────────────────────────────────────────────────────


def from_secret_hit(hit: dict[str, Any], *, asset_id: str) -> Finding:
    """A possible credential in a tracked file.

    The scanner reports type and location only, never the value - and that property must
    survive translation. Nothing in the emitted Finding carries the matched text.
    """
    secret_type = hit["type"]
    return Finding(
        source="secrets",
        rule_id=f"secret/{secret_type}",
        asset_id=asset_id,
        location={"kind": "file", "file": hit["file"], "line": hit["line"]},
        provenance=_pipeline_provenance("security_pipeline.stage_secrets"),
        severity="high",  # a live credential in source is not a hygiene issue
        reachable=None,
        detail={"secret_type": secret_type},
    )


# ── live site checks ─────────────────────────────────────────────────────────


def from_missing_header(missing: dict[str, Any], *, asset_id: str, url: str) -> Finding:
    """A security header the live site does not send.

    Deliberately `severity="low"`: a missing header is not itself a vulnerability, it is
    a missing mitigation. build_actions already uses these as amplifiers on real findings,
    which is the honest way to use them.
    """
    header = missing["header"]
    return Finding(
        source="live",
        rule_id=f"header-missing/{header}",
        asset_id=asset_id,
        location={"kind": "endpoint", "url": url, "item": header},
        provenance=_pipeline_provenance("security_pipeline.stage_live"),
        severity="low",
        reachable=True,  # observed on the live site, so it is by definition reachable
        detail={"label": missing.get("label", ""), "why": missing.get("why", "")},
    )


# ── whole-pipeline translation ───────────────────────────────────────────────


def findings_from_pipeline(
    pipeline_json: dict[str, Any],
    *,
    asset_id: str,
    epss_snapshot: str | None = None,
) -> list[Finding]:
    """Translate one whole `security_pipeline.py --json-out` result into Findings.

    Accepts a partial result: a pipeline run without live checks, or without secrets,
    simply yields fewer findings. It never invents a section that is not there.
    """
    return list(_iter_pipeline(pipeline_json, asset_id, epss_snapshot))


def _iter_pipeline(
    doc: dict[str, Any], asset_id: str, epss_snapshot: str | None
) -> Iterator[Finding]:
    manifest = _primary_manifest(doc)

    for action in doc.get("actions") or []:
        yield from_dependency_action(
            action, asset_id=asset_id, manifest=manifest, epss_snapshot=epss_snapshot
        )

    secrets = doc.get("secrets") or {}
    for hit in secrets.get("secret_hits") or []:
        yield from_secret_hit(hit, asset_id=asset_id)

    live = doc.get("live") or {}
    url = live.get("url") or live.get("final_url")
    if url:
        for missing in live.get("headers_missing") or []:
            yield from_missing_header(missing, asset_id=asset_id, url=url)


def _primary_manifest(doc: dict[str, Any]) -> str:
    """Which manifest to attribute dependency findings to.

    A project can have several. We record the one declaring the most packages and keep it
    stable, because manifest is identity-bearing: flipping it would change every
    dependency finding_id in the estate.
    """
    deps = doc.get("deps") or doc.get("dependencies") or {}
    sources = deps.get("sources") or []
    if not sources:
        return "unknown"
    best = max(sources, key=lambda s: (s.get("packages") or 0, s.get("file") or ""))
    return best.get("file") or "unknown"
