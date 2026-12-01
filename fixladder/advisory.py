"""Advisories, and whether one touches us. Deterministic. No AI anywhere.

Phase 8 of IMPLEMENTATION-PLAN.md - the phase the plan calls the product:

    NEW ADVISORY (OSV / KEV / vendor / NVD)
       |
       +-- deterministic match against asset inventory + manifests
       |      no match => log one line and stop. Cost: near zero
       ...

This module is the matching half. `fixladder/wake.py` is the loop around it.

## The rule that shapes this module

    A version we cannot compare is NOT a version we are safe from.

Every other scanner in this repo fails closed when it cannot check something, and this is
the same instinct one level up. If an advisory names a package we ship and we cannot
decide whether our version is in range - an ecosystem we do not know how to order, a
version string that does not parse - the honest answer is **we might be affected**, and
the match is emitted with `reachable=None` and a note saying why.

The alternative is the expensive direction. A missed advisory is a live vulnerability we
told the client we had checked; a spurious one costs somebody five minutes.

## Why matching is deterministic and always will be

The whole product promise is that nothing false reaches a report. "Does CVE-xxxx affect
us?" is a question about strings and version numbers, and a rule answers it exactly.
A model asked the same question would answer plausibly, which is worse than useless here:
it would be right most of the time, and we would have no way to tell which times.

The model's turn comes after the match, and only to DISMISS - see the Judge in
IMPLEMENTATION-PLAN.md 4.1.

## What a "range" means in OSV

OSV expresses affected versions as a list of events in ascending order:

    [{"introduced": "0"}, {"fixed": "0.0.18"}]

which reads as "everything from 0 up to but not including 0.0.18". `last_affected` is the
inclusive variant. A range with no `fixed` or `last_affected` means the flaw is still
open, so everything from `introduced` onwards is affected.

Advisories also often carry an explicit `versions` list. When our version is in it, that
is the strongest possible signal and we use it without touching version ordering at all.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

ADVISORY_VERSION = "1"

# Ecosystems whose version strings we know how to order. Anything else still MATCHES on
# the package name; it just cannot be narrowed by version, and says so.
#
# PyPI is here because `packaging` is already a core dependency and implements PEP 440
# properly. npm/semver ordering is a different grammar with its own prerelease rules, and
# guessing at it would produce exactly the confident-but-wrong answer this module exists
# to avoid. Adding an ecosystem means adding a comparator, not relaxing a check.
ORDERABLE_ECOSYSTEMS = frozenset({"PyPI"})


class AdvisoryFeedUnavailable(RuntimeError):
    """The feed could not be read. This is NOT "there are no new advisories".

    The plan's first gate: "Halt loudly. Never assume 'no news'." A feed that is down and
    a feed that is quiet look identical to a caller that does not separate them, and the
    quiet one is the answer everybody wants to hear.
    """


@dataclass(frozen=True)
class AffectedPackage:
    """One package an advisory names, and the versions it applies to."""

    ecosystem: str
    name: str
    # (introduced, fixed, last_affected) - any may be None.
    ranges: tuple[tuple[str | None, str | None, str | None], ...] = ()
    versions: tuple[str, ...] = ()

    def normalised_name(self) -> str:
        return normalise_package(self.name, self.ecosystem)


@dataclass(frozen=True)
class Advisory:
    """One advisory, in the shape we care about, whatever feed it came from."""

    advisory_id: str
    source: str = "osv"
    aliases: tuple[str, ...] = ()
    summary: str = ""
    published: str = ""
    severity: str = "unknown"
    affected: tuple[AffectedPackage, ...] = ()
    references: tuple[str, ...] = ()

    def all_ids(self) -> tuple[str, ...]:
        """Every identifier this advisory answers to, for de-duplication across feeds."""
        return (self.advisory_id, *self.aliases)

    def canonical_id(self) -> str:
        """One id for one flaw, stable across feeds. The CVE when there is one.

        OSV routinely returns the SAME vulnerability twice - once as GHSA-..., once as
        PYSEC-... - both carrying the same CVE. Measured on a real query for one package:
        16 records, 8 actual flaws. Keying a finding on the record id would put the same
        vulnerability in front of a client twice under two names and double-count the
        exposure window, which is the headline metric in IMPLEMENTATION-PLAN.md 2.

        CVE is the cross-ecosystem identifier every feed agrees on, so it wins when
        present. Sorted, so two records listing several CVEs still agree with each other.
        """
        cves = sorted(i for i in self.all_ids() if i.upper().startswith("CVE-"))
        return cves[0] if cves else self.advisory_id

    def to_dict(self) -> dict[str, Any]:
        return {
            "advisory_id": self.advisory_id,
            "canonical_id": self.canonical_id(),
            "source": self.source,
            "aliases": list(self.aliases),
            "summary": self.summary,
            "published": self.published,
            "severity": self.severity,
            "packages": [f"{a.ecosystem}:{a.name}" for a in self.affected],
        }


@dataclass(frozen=True)
class InventoryItem:
    """One thing we actually ship, as the advisory would name it."""

    ecosystem: str
    name: str
    version: str
    asset_id: str
    manifest: str = ""
    dev_only: bool = False

    def normalised_name(self) -> str:
        return normalise_package(self.name, self.ecosystem)


@dataclass(frozen=True)
class Match:
    """This advisory touches this thing we ship.

    `certain` is False when the package name matched but the version could not be
    compared. The match still stands - see the module docstring - but it is flagged so a
    human and the report can tell a proven hit from an unnarrowed one.
    """

    advisory: Advisory
    item: InventoryItem
    affected: AffectedPackage
    certain: bool
    reason: str
    fixed_in: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "advisory_id": self.advisory.advisory_id,
            "package": self.item.name,
            "ecosystem": self.item.ecosystem,
            "version": self.item.version,
            "asset_id": self.item.asset_id,
            "manifest": self.item.manifest,
            "certain": self.certain,
            "reason": self.reason,
            "fixed_in": self.fixed_in,
        }


# ── names ────────────────────────────────────────────────────────────────────


def normalise_package(name: str, ecosystem: str) -> str:
    """One spelling for one package, so a match is not lost to punctuation.

    PyPI treats runs of `-`, `_` and `.` as equivalent and is case-insensitive (PEP 503),
    so `Python-Multipart` and `python_multipart` are the same project. Getting this wrong
    means silently missing advisories for perhaps a tenth of real dependencies.
    """
    cleaned = (name or "").strip()
    if ecosystem == "PyPI":
        out = []
        previous_separator = False
        for char in cleaned.lower():
            if char in "-_.":
                if not previous_separator:
                    out.append("-")
                previous_separator = True
            else:
                out.append(char)
                previous_separator = False
        return "".join(out)
    return cleaned.lower()


# ── versions ─────────────────────────────────────────────────────────────────


def parse_version(raw: str, ecosystem: str):
    """A comparable version, or None when we do not know how to order this one."""
    if ecosystem not in ORDERABLE_ECOSYSTEMS:
        return None
    try:
        from packaging.version import InvalidVersion, Version
    except ImportError:  # pragma: no cover - packaging is a core dependency
        return None
    try:
        return Version(str(raw))
    except (InvalidVersion, TypeError):
        return None


def version_in_range(
    version: str,
    introduced: str | None,
    fixed: str | None,
    last_affected: str | None,
    ecosystem: str,
) -> bool | None:
    """Is `version` inside this range? True, False, or None for "cannot tell".

    None is a real answer here and never collapses into False. See the module docstring.
    """
    ours = parse_version(version, ecosystem)
    if ours is None:
        return None

    if introduced not in (None, "", "0"):
        low = parse_version(introduced, ecosystem)
        if low is None:
            return None
        if ours < low:
            return False

    if fixed not in (None, ""):
        high = parse_version(fixed, ecosystem)
        if high is None:
            return None
        return ours < high

    if last_affected not in (None, ""):
        high = parse_version(last_affected, ecosystem)
        if high is None:
            return None
        return ours <= high

    # Introduced with no upper bound: still open, so everything after it is affected.
    return True


def is_affected(
    item: InventoryItem, affected: AffectedPackage
) -> tuple[bool | None, str, str | None]:
    """(affected?, why, fixed_in). The whole version decision, in one place."""
    # An explicit version list is the strongest signal there is and needs no ordering.
    if affected.versions and item.version in affected.versions:
        return True, f"{item.version} is named in the advisory's version list", _first_fix(affected)

    if not affected.ranges:
        if affected.versions:
            return (
                False,
                f"{item.version} is not in the advisory's list of {len(affected.versions)} "
                "affected versions",
                None,
            )
        return None, "the advisory names the package but gives no version information", None

    unknown = False
    for introduced, fixed, last_affected in affected.ranges:
        verdict = version_in_range(item.version, introduced, fixed, last_affected, item.ecosystem)
        if verdict is True:
            window = f"{introduced or '0'} to {fixed or last_affected or 'unfixed'}"
            return (
                True,
                f"{item.version} falls in the affected range {window}",
                _first_fix(affected),
            )
        if verdict is None:
            unknown = True

    if unknown:
        return (
            None,
            f"cannot order versions for ecosystem {item.ecosystem!r}, so {item.version} "
            "could not be ruled out",
            _first_fix(affected),
        )
    return False, f"{item.version} is outside every affected range", _first_fix(affected)


def _first_fix(affected: AffectedPackage) -> str | None:
    fixes = [fixed for _intro, fixed, _last in affected.ranges if fixed]
    return fixes[0] if fixes else None


# ── matching ─────────────────────────────────────────────────────────────────


def match_advisory(advisory: Advisory, inventory: list[InventoryItem]) -> list[Match]:
    """Every way this advisory touches what we ship. Empty list means it does not.

    Deliberately returns matches rather than a boolean: one advisory can hit the same
    package in three services, and each is a separate finding with its own asset.
    """
    matches: list[Match] = []
    for affected in advisory.affected:
        wanted = affected.normalised_name()
        for item in inventory:
            if item.ecosystem != affected.ecosystem or item.normalised_name() != wanted:
                continue
            verdict, reason, fixed_in = is_affected(item, affected)
            if verdict is False:
                continue
            matches.append(
                Match(
                    advisory=advisory,
                    item=item,
                    affected=affected,
                    certain=verdict is True,
                    reason=reason,
                    fixed_in=fixed_in,
                )
            )
    return sorted(matches, key=lambda m: (m.item.asset_id, m.item.name, m.item.version))


# ── reading feeds ────────────────────────────────────────────────────────────


def parse_osv(doc: dict[str, Any]) -> Advisory:
    """One OSV record into our shape. The only place that knows OSV's layout."""
    if not isinstance(doc, dict) or not doc.get("id"):
        raise AdvisoryFeedUnavailable(f"not an OSV advisory: {str(doc)[:120]}")

    affected: list[AffectedPackage] = []
    for entry in doc.get("affected") or []:
        package = entry.get("package") or {}
        name = package.get("name")
        ecosystem = package.get("ecosystem")
        if not name or not ecosystem:
            continue
        ranges: list[tuple[str | None, str | None, str | None]] = []
        for block in entry.get("ranges") or []:
            introduced = fixed = last_affected = None
            for event in block.get("events") or []:
                if "introduced" in event:
                    # A new `introduced` opens a new window; close the previous one.
                    if introduced is not None or fixed or last_affected:
                        ranges.append((introduced, fixed, last_affected))
                        fixed = last_affected = None
                    introduced = event["introduced"]
                if "fixed" in event:
                    fixed = event["fixed"]
                if "last_affected" in event:
                    last_affected = event["last_affected"]
            ranges.append((introduced, fixed, last_affected))
        affected.append(
            AffectedPackage(
                ecosystem=str(ecosystem),
                name=str(name),
                ranges=tuple(ranges),
                versions=tuple(str(v) for v in (entry.get("versions") or [])),
            )
        )

    return Advisory(
        advisory_id=str(doc["id"]),
        source="osv",
        aliases=tuple(str(a) for a in (doc.get("aliases") or [])),
        summary=" ".join(str(doc.get("summary") or "").split())[:300],
        published=str(doc.get("published") or ""),
        severity=_osv_severity(doc),
        affected=tuple(affected),
        references=tuple(str(r.get("url")) for r in (doc.get("references") or []) if r.get("url")),
    )


def _osv_severity(doc: dict[str, Any]) -> str:
    """OSV puts a human label in database_specific, and a CVSS vector in severity."""
    specific = doc.get("database_specific") or {}
    label = str(specific.get("severity") or "").lower()
    if label in {"critical", "high", "medium", "moderate", "low"}:
        return "medium" if label == "moderate" else label
    return "unknown"


def load_advisories(path: Path | str) -> list[Advisory]:
    """Read a stored feed: one OSV record, a list of them, or JSON Lines.

    Raises AdvisoryFeedUnavailable rather than returning [] for anything it cannot read,
    because an empty feed and an unreadable one must never look alike.
    """
    target = Path(path)
    if not target.exists():
        raise AdvisoryFeedUnavailable(f"no advisory feed at {target}")
    try:
        text = target.read_text(encoding="utf-8")
    except OSError as exc:
        raise AdvisoryFeedUnavailable(f"could not read {target}: {exc}") from exc

    try:
        doc = json.loads(text)
    except json.JSONDecodeError:
        records = []
        for number, line in enumerate(text.splitlines(), 1):
            if not line.strip():
                continue
            try:
                records.append(json.loads(line))
            except json.JSONDecodeError as exc:
                raise AdvisoryFeedUnavailable(f"{target} line {number} is not JSON: {exc}") from exc
        if not records:
            raise AdvisoryFeedUnavailable(f"{target} contained no advisories") from None
        return [parse_osv(r) for r in records]

    if isinstance(doc, dict) and "vulns" in doc:
        doc = doc["vulns"]
    if isinstance(doc, dict):
        doc = [doc]
    if not isinstance(doc, list):
        raise AdvisoryFeedUnavailable(f"{target} is not an advisory or a list of them")
    return [parse_osv(r) for r in doc]


# ── inventory ────────────────────────────────────────────────────────────────


def inventory_from_pipeline(doc: dict[str, Any], *, asset_id: str) -> list[InventoryItem]:
    """Build an inventory from a stored `security_pipeline.py` run.

    That file is a real frozen snapshot of what a project shipped on a given day, which
    is exactly what the Phase 8 eval needs and what a client would hand us.

    The pipeline records one row per package-advisory pair, so the same package appears
    many times; we want the distinct things shipped, which is what gets de-duplicated
    below. A plain list of packages is accepted too, so a caller can hand us an inventory
    that never went through the pipeline.
    """
    items: list[InventoryItem] = []
    seen: set[tuple[str, str, str]] = set()
    deps = doc.get("deps")
    if isinstance(deps, dict):
        deps = deps.get("findings") or deps.get("packages") or []
    for entry in deps or []:
        if not isinstance(entry, dict):
            continue
        name = entry.get("package") or entry.get("name")
        version = entry.get("version")
        ecosystem = entry.get("ecosystem") or "PyPI"
        if not name or not version:
            continue
        key = (str(ecosystem), str(name), str(version))
        if key in seen:
            continue
        seen.add(key)
        items.append(
            InventoryItem(
                ecosystem=str(ecosystem),
                name=str(name),
                version=str(version),
                asset_id=asset_id,
                manifest=str(entry.get("manifest") or ""),
                dev_only=bool(entry.get("dev_only", False)),
            )
        )
    return sorted(items, key=lambda i: (i.ecosystem, i.name, i.version))


__all__ = [
    "ADVISORY_VERSION",
    "ORDERABLE_ECOSYSTEMS",
    "Advisory",
    "AdvisoryFeedUnavailable",
    "AffectedPackage",
    "InventoryItem",
    "Match",
    "inventory_from_pipeline",
    "is_affected",
    "load_advisories",
    "match_advisory",
    "normalise_package",
    "parse_osv",
    "parse_version",
    "version_in_range",
]
