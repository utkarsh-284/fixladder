"""SARIF 2.1.0 output, so findings show up in GitHub's Security tab.

One translation, from the shared `Finding` schema, for every scanner. Nothing here decides
what is a finding; it only changes the format of what deterministic code already found.

## Where each finding points

GitHub only shows a result that points at a file in the repository:

  - source and secrets findings: the file and line the scanner reported;
  - dependency findings: the manifest that pins the package, at the line that names it.
    A Python package is looked for in `requirements*.txt`, an npm one in `package-lock.json`.
    If the line cannot be found, the result points at the manifest's first line rather
    than being dropped;
  - live-site findings (missing headers) are about a URL, not a file. They are left out of
    SARIF and stay in report.md and scan.json, and `to_sarif` says how many it left out.

## Levels and severity

SARIF `level` comes from the finding's severity, which for dependencies is derived from the
backtested rank. `security-severity` is the number GitHub sorts alerts by.

## Identity across runs

Each result carries the finding's stable id as a partial fingerprint, so GitHub tracks one
alert across scans instead of opening a new one each time.
"""

from __future__ import annotations

from collections.abc import Iterable
from pathlib import Path
from typing import Any

from fixladder.finding import Finding
from fixladder.plainly import plain_for

SARIF_VERSION = "2.1.0"
SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"

LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note"}
SECURITY_SEVERITY = {"critical": "9.5", "high": "8.0", "medium": "5.5", "low": "3.0"}


def _manifest_for(finding: Finding, sources: list[dict[str, Any]]) -> str | None:
    """The manifest that pins this package, chosen by ecosystem, not by size."""
    ecosystem = str(finding.detail.get("ecosystem", ""))
    files = [str(s.get("file", "")).replace("\\", "/") for s in sources]
    if ecosystem == "npm":
        wanted = [f for f in files if Path(f).name == "package-lock.json"]
    else:
        wanted = [f for f in files if Path(f).name.startswith("requirements")]
    return sorted(wanted)[0] if wanted else None


def _line_naming(root: Path, manifest: str, package: str, ecosystem: str) -> int:
    """The first line of the manifest that names the package, or 1."""
    try:
        lines = (root / manifest).read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return 1
    if ecosystem == "npm":
        needle = f'"node_modules/{package}"'
        for number, line in enumerate(lines, 1):
            if needle in line:
                return number
        return 1
    wanted = package.lower().replace("_", "-")
    for number, line in enumerate(lines, 1):
        name = line.split("#")[0].split("==")[0].split("[")[0].strip().lower().replace("_", "-")
        if name == wanted:
            return number
    return 1


def _location(
    finding: Finding, root: Path, sources: list[dict[str, Any]], prefix: str
) -> dict | None:
    loc = finding.location
    if loc.get("kind") == "file":
        uri, line = str(loc["file"]).replace("\\", "/"), int(loc.get("line") or 1)
    elif loc.get("kind") == "package":
        manifest = _manifest_for(finding, sources)
        if manifest is None:
            return None
        ecosystem = str(finding.detail.get("ecosystem", ""))
        uri, line = manifest, _line_naming(root, manifest, str(loc["package"]), ecosystem)
    else:
        return None
    return {
        "physicalLocation": {
            "artifactLocation": {"uri": prefix + uri, "uriBaseId": "%SRCROOT%"},
            "region": {"startLine": max(line, 1)},
        }
    }


def _message(finding: Finding) -> str:
    d = finding.detail
    if finding.source == "osv":
        loc = finding.location
        cves = d.get("cves") or []
        text = (
            f"{loc['package']} {loc['version']} has {len(cves)} known vulnerabilities. "
            f"Upgrade to {d.get('upgrade_to') or 'a fixed version'}."
        )
        if d.get("in_kev"):
            text += f" Confirmed exploited in the wild (CISA KEV): {', '.join(d['in_kev'])}."
        if d.get("why"):
            text += f" Why it ranks here: {d['why']}."
        return text
    if finding.source == "secrets":
        return (
            f"Possible {d.get('secret_type', 'secret')} written into this file. "
            "The value is not reported. Revoke it, then move it out of the code."
        )
    return str(d.get("why") or finding.rule_id)  # the Semgrep rule's own message


def _rule(finding: Finding) -> dict[str, Any]:
    rule: dict[str, Any] = {
        "id": finding.rule_id,
        "name": finding.rule_id.replace("/", "_"),
        "shortDescription": {"text": finding.rule_id},
        "properties": {
            "security-severity": SECURITY_SEVERITY.get(finding.severity, "3.0"),
            "tags": ["security", finding.source],
        },
    }
    plain = plain_for(finding.rule_id)
    if finding.source == "secrets" and plain is None:
        plain = plain_for("secrets/aws-access-key")  # one explanation fits every key type
    if plain is not None:
        rule["shortDescription"] = {"text": plain.headline}
        rule["help"] = {
            "text": (
                f"{plain.headline}\n\n{plain.everyday}\n\nIf ignored: {plain.if_ignored}\n\n"
                f"A good fix: {plain.a_good_fix}"
            ),
            "markdown": (
                f"**{plain.headline}**\n\n{plain.everyday}\n\n**If ignored:** "
                f"{plain.if_ignored}\n\n**A good fix:** {plain.a_good_fix}"
            ),
        }
    elif finding.source == "osv":
        loc = finding.location
        rule["shortDescription"] = {"text": f"Vulnerable dependency: {loc['package']}"}
        rule["help"] = {
            "text": "A dependency pinned at a version with published advisories. Upgrade it.",
        }
    return rule


def to_sarif(
    findings: Iterable[Finding],
    *,
    root: Path | str,
    sources: list[dict[str, Any]] | None = None,
    tool_version: str = "unknown",
    uri_prefix: str = "",
) -> tuple[dict[str, Any], int]:
    """Build one SARIF log. Returns (log, how many findings had no file to point at).

    `uri_prefix` is the scanned folder's path inside its repository (for example
    "examples/vulnerable-app/"), so GitHub can find the file when a subfolder was scanned.
    """
    base = Path(root)
    prefix = uri_prefix.replace("\\", "/")
    if prefix and not prefix.endswith("/"):
        prefix += "/"
    rules: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []
    left_out = 0

    for finding in findings:
        location = _location(finding, base, sources or [], prefix)
        if location is None:
            left_out += 1
            continue
        if finding.rule_id not in rules:
            rules[finding.rule_id] = _rule(finding)
        results.append(
            {
                "ruleId": finding.rule_id,
                "level": LEVEL.get(finding.severity, "note"),
                "message": {"text": _message(finding)},
                "locations": [location],
                "partialFingerprints": {"fixladderFindingId/v1": finding.finding_id},
                "properties": {"severity": finding.severity},
            }
        )

    ordered_rules = [rules[k] for k in sorted(rules)]
    index = {rule["id"]: i for i, rule in enumerate(ordered_rules)}
    for result in results:
        result["ruleIndex"] = index[result["ruleId"]]

    log = {
        "$schema": SARIF_SCHEMA,
        "version": SARIF_VERSION,
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "fixladder",
                        "version": tool_version,
                        "rules": ordered_rules,
                    }
                },
                # No originalUriBaseIds on purpose: it would write this machine's absolute
                # path into a file that gets uploaded. Paths stay relative to the repository.
                "results": results,
            }
        ],
    }
    return log, left_out
