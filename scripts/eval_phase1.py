#!/usr/bin/env python3
"""Eval E1 - does every scanner speak one language, repeatably?

Phase 1's gate, from IMPLEMENTATION-PLAN.md 6b.
Pass mark: 100% schema conformance and 100% id stability.

    python scripts/eval_phase1.py

Exit 0 = pass. Exit 1 = fail, and the output says which check and why.

Run against the recorded sample scan in tests/fixtures/pipeline_sample.json - the scanner's
real output for examples/vulnerable-app, not a document typed by hand. Where a check needs a
shape the recording does not contain, it says so rather than quietly passing on nothing.
"""

from __future__ import annotations

import json
import pathlib
import subprocess
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))

from fixladder.adapters import (  # noqa: E402
    findings_from_pipeline,
    from_dependency_action,
    from_missing_header,
    from_secret_hit,
)
from fixladder.finding import SOURCES, InvalidFinding  # noqa: E402

REPO = pathlib.Path(__file__).resolve().parent.parent
RECORDED = REPO / "tests" / "fixtures" / "pipeline_sample.json"

Result = tuple[bool, str]

SYNTHETIC = {
    "osv": lambda: from_dependency_action(
        {
            "package": "requests",
            "version": "2.25.0",
            "ecosystem": "PyPI",
            "cves": ["CVE-2023-0001"],
            "in_kev": [],
            "max_epss": 0.4,
            "rank": 1,
            "why": "test",
            "upgrade_to": "2.31.0",
        },
        asset_id="synthetic",
        manifest="requirements.txt",
    ),
    "secrets": lambda: from_secret_hit(
        {"file": "a/b.py", "line": 7, "type": "AWS access key"}, asset_id="synthetic"
    ),
    "live": lambda: from_missing_header(
        {"header": "content-security-policy"}, asset_id="synthetic", url="https://x.example.com"
    ),
}


def _load_recorded() -> dict | None:
    if not RECORDED.exists():
        return None
    try:
        return json.loads(RECORDED.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None


# ── 1. one shape from every implemented source ───────────────────────────────


def check_one_shape() -> Result:
    findings = [make() for make in SYNTHETIC.values()]
    keysets = [frozenset(f.to_dict()) for f in findings]
    if len(set(keysets)) != 1:
        differing = set().union(*keysets) - set.intersection(*[set(k) for k in keysets])
        return False, f"sources emit different keys; disagreement on {sorted(differing)}"

    implemented = set(SYNTHETIC)
    declared = set(SOURCES)
    pending = sorted(declared - implemented)
    return True, (
        f"{len(implemented)} implemented sources emit identical keys "
        f"({len(keysets[0])} fields). Not yet implemented: {pending or 'none'}"
    )


# ── 2. every finding validates ───────────────────────────────────────────────


def check_conformance() -> Result:
    doc = _load_recorded()
    if doc is None:
        return False, f"no recorded scan at {RECORDED.relative_to(REPO)}"

    findings = findings_from_pipeline(doc, asset_id="sample-app", epss_snapshot="recorded")
    if not findings:
        return False, "recorded scan translated to zero findings"

    bad = []
    for f in findings:
        try:
            f.validate()
        except InvalidFinding as exc:
            bad.append(f"{f.finding_id}: {exc}")

    actions = len(doc.get("actions") or [])
    if bad:
        return False, f"{len(bad)}/{len(findings)} invalid, e.g. {bad[0]}"
    if len(findings) < actions:
        return False, f"{actions} actions became only {len(findings)} findings - data lost"
    return True, f"{len(findings)}/{len(findings)} valid (from {actions} ranked actions)"


# ── 3. ids are stable within a process ───────────────────────────────────────


def check_id_stability_same_process() -> Result:
    doc = _load_recorded()
    if doc is None:
        return False, "no recorded scan"
    runs = [
        [f.finding_id for f in findings_from_pipeline(doc, asset_id="sample-app")] for _ in range(5)
    ]
    if any(r != runs[0] for r in runs[1:]):
        return False, "ids differ between translations of the same input"
    if len(set(runs[0])) != len(runs[0]):
        dupes = len(runs[0]) - len(set(runs[0]))
        return False, f"{dupes} duplicate id(s) within one scan"
    return True, f"{len(runs[0])} ids identical across 5 translations, no collisions"


# ── 4. ids are stable across processes ───────────────────────────────────────


def check_id_stability_across_processes() -> Result:
    """The one that matters for the ledger.

    Ids must survive a restart, so a finding recorded last week is recognised as the same
    finding today. A hash seeded per-process would pass check 3 and fail here.
    """
    doc = _load_recorded()
    if doc is None:
        return False, "no recorded scan"

    snippet = (
        "import json,pathlib,sys;"
        f"sys.path.insert(0,r'{REPO}');"
        "from fixladder.adapters import findings_from_pipeline;"
        f"doc=json.loads(pathlib.Path(r'{RECORDED}').read_text(encoding='utf-8'));"
        "print(','.join(f.finding_id for f in findings_from_pipeline(doc,asset_id='sample-app')))"
    )
    outs = []
    for _ in range(2):
        proc = subprocess.run(
            [sys.executable, "-c", snippet], cwd=REPO, capture_output=True, text=True
        )
        if proc.returncode != 0:
            return False, f"subprocess failed: {proc.stderr.strip()[:160]}"
        outs.append(proc.stdout.strip())

    in_process = ",".join(f.finding_id for f in findings_from_pipeline(doc, asset_id="sample-app"))
    if outs[0] != outs[1]:
        return False, "two fresh processes produced different ids"
    if outs[0] != in_process:
        return False, "a fresh process disagrees with this one"
    return True, "ids identical across 2 fresh processes and this one"


# ── 5. identity is sensitive to what should change it ────────────────────────


def check_identity_discriminates() -> Result:
    """A stable id is worthless if it is stable for things that are actually different."""
    base = {
        "package": "requests",
        "version": "2.25.0",
        "ecosystem": "PyPI",
        "cves": [],
        "in_kev": [],
        "max_epss": None,
        "rank": 3,
        "why": "t",
        "upgrade_to": "x",
    }
    fid = lambda a, **kw: from_dependency_action(a, asset_id="a1", **kw).finding_id  # noqa: E731

    same = fid(base, manifest="r.txt")
    cases = {
        "different version": fid({**base, "version": "2.26.0"}, manifest="r.txt"),
        "different package": fid({**base, "package": "urllib3"}, manifest="r.txt"),
        "different manifest": fid(base, manifest="sub/r.txt"),
        "different asset": from_dependency_action(base, asset_id="a2", manifest="r.txt").finding_id,
    }
    collisions = [name for name, other in cases.items() if other == same]
    if collisions:
        return False, f"id did not change for: {', '.join(collisions)}"

    # ...and insensitive to things that should not
    enriched = dict(base)
    enriched["why"] = "a completely different explanation"
    enriched["rank"] = 0
    if fid(enriched, manifest="r.txt") != same:
        return False, "id changed when only descriptive fields changed"

    return True, f"{len(cases)} identity fields discriminate; descriptive fields do not"


# ── 6. the OSV truncation guard is live ──────────────────────────────────────


def check_truncation_guard() -> Result:
    """Phase 1 owned this fix. Confirm it is actually wired in, not just written."""
    proc = subprocess.run(
        [sys.executable, "-m", "pytest", "-q", "--no-header", "-k", "osv_response", "tests"],
        cwd=REPO,
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0:
        tail = (proc.stdout or proc.stderr or "").strip().splitlines()[-3:]
        return False, "truncation guard tests failed: " + " | ".join(tail)
    if "no tests ran" in (proc.stdout or "").lower():
        return False, "no truncation-guard tests found - the guard is untested"

    from fixladder import security_pipeline as sp

    if "incomplete" not in sp.osv_scan.__code__.co_varnames:
        return False, "osv_scan has no incomplete-batch reporting"
    return True, "short OSV responses are detected and reported, with tests"


CHECKS = [
    ("every source emits one shape", check_one_shape),
    ("recorded scan conforms to the schema", check_conformance),
    ("ids stable within a process", check_id_stability_same_process),
    ("ids stable across processes", check_id_stability_across_processes),
    ("identity discriminates correctly", check_identity_discriminates),
    ("OSV truncation guard is live", check_truncation_guard),
]


def main() -> int:
    print("=" * 72)
    print("EVAL E1 - does every scanner speak one language, repeatably?")
    print("=" * 72)

    results = []
    for i, (name, fn) in enumerate(CHECKS, 1):
        print(f"\n[{i}/{len(CHECKS)}] {name} ... ", end="", flush=True)
        try:
            ok, detail = fn()
        except Exception as exc:
            ok, detail = False, f"check itself errored: {exc!r}"
        print("PASS" if ok else "FAIL")
        print(f"      {detail}")
        results.append((name, ok))

    passed = sum(1 for _, ok in results if ok)
    print("\n" + "=" * 72)
    for name, ok in results:
        print(f"  {'PASS' if ok else 'FAIL'}  {name}")
    print(f"\nE1: {passed}/{len(results)}  pass mark {len(results)}/{len(results)}")
    print("=" * 72)

    if passed < len(results):
        print("\nPhase 1 is NOT done. Fix the failures above and re-run.")
        return 1
    print("\nPhase 1 gate PASSED. Phase 2 (the ledger) may start.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
