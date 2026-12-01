#!/usr/bin/env python3
"""Eval E4 - can we see flaws in our own source, and how often do we cry wolf?

Phase 4's gate, from IMPLEMENTATION-PLAN.md 6b.

Pass mark, as the plan words it: the numbers EXIST and are written down, and the false
alarm rate is under 15%. Detection rate is reported as a measured number rather than a
target, because a target invites tuning the corpus until the number looks good.

    python scripts/eval_phase4.py

Exit 0 = pass. Exit 1 = fail, and the output says which check and why.

## This eval requires Semgrep, and FAILS without it

It does not skip. A missing scanner is a failed check, not a pass - the same rule the
module itself enforces. An eval that quietly skips when its tool is absent reports green
on a machine where nothing was ever measured.

## It builds its own corpus

Deliberately separate from tests/test_sast.py, which replays recorded Semgrep output.
This one drives the real binary against real files on disk. If the two shared a corpus,
a bug in the corpus would make both pass on the same wrong thing.
"""

from __future__ import annotations

import pathlib
import re
import shutil
import sys
import tempfile

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))

from fixladder.ledger import Actor, Ledger  # noqa: E402
from fixladder.sast import (  # noqa: E402
    SastUnavailable,
    rules_fingerprint,
    scan_source,
    semgrep_executable,
)

REPO = pathlib.Path(__file__).resolve().parent.parent
RULES = REPO / "fixladder" / "rules"

Result = tuple[bool, str]

# Ground truth. Each planted flaw names the file it lives in and the rule that should
# fire. If a rule id changes, this fails loudly rather than silently measuring nothing.
PLANTED: dict[str, str] = {
    "sql injection by concatenation": "semgrep/sqli-dynamic-query",
    "sql injection by f-string": "semgrep/sqli-dynamic-query",
    "sql injection by .format": "semgrep/sqli-dynamic-query",
    "command injection via os.system": "semgrep/command-injection-shell",
    "command injection via shell=True": "semgrep/command-injection-shell",
    "unsafe pickle": "semgrep/unsafe-deserialization",
    "unsafe yaml.load": "semgrep/unsafe-deserialization",
    "weak md5 hash": "semgrep/weak-hash",
    "TLS verification disabled": "semgrep/requests-verify-disabled",
    "cross-site scripting via innerHTML": "semgrep/xss-innerhtml",
    "eval on a variable": "semgrep/dangerous-eval-js",
}

VULNERABLE_PY = '''\
"""Deliberately vulnerable. Every function here is a planted flaw."""
import hashlib
import os
import pickle
import subprocess

import requests
import yaml


def sqli_concat(cur, name):                       # sql injection by concatenation
    cur.execute("SELECT * FROM users WHERE name = '" + name + "'")


def sqli_fstring(cur, uid):                       # sql injection by f-string
    cur.execute(f"SELECT * FROM users WHERE id = {uid}")


def sqli_format(cur, uid):                        # sql injection by .format
    cur.execute("SELECT * FROM t WHERE id = {}".format(uid))


def cmd_system(host):                             # command injection via os.system
    os.system("ping -c1 " + host)


def cmd_shell(host):                              # command injection via shell=True
    subprocess.run("nslookup " + host, shell=True)


def load_blob(blob):                              # unsafe pickle
    return pickle.loads(blob)


def load_config(text):                            # unsafe yaml.load
    return yaml.load(text)


def fingerprint(pw):                              # weak md5 hash
    return hashlib.md5(pw.encode()).hexdigest()


def fetch(url):                                   # TLS verification disabled
    return requests.get(url, verify=False)
'''

VULNERABLE_JS = """\
// Deliberately vulnerable.
function render(el, userInput) {
  el.innerHTML = userInput;                       // cross-site scripting via innerHTML
}

function runIt(code) {
  return eval(code);                              // eval on a variable
}
"""

# Ordinary, correct code. ANY finding in these files is a false alarm.
# Deliberately written to look similar to the vulnerable versions, because a rule that
# only stays quiet on trivially different code is not really discriminating.
SAFE_PY = '''\
"""Ordinary correct code. Nothing here should be reported."""
import hashlib
import json
import subprocess

import requests
import yaml


def query_by_name(cur, name):
    cur.execute("SELECT * FROM users WHERE name = ?", (name,))


def query_by_id(cur, uid):
    cur.execute("SELECT * FROM users WHERE id = %s", (uid,))


def query_static(cur):
    cur.execute("SELECT COUNT(*) FROM users")


def ping(host):
    subprocess.run(["ping", "-c1", host], check=True)


def read_output(host):
    return subprocess.run(["nslookup", host], capture_output=True, text=True).stdout


def load_blob(blob):
    return json.loads(blob)


def load_config(text):
    return yaml.safe_load(text)


def checksum(data):
    return hashlib.sha256(data).hexdigest()


def fetch(url):
    return requests.get(url, timeout=30)


def build_message(name, count):
    return "Hello " + name + ", you have " + str(count) + " items"


def log_line(user, action):
    return f"{user} performed {action}"
'''

SAFE_JS = """\
// Ordinary correct code. Nothing here should be reported.
function render(el, userInput) {
  el.textContent = userInput;
}

function setStatic(el) {
  el.innerHTML = "<b>Loading</b>";
}

function parse(payload) {
  return JSON.parse(payload);
}

function sum(numbers) {
  return numbers.reduce((a, b) => a + b, 0);
}
"""


def build_corpus(root: pathlib.Path) -> tuple[pathlib.Path, pathlib.Path]:
    """A vulnerable tree and a safe tree, side by side."""
    vuln = root / "vulnerable"
    safe = root / "safe"
    for d in (vuln, safe):
        (d / "app").mkdir(parents=True, exist_ok=True)

    (vuln / "app" / "db.py").write_text(VULNERABLE_PY, encoding="utf-8")
    (vuln / "app" / "web.js").write_text(VULNERABLE_JS, encoding="utf-8")
    (safe / "app" / "db.py").write_text(SAFE_PY, encoding="utf-8")
    (safe / "app" / "web.js").write_text(SAFE_JS, encoding="utf-8")
    return vuln, safe


# ── 0. the tool is actually here ─────────────────────────────────────────────


def check_semgrep_available(work: pathlib.Path) -> Result:
    """A missing scanner is a FAILED check, never a skipped one."""
    binary = semgrep_executable()
    if binary is None:
        return False, "semgrep is not on PATH. `pip install semgrep`. Not measuring anything."
    return True, f"semgrep at {binary}, ruleset {rules_fingerprint(RULES)}"


# ── 1. detection rate ────────────────────────────────────────────────────────


def check_detection_rate(work: pathlib.Path) -> Result:
    vuln, _ = build_corpus(work / "detect")
    result = scan_source(vuln, asset_id="seeded", rules_dir=RULES)
    rules_seen = {f.rule_id for f in result.findings}

    expected_rules = set(PLANTED.values())
    found_rules = expected_rules & rules_seen
    missed = sorted(expected_rules - rules_seen)

    # Per-flaw detection: a rule that fired covers every flaw mapped to it.
    detected = [name for name, rule in PLANTED.items() if rule in rules_seen]
    rate = len(detected) / len(PLANTED)

    if not result.complete:
        return False, f"scan was incomplete: {len(result.incomplete)} error(s)"

    detail = (
        f"detection rate {rate:.0%} ({len(detected)}/{len(PLANTED)} planted flaws), "
        f"{len(found_rules)}/{len(expected_rules)} rule classes fired, "
        f"{len(result.findings)} findings total"
    )
    if missed:
        detail += f". MISSED rule classes: {', '.join(missed)}"
    # The plan asks for a measured number, not a threshold. A total miss is still a fail.
    if rate == 0:
        return False, "detection rate 0% - nothing was found at all. " + detail
    return True, detail


# ── 2. false alarm rate ──────────────────────────────────────────────────────


def check_false_alarm_rate(work: pathlib.Path) -> Result:
    """The number that decides whether anyone keeps the tool switched on.

    The plan's bar: under 15%.
    """
    vuln, safe = build_corpus(work / "alarms")
    on_safe = scan_source(safe, asset_id="safe", rules_dir=RULES)
    on_vuln = scan_source(vuln, asset_id="seeded", rules_dir=RULES)

    false_alarms = len(on_safe.findings)
    total = false_alarms + len(on_vuln.findings)
    rate = (false_alarms / total) if total else 0.0

    detail = (
        f"false alarm rate {rate:.0%} ({false_alarms} on correct code, "
        f"{len(on_vuln.findings)} on planted flaws, {total} total)"
    )
    if false_alarms:
        offenders = "; ".join(
            f"{f.rule_id} at {f.location['file']}:{f.location['line']}"
            for f in on_safe.findings[:4]
        )
        detail += f". Offenders: {offenders}"
    if rate >= 0.15:
        return False, detail + " - over the 15% bar"
    return True, detail


# ── 3. Phase 4's stated definition of done ───────────────────────────────────


def check_finds_planted_sql_injection(work: pathlib.Path) -> Result:
    """The plan's words: "it finds a SQL injection deliberately written into a test file"."""
    target = work / "sqli"
    (target / "app").mkdir(parents=True, exist_ok=True)
    (target / "app" / "users.py").write_text(
        "def lookup(cur, name):\n"
        '    cur.execute("SELECT * FROM users WHERE name = \'" + name + "\'")\n',
        encoding="utf-8",
    )
    result = scan_source(target, asset_id="sqli", rules_dir=RULES)
    hits = [f for f in result.findings if f.rule_id == "semgrep/sqli-dynamic-query"]
    if not hits:
        return False, f"the planted SQL injection was NOT found ({len(result.findings)} findings)"
    f = hits[0]
    return True, f"found at {f.location['file']}:{f.location['line']}, severity {f.severity}"


# ── 4. a broken scan is not a clean scan ─────────────────────────────────────


def check_fails_closed(work: pathlib.Path) -> Result:
    """The module's central rule, exercised rather than asserted."""
    target = work / "failclosed"
    target.mkdir(parents=True, exist_ok=True)

    empty_rules = work / "empty-rules"
    empty_rules.mkdir(parents=True, exist_ok=True)
    try:
        scan_source(target, asset_id="x", rules_dir=empty_rules)
        return False, "an empty ruleset produced a result instead of raising"
    except SastUnavailable:
        pass

    broken_rules = work / "broken-rules"
    broken_rules.mkdir(parents=True, exist_ok=True)
    (broken_rules / "bad.yaml").write_text(
        "rules:\n  - id: x\n    pattern: {{{\n", encoding="utf-8"
    )
    try:
        scan_source(target, asset_id="x", rules_dir=broken_rules)
        return False, "an invalid ruleset produced a result instead of raising"
    except SastUnavailable:
        pass

    try:
        scan_source(target, asset_id="x", rules_dir=work / "does-not-exist")
        return False, "a missing rules directory produced a result instead of raising"
    except SastUnavailable:
        pass

    return True, "empty, invalid and missing rulesets all raise rather than reporting clean"


# ── 5. rule ids stay usable as identity ──────────────────────────────────────


def check_rule_ids_are_identity_safe(work: pathlib.Path) -> Result:
    """normalise_check_id keeps only the final dotted segment.

    A shipped rule id containing a dot would be silently truncated, and two rules could
    collapse onto one identity. This constraint is load-bearing, so it is checked here
    as well as in the test suite.
    """
    offenders = []
    for path in sorted(RULES.rglob("*.y*ml")):
        for rule_id in re.findall(r"^\s*-\s*id:\s*(\S+)", path.read_text(encoding="utf-8"), re.M):
            if "." in rule_id:
                offenders.append(f"{path.name}:{rule_id}")
    if offenders:
        return False, f"rule ids containing a dot: {', '.join(offenders)}"

    vuln, _ = build_corpus(work / "ids")
    findings = scan_source(vuln, asset_id="seeded", rules_dir=RULES).findings
    leaked = [f.rule_id for f in findings if "/" in f.rule_id.removeprefix("semgrep/")]
    if leaked:
        return False, f"rule ids still carry a path: {leaked[:3]}"
    return True, f"all shipped rule ids are single segments; {len(findings)} findings checked"


# ── 6. determinism ───────────────────────────────────────────────────────────


def check_determinism(work: pathlib.Path) -> Result:
    vuln, _ = build_corpus(work / "determinism")
    first = [f.to_dict() for f in scan_source(vuln, asset_id="seeded", rules_dir=RULES).findings]
    for i in range(2):
        again = [
            f.to_dict() for f in scan_source(vuln, asset_id="seeded", rules_dir=RULES).findings
        ]
        if again != first:
            return False, f"scan {i + 2} differs from the first"
    return True, f"{len(first)} findings identical across 3 scans, in the same order"


# ── 7. diff scoping ──────────────────────────────────────────────────────────


def check_diff_scoping(work: pathlib.Path) -> Result:
    """The biggest cost lever in the plan. Scanning one file must not scan the other."""
    vuln, _ = build_corpus(work / "diff")
    whole = scan_source(vuln, asset_id="seeded", rules_dir=RULES)
    just_js = scan_source(vuln, asset_id="seeded", rules_dir=RULES, paths=["app/web.js"])

    if not just_js.findings:
        return False, "scoping to one file produced nothing"
    files = {f.location["file"] for f in just_js.findings}
    if files != {"app/web.js"}:
        return False, f"scoping to app/web.js returned findings from {files}"
    if len(just_js.findings) >= len(whole.findings):
        return False, "a scoped scan was not smaller than the whole-tree scan"
    return True, (
        f"whole tree {len(whole.findings)} findings, scoped to one file "
        f"{len(just_js.findings)} - only from that file"
    )


# ── 8. findings reach the ledger ─────────────────────────────────────────────


def check_findings_reach_the_ledger(work: pathlib.Path) -> Result:
    vuln, _ = build_corpus(work / "ledger")
    findings = scan_source(vuln, asset_id="seeded", rules_dir=RULES).findings
    db = work / "e4.db"
    scanner = Actor(kind="rule", name="fixladder.sast", version="1")

    with Ledger(db) as lg:
        counts = lg.record_scan(findings, actor=scanner)
        if counts["new"] != len(findings):
            return False, f"recorded {counts} for {len(findings)} findings"

    with Ledger(db) as lg:
        again = lg.record_scan(findings, actor=scanner)
        if again["new"] != 0 or again["known"] != len(findings):
            return False, f"a repeat scan was not recognised as known: {again}"
        if lg.verify_integrity():
            return False, "ledger integrity failed after storing source findings"
    return True, f"{len(findings)} findings stored; a repeat scan added no duplicates"


CHECKS = [
    ("semgrep is installed and runnable", check_semgrep_available),
    ("planted flaws are detected (rate measured)", check_detection_rate),
    ("correct code is not reported (rate measured)", check_false_alarm_rate),
    ("a planted SQL injection is found", check_finds_planted_sql_injection),
    ("a scan that cannot run never reports clean", check_fails_closed),
    ("rule ids are safe to use as identity", check_rule_ids_are_identity_safe),
    ("three scans of one tree agree exactly", check_determinism),
    ("diff scoping limits the scan", check_diff_scoping),
    ("findings store and de-duplicate in the ledger", check_findings_reach_the_ledger),
]


def main() -> int:
    print("=" * 72)
    print("EVAL E4 - can we see flaws in our own source, and how often do we cry wolf?")
    print("=" * 72)
    print("(drives the REAL semgrep binary against a planted corpus on disk)")

    work = pathlib.Path(tempfile.mkdtemp(prefix="e4-"))
    results = []
    try:
        for i, (name, fn) in enumerate(CHECKS, 1):
            print(f"\n[{i}/{len(CHECKS)}] {name} ... ", end="", flush=True)
            try:
                ok, detail = fn(work)
            except SastUnavailable as exc:
                ok, detail = False, f"scan unavailable: {exc}"
            except Exception as exc:
                ok, detail = False, f"check itself errored: {exc!r}"
            print("PASS" if ok else "FAIL")
            print(f"      {detail}")
            results.append((name, ok))
            if i == 1 and not ok:
                print("\n      Stopping: without semgrep nothing below measures anything.")
                break
    finally:
        shutil.rmtree(work, ignore_errors=True)

    passed = sum(1 for _, ok in results if ok)
    print("\n" + "=" * 72)
    for name, ok in results:
        print(f"  {'PASS' if ok else 'FAIL'}  {name}")
    print(f"\nE4: {passed}/{len(CHECKS)}  pass mark {len(CHECKS)}/{len(CHECKS)}")
    print("   (plan bar: the rates are measured and written down; false alarms under 15%)")
    print("=" * 72)

    print("\nWhat this does NOT prove:")
    print("  - that our seven Python and five JavaScript rules are ENOUGH. They cover the")
    print("    flaw classes the worm paper measured, not the OWASP Top Ten in full.")
    print("  - a real false-positive rate. That needs a large real codebase and a human")
    print("    labelling every finding. This corpus is small and written by us, so the")
    print("    number here is a floor, not the rate you would see in production.")
    print("  - reachability. A pattern match says the code exists, not that a user can")
    print("    get to it. Taint analysis is a different and harder job.")

    if passed < len(CHECKS):
        print("\nPhase 4 is NOT done. Fix the failures above and re-run.")
        return 1
    print("\nPhase 4 gate PASSED. Phase 5 (the deliberately bad single agent) may start.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
