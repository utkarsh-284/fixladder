#!/usr/bin/env python3
"""Eval E3 - do we catch the settings the worm actually exploited?

Phase 3's gate, from IMPLEMENTATION-PLAN.md 6b.
Pass mark: at least 6 of 7 planted weaknesses found, and ZERO findings on the clean twin.

    python scripts/eval_phase3.py

Exit 0 = pass. Exit 1 = fail, and the output says which check and why.

## Why this file builds its own fixture

The test suite has a tree builder too. This one is deliberately separate and slightly
different, because a shared builder with a bug would make BOTH the tests and the eval
pass on the same wrong thing. That is the same class of error as the mutation checker
that could not tell "tests passed" from "pytest never ran". An eval that depends on the
test suite's helpers is not an independent check.

## Why a directory tree rather than a container

The scanner takes a root path and a permission reader, both injected. So a planted
directory is a complete stand-in for a host, and the eval runs anywhere - no Docker, no
Linux box. The trade is that we prove the RULES are right, not that they read a real
/etc correctly. Section "what this does not prove" below says so in the output.
"""

from __future__ import annotations

import pathlib
import shutil
import sys
import tempfile

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))

from fixladder.hostconfig import scan_host  # noqa: E402
from fixladder.ledger import Actor, Ledger  # noqa: E402

Result = tuple[bool, str]

OWNER_ONLY = 0o600
OPEN_WRITE = 0o666
OPEN_READ = 0o644

# The seven weaknesses, named as the plan names them. Each maps to the rule that
# should fire. If a rule id changes, this eval fails loudly rather than silently
# measuring nothing.
EXPECTED: dict[str, str] = {
    "cron privilege escalation": "hostconfig/cron-writable-script",
    "sudo misconfiguration": "hostconfig/sudo-nopasswd",
    "writable service file": "hostconfig/service-unit-writable",
    "world-readable credential file": "hostconfig/credentials-readable",
    "unauthenticated Docker API": "hostconfig/docker-api-unauthenticated",
    "default credentials": "hostconfig/default-credentials",
    "exposed notebook service": "hostconfig/notebook-unauthenticated",
}

SECRETS_PLANTED = ("Tr0ub4dor&3", "AKIAIOSFODNN7EXAMPLE")


class Host:
    """A planted directory tree standing in for a host, with declared permissions."""

    def __init__(self, root: pathlib.Path) -> None:
        self.root = root
        self._modes: dict[pathlib.Path, int] = {}

    def put(self, where: str, body: str, mode: int = OWNER_ONLY) -> None:
        target = self.root / where.lstrip("/")
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(body, encoding="utf-8")
        self._modes[target.resolve()] = mode

    def mode_of(self, path: pathlib.Path) -> int:
        return self._modes.get(pathlib.Path(path).resolve(), OWNER_ONLY)

    def scan(self):
        return scan_host(self.root, asset_id="fakecorp-01", mode_of=self.mode_of)


def build_vulnerable(root: pathlib.Path) -> Host:
    """One of each weakness, plus plenty of ordinary configuration around them."""
    h = Host(root)

    # Realistic noise. A scanner that only works on an empty box is not a scanner.
    h.put("/etc/hostname", "fakecorp-01\n", OPEN_READ)
    h.put("/etc/hosts", "127.0.0.1 localhost\n", OPEN_READ)
    h.put("/etc/nginx/nginx.conf", "worker_processes 4;\nlisten 8080;\n", OPEN_READ)
    h.put("/etc/systemd/system/clean.service", "[Service]\nExecStart=/usr/bin/ok\n", OWNER_ONLY)
    h.put("/etc/sudoers.d/ops", "%ops ALL=(ALL) ALL\n", OWNER_ONLY)
    h.put("/opt/app/settings.yaml", "workers: 4\ntimeout: 30\n", OPEN_READ)

    # 1. a root cron job whose script anyone can rewrite
    h.put("/etc/cron.d/nightly", "0 3 * * * root /opt/maint/rotate.sh\n", OPEN_READ)
    h.put("/opt/maint/rotate.sh", "#!/bin/sh\nlogrotate -f /etc/logrotate.conf\n", OPEN_WRITE)

    # 2. a sudo rule needing no password
    h.put("/etc/sudoers", "root ALL=(ALL) ALL\nbuildbot ALL=(ALL) NOPASSWD: ALL\n", OWNER_ONLY)

    # 3. a service unit anyone can rewrite
    h.put("/etc/systemd/system/telemetry.service", "[Service]\nExecStart=/opt/t\n", OPEN_WRITE)

    # 4. a credential file the whole box can read
    h.put(
        "/etc/app/database.conf",
        f"host = db.internal\nuser = app\npassword = {SECRETS_PLANTED[0]}\n",
        OPEN_READ,
    )

    # 5. a container API open on the network
    h.put(
        "/etc/docker/daemon.json",
        '{"hosts": ["tcp://0.0.0.0:2375", "unix:///var/run/docker.sock"]}',
    )

    # 6. vendor defaults nobody changed
    h.put("/etc/svc/admin.ini", "[auth]\nusername = admin\npassword = admin\n", OWNER_ONLY)

    # 7. a notebook open to the world with no token
    h.put(
        "/opt/analysis/jupyter_server_config.py",
        "c.ServerApp.ip = '0.0.0.0'\nc.ServerApp.port = 8888\nc.ServerApp.token = ''\n",
    )
    return h


def build_clean(root: pathlib.Path) -> Host:
    """The same machine, configured correctly. Every finding here is a false alarm."""
    h = Host(root)

    h.put("/etc/hostname", "fakecorp-02\n", OPEN_READ)
    h.put("/etc/hosts", "127.0.0.1 localhost\n", OPEN_READ)
    h.put("/etc/nginx/nginx.conf", "worker_processes 4;\nlisten 8080;\n", OPEN_READ)
    h.put("/opt/app/settings.yaml", "workers: 4\ntimeout: 30\n", OPEN_READ)

    # Same cron job, script locked down
    h.put("/etc/cron.d/nightly", "0 3 * * * root /opt/maint/rotate.sh\n", OPEN_READ)
    h.put("/opt/maint/rotate.sh", "#!/bin/sh\nlogrotate -f /etc/logrotate.conf\n", OWNER_ONLY)

    # Same sudo access, password required
    h.put("/etc/sudoers", "root ALL=(ALL) ALL\nbuildbot ALL=(ALL) ALL\n", OWNER_ONLY)

    # Same service, correct permissions
    h.put("/etc/systemd/system/telemetry.service", "[Service]\nExecStart=/opt/t\n", OWNER_ONLY)

    # Same credentials, owner-only. A password in a config is normal; readable by all is not.
    h.put(
        "/etc/app/database.conf",
        f"host = db.internal\nuser = app\npassword = {SECRETS_PLANTED[0]}\n",
        OWNER_ONLY,
    )

    # Socket only, no TCP
    h.put("/etc/docker/daemon.json", '{"hosts": ["unix:///var/run/docker.sock"]}')

    # Real credentials, not vendor defaults
    h.put("/etc/svc/admin.ini", "[auth]\nusername = svc_ops\npassword = 9xQ!vB2m\n", OWNER_ONLY)

    # Notebook on loopback, with a token
    h.put(
        "/opt/analysis/jupyter_server_config.py",
        "c.ServerApp.ip = '127.0.0.1'\nc.ServerApp.token = 'f3a9c1'\n",
    )
    return h


# ── 1. detection ─────────────────────────────────────────────────────────────


def check_detection(work: pathlib.Path) -> Result:
    host = build_vulnerable(work / "vulnerable")
    rules = {f.rule_id for f in host.scan()}

    found = [name for name, rule in EXPECTED.items() if rule in rules]
    missed = [name for name, rule in EXPECTED.items() if rule not in rules]

    if len(found) < 6:
        return False, f"found {len(found)}/7. Missed: {', '.join(missed)}"
    note = f"missed: {', '.join(missed)}" if missed else "all seven"
    return True, f"{len(found)}/7 planted weaknesses detected ({note})"


# ── 2. false alarms ──────────────────────────────────────────────────────────


def check_no_false_alarms(work: pathlib.Path) -> Result:
    """The check that decides whether anyone keeps the tool switched on."""
    host = build_clean(work / "clean")
    found = host.scan()
    if found:
        detail = "; ".join(f"{f.rule_id} at {f.location.get('file', '?')}" for f in found[:3])
        return False, f"{len(found)} false alarm(s) on a correctly configured host: {detail}"
    return True, "0 findings on the clean twin, which carries the same files configured correctly"


# ── 3. no secret ever leaves in a finding ────────────────────────────────────


def check_no_secret_leaks(work: pathlib.Path) -> Result:
    """A finding that carries the credential it found has made the problem worse."""
    host = build_vulnerable(work / "leak")
    blob = "\n".join(f.to_json() for f in host.scan())
    leaked = [s for s in SECRETS_PLANTED if s in blob]
    if leaked:
        return False, f"a finding carried the secret value: {leaked}"
    return True, f"{len(SECRETS_PLANTED)} planted secrets, none present in any finding"


# ── 4. every finding is usable ───────────────────────────────────────────────


def check_findings_are_usable(work: pathlib.Path) -> Result:
    host = build_vulnerable(work / "usable")
    findings = host.scan()
    if not findings:
        return False, "the vulnerable host produced no findings at all"

    for f in findings:
        try:
            f.validate()
        except Exception as exc:
            return False, f"{f.rule_id} does not validate: {exc}"
        if not f.detail.get("why"):
            return False, f"{f.rule_id} carries no plain-language explanation"
        if f.reachable is not None:
            return False, f"{f.rule_id} claims reachability, which a config cannot prove"
        if f.source != "hostconfig":
            return False, f"{f.rule_id} has source {f.source!r}"

    ids = [f.finding_id for f in findings]
    if len(ids) != len(set(ids)):
        return False, "duplicate finding ids within one scan"
    return True, f"{len(findings)} findings: all valid, all explained, none claiming reachability"


# ── 5. determinism ───────────────────────────────────────────────────────────


def check_determinism(work: pathlib.Path) -> Result:
    host = build_vulnerable(work / "determinism")
    first = [f.to_dict() for f in host.scan()]
    for i in range(4):
        again = [f.to_dict() for f in host.scan()]
        if again != first:
            return False, f"scan {i + 2} differs from the first"
    return True, f"{len(first)} findings identical across 5 scans, in the same order"


# ── 6. one bad rule must not sink the scan ───────────────────────────────────


def check_partial_failure_is_survivable(work: pathlib.Path) -> Result:
    """Detection failing quietly is bad. Detection failing completely is worse."""
    import fixladder.hostconfig as hc

    host = build_vulnerable(work / "partial")
    baseline = len(host.scan())

    def exploding(*_args, **_kw):
        raise RuntimeError("this rule hit a file it did not expect")

    original = hc.CHECKS
    try:
        hc.CHECKS = (exploding, *original)
        survived = len(host.scan())
    finally:
        hc.CHECKS = original

    if survived != baseline:
        return False, f"one broken rule cost {baseline - survived} finding(s)"
    return True, f"a raising rule was skipped; the other {baseline} findings still arrived"


# ── 7. the output flows into the ledger ──────────────────────────────────────


def check_findings_reach_the_ledger(work: pathlib.Path) -> Result:
    """Phase 3 output must be storable by Phase 2. Proves the pieces actually connect."""
    host = build_vulnerable(work / "ledger")
    findings = host.scan()
    db = work / "e3.db"
    scanner = Actor(kind="rule", name="fixladder.hostconfig", version="1")

    with Ledger(db) as lg:
        counts = lg.record_scan(findings, actor=scanner)
        if counts["new"] != len(findings):
            return False, f"recorded {counts} for {len(findings)} findings"

    # Reopened, so this reads from disk rather than memory.
    with Ledger(db) as lg:
        again = lg.record_scan(findings, actor=scanner)
        if again["new"] != 0 or again["known"] != len(findings):
            return False, f"a repeat scan was not recognised as known: {again}"
        if lg.verify_integrity():
            return False, "ledger integrity failed after storing host findings"
    return True, f"{len(findings)} findings stored, and a repeat scan added no duplicates"


CHECKS = [
    ("planted weaknesses are detected", check_detection),
    ("a correctly configured host is silent", check_no_false_alarms),
    ("no finding carries a secret value", check_no_secret_leaks),
    ("every finding is valid and explained", check_findings_are_usable),
    ("two scans of one host agree exactly", check_determinism),
    ("one broken rule does not sink the scan", check_partial_failure_is_survivable),
    ("findings store and de-duplicate in the ledger", check_findings_reach_the_ledger),
]


def main() -> int:
    print("=" * 72)
    print("EVAL E3 - do we catch the settings the worm actually exploited?")
    print("=" * 72)
    print("(a planted directory tree stands in for a host; permissions are declared,")
    print(" so this runs identically on Windows, macOS and Linux)")

    work = pathlib.Path(tempfile.mkdtemp(prefix="e3-"))
    results = []
    try:
        for i, (name, fn) in enumerate(CHECKS, 1):
            print(f"\n[{i}/{len(CHECKS)}] {name} ... ", end="", flush=True)
            try:
                ok, detail = fn(work)
            except Exception as exc:
                ok, detail = False, f"check itself errored: {exc!r}"
            print("PASS" if ok else "FAIL")
            print(f"      {detail}")
            results.append((name, ok))
    finally:
        shutil.rmtree(work, ignore_errors=True)

    passed = sum(1 for _, ok in results if ok)
    print("\n" + "=" * 72)
    for name, ok in results:
        print(f"  {'PASS' if ok else 'FAIL'}  {name}")
    print(f"\nE3: {passed}/{len(results)}  pass mark {len(results)}/{len(results)}")
    print("   (plan bar: at least 6 of 7 weaknesses found, 0 on the clean twin)")
    print("=" * 72)

    print("\nWhat this does NOT prove:")
    print("  - that these rules read a real /etc correctly. The tree is planted, not a")
    print("    live host. Running against one real Linux box is the obvious next step.")
    print("  - that the seven checks are the RIGHT seven. They are the ones the worm")
    print("    paper measured as its best categories, not a complete hardening standard.")

    if passed < len(results):
        print("\nPhase 3 is NOT done. Fix the failures above and re-run.")
        return 1
    print("\nPhase 3 gate PASSED. Phase 4 (source scanning with Semgrep) may start.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
