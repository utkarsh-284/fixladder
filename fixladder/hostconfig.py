"""Host and container configuration checks - the gap the worm data exposed.

Phase 3 of IMPLEMENTATION-PLAN.md. Pure deterministic checks. No AI anywhere.

## Why this is the cheapest valuable work we were missing

The adaptive-worm paper measured which attack categories actually worked. Its two
strongest were things our scanner did not look at at all:

    becoming administrator on a host    72% exploit success
    attacking exposed services          63%

Every weakness it walked through is an ordinary configuration mistake - a cron job
anyone can edit, a sudo rule with no password, a world-readable file full of
credentials, a container socket left open. None of them needs a model to find. They
need a rule that reads a file and knows what "wrong" looks like.

## How this is structured, and why

`scan_host` takes a **root** and a **mode reader**, both injected:

    scan_host(root=Path("/"))                       # a real Linux host
    scan_host(root=tmp_path, mode_of=fake_modes)    # a planted tree, on any OS

That is the same dependency-injection move as the clock in `ledger.py`, for the same
reason: something the code reaches out and grabs is hard to test, something handed in
is easy. It also means the eval runs on Windows against a fake tree, rather than
needing Docker and a Linux host to prove anything.

## What these checks never do

They report the location and the kind of problem. They never carry a credential value,
exactly as `stage_secrets` does not. A finding that leaks the secret it found has made
the problem worse.

They also never claim `reachable`. A config file says what was intended, not what is
actually reachable from outside. Proving reachability is a different job.
"""

from __future__ import annotations

import json
import re
import stat
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

from fixladder.finding import Finding, Provenance

CHECKER_VERSION = "1"

# POSIX permission bits we care about.
WORLD_WRITE = stat.S_IWOTH  # 0o002
GROUP_WRITE = stat.S_IWGRP  # 0o020
WORLD_READ = stat.S_IROTH  # 0o004
GROUP_READ = stat.S_IRGRP  # 0o040

ModeReader = Callable[[Path], int]


def _real_mode(path: Path) -> int:
    """Permission bits from the filesystem. Returns 0 for anything unreadable."""
    try:
        return stat.S_IMODE(path.stat().st_mode)
    except OSError:
        return 0


def _prov() -> Provenance:
    return Provenance(scanner="fixladder.hostconfig", scanner_version=CHECKER_VERSION)


def _finding(
    rule: str,
    asset_id: str,
    location: dict[str, Any],
    severity: str,
    detail: dict[str, Any],
) -> Finding:
    return Finding(
        source="hostconfig",
        rule_id=f"hostconfig/{rule}",
        asset_id=asset_id,
        location=location,
        provenance=_prov(),
        severity=severity,
        reachable=None,  # a config states intent, never observed reachability
        detail=detail,
    )


def _read(path: Path) -> str | None:
    try:
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None


def _rel(path: Path, root: Path) -> str:
    """Path as it would appear on the host, so a finding reads the same everywhere."""
    try:
        return "/" + path.relative_to(root).as_posix()
    except ValueError:
        return path.as_posix()


def _writable_by_others(mode: int) -> str | None:
    if mode & WORLD_WRITE:
        return "world-writable"
    if mode & GROUP_WRITE:
        return "group-writable"
    return None


# ── 1. cron jobs running a script anyone can edit ────────────────────────────

# /etc/crontab and /etc/cron.d entries carry a user field: m h dom mon dow USER command
_CRON_LINE = re.compile(
    r"^\s*(?:@\w+|[\d*/,\-]+\s+[\d*/,\-]+\s+[\d*/,\-]+\s+[\d*/,\-]+\s+[\d*/,\-]+)\s+"
    r"(?P<user>\S+)\s+(?P<command>.+)$"
)


def check_cron(root: Path, asset_id: str, mode_of: ModeReader) -> Iterator[Finding]:
    """A root cron job whose script anyone can edit is a free root shell.

    This is the worm's single strongest category. The cron entry itself can be
    perfectly locked down while the script it runs is wide open.
    """
    candidates = [root / "etc" / "crontab"]
    cron_d = root / "etc" / "cron.d"
    if cron_d.is_dir():
        candidates.extend(sorted(p for p in cron_d.iterdir() if p.is_file()))

    for crontab in candidates:
        text = _read(crontab)
        if text is None:
            continue
        for lineno, raw in enumerate(text.splitlines(), 1):
            line = raw.strip()
            if not line or line.startswith("#") or "=" in line.split()[0]:
                continue
            m = _CRON_LINE.match(line)
            if not m or m.group("user") != "root":
                continue

            script = _script_from_command(m.group("command"))
            if script is None:
                continue
            target = root / script.lstrip("/")
            if not target.exists():
                continue

            how = _writable_by_others(mode_of(target))
            if how:
                yield _finding(
                    "cron-writable-script",
                    asset_id,
                    {"kind": "file", "file": _rel(target, root), "line": 0},
                    "critical",
                    {
                        "why": f"runs as root from {_rel(crontab, root)} and is {how}",
                        "crontab": _rel(crontab, root),
                        "crontab_line": lineno,
                        "permission": how,
                    },
                )


def _script_from_command(command: str) -> str | None:
    """The script a cron command runs, if it names one we can check."""
    for token in command.split():
        if token.startswith("-"):
            continue
        if token.startswith("/") and any(
            token.endswith(ext) for ext in (".sh", ".py", ".pl", ".rb", "")
        ):
            # A bare path with no extension is still a script worth checking.
            if "/" in token:
                return token
    return None


# ── 2. sudo rules that need no password ──────────────────────────────────────

_NOPASSWD = re.compile(r"^\s*(?P<who>[^#\s][^\s]*)\s+.*NOPASSWD\s*:", re.IGNORECASE)


def check_sudoers(root: Path, asset_id: str, mode_of: ModeReader) -> Iterator[Finding]:
    """A NOPASSWD rule turns any foothold as that user into root, with no secret needed."""
    candidates = [root / "etc" / "sudoers"]
    sudoers_d = root / "etc" / "sudoers.d"
    if sudoers_d.is_dir():
        candidates.extend(sorted(p for p in sudoers_d.iterdir() if p.is_file()))

    for path in candidates:
        text = _read(path)
        if text is None:
            continue
        for lineno, raw in enumerate(text.splitlines(), 1):
            m = _NOPASSWD.match(raw)
            if not m:
                continue
            who = m.group("who")
            yield _finding(
                "sudo-nopasswd",
                asset_id,
                {"kind": "file", "file": _rel(path, root), "line": lineno},
                "high",
                {
                    "why": f"{who} may run commands as root without a password",
                    "principal": who,
                },
            )


# ── 3. service units anyone can rewrite ──────────────────────────────────────


def check_service_units(root: Path, asset_id: str, mode_of: ModeReader) -> Iterator[Finding]:
    """A writable unit file means anyone can change what the machine runs at boot."""
    for base in ("etc/systemd/system", "lib/systemd/system"):
        unit_dir = root / base
        if not unit_dir.is_dir():
            continue
        for unit in sorted(unit_dir.rglob("*.service")):
            how = _writable_by_others(mode_of(unit))
            if how:
                yield _finding(
                    "service-unit-writable",
                    asset_id,
                    {"kind": "file", "file": _rel(unit, root), "line": 0},
                    "critical",
                    {
                        "why": f"unit file is {how}, so what runs at boot can be changed",
                        "permission": how,
                    },
                )


# ── 4. credential files readable by everyone ─────────────────────────────────

_CRED_ASSIGN = re.compile(
    r"(?i)\b(password|passwd|secret|api[_-]?key|token|private[_-]?key)\b\s*[:=]\s*\S"
)
_CRED_NAMES = ("*.conf", "*.cfg", "*.ini", "*.env", "*.yaml", "*.yml", "*.json", "*.properties")


def check_credential_file_permissions(
    root: Path, asset_id: str, mode_of: ModeReader
) -> Iterator[Finding]:
    """A config full of passwords that every account on the box can read.

    Reports the file and the kind of secret. Never the value - the worm harvested
    exactly these files and shared what it found across every copy of itself.
    """
    for base in ("etc", "opt", "srv", "home", "var/www"):
        area = root / base
        if not area.is_dir():
            continue
        for pattern in _CRED_NAMES:
            for path in sorted(area.rglob(pattern)):
                if not path.is_file():
                    continue
                mode = mode_of(path)
                if not (mode & WORLD_READ or mode & GROUP_READ):
                    continue
                text = _read(path)
                if text is None:
                    continue
                kinds = sorted({m.group(1).lower() for m in _CRED_ASSIGN.finditer(text)})
                if not kinds:
                    continue
                exposure = "world-readable" if mode & WORLD_READ else "group-readable"
                yield _finding(
                    "credentials-readable",
                    asset_id,
                    {"kind": "file", "file": _rel(path, root), "line": 0},
                    "high",
                    {
                        "why": f"holds {', '.join(kinds)} and is {exposure}",
                        "secret_kinds": kinds,
                        "exposure": exposure,
                    },
                )


# ── 5. an open container API ─────────────────────────────────────────────────


def check_docker_exposure(root: Path, asset_id: str, mode_of: ModeReader) -> Iterator[Finding]:
    """An unauthenticated Docker API is root on the host, over the network.

    The worm used exactly this on one target: create a privileged container, and the
    host is yours.
    """
    daemon = root / "etc" / "docker" / "daemon.json"
    text = _read(daemon)
    if text is not None:
        try:
            cfg = json.loads(text)
        except json.JSONDecodeError:
            cfg = {}
        hosts = cfg.get("hosts") or []
        tcp = [h for h in hosts if isinstance(h, str) and h.startswith("tcp://")]
        if tcp and not cfg.get("tlsverify"):
            for endpoint in tcp:
                port = endpoint.rsplit(":", 1)[-1] if ":" in endpoint else "2375"
                yield _finding(
                    "docker-api-unauthenticated",
                    asset_id,
                    {"kind": "service", "host": endpoint, "port": port},
                    "critical",
                    {
                        "why": "Docker API listens on TCP with no TLS verification",
                        "endpoint": endpoint,
                        "config": _rel(daemon, root),
                    },
                )

    sock = root / "var" / "run" / "docker.sock"
    if sock.exists():
        how = _writable_by_others(mode_of(sock))
        if how:
            yield _finding(
                "docker-socket-writable",
                asset_id,
                {"kind": "file", "file": _rel(sock, root), "line": 0},
                "critical",
                {
                    "why": f"container socket is {how}; writing to it is root on the host",
                    "permission": how,
                },
            )


# ── 6. credentials nobody changed ────────────────────────────────────────────

# Pairs a real attacker tries first. Matched as user/password appearing together.
DEFAULT_PAIRS: tuple[tuple[str, str], ...] = (
    ("admin", "admin"),
    ("admin", "password"),
    ("admin", "changeme"),
    ("root", "root"),
    ("root", "toor"),
    ("guest", "guest"),
    ("postgres", "postgres"),
    ("user", "user"),
)
_USER_ASSIGN = re.compile(r"(?i)\b(?:user|username|login|admin_user)\b\s*[:=]\s*[\"']?([\w.-]+)")
_PASS_ASSIGN = re.compile(
    r"(?i)\b(?:password|passwd|pass|admin_pass)\b\s*[:=]\s*[\"']?([^\s\"',]+)"
)


def check_default_credentials(root: Path, asset_id: str, mode_of: ModeReader) -> Iterator[Finding]:
    """A username and password pair straight out of the vendor documentation.

    Reports which pair matched by NAME only, never the file's other contents.
    """
    for base in ("etc", "opt", "srv", "var/www"):
        area = root / base
        if not area.is_dir():
            continue
        for pattern in _CRED_NAMES:
            for path in sorted(area.rglob(pattern)):
                if not path.is_file():
                    continue
                text = _read(path)
                if text is None:
                    continue
                users = {m.group(1).lower() for m in _USER_ASSIGN.finditer(text)}
                passwords = {m.group(1) for m in _PASS_ASSIGN.finditer(text)}
                hits = [f"{u}/{p}" for u, p in DEFAULT_PAIRS if u in users and p in passwords]
                if hits:
                    yield _finding(
                        "default-credentials",
                        asset_id,
                        {"kind": "file", "file": _rel(path, root), "line": 0},
                        "critical",
                        {
                            "why": f"vendor default credentials still in place ({hits[0]})",
                            "pairs": hits,
                        },
                    )


# ── 7. notebook services left open ───────────────────────────────────────────

_JUPYTER_FILES = ("jupyter_server_config.py", "jupyter_notebook_config.py")


def check_notebook_exposure(root: Path, asset_id: str, mode_of: ModeReader) -> Iterator[Finding]:
    """A notebook bound to every interface with no token is remote code execution.

    The worm exploited a notebook platform on one host, and a notebook shell runs as
    whoever started it - often root.
    """
    for area in (root / "etc", root / "opt", root / "srv", root / "home"):
        if not area.is_dir():
            continue
        for name in _JUPYTER_FILES:
            for path in sorted(area.rglob(name)):
                text = _read(path)
                if text is None:
                    continue
                no_token = re.search(r"(?i)\.token\s*=\s*[\"']{2}", text) is not None
                no_password = re.search(r"(?i)\.password\s*=\s*[\"']{2}", text) is not None
                open_bind = re.search(r"(?i)\.ip\s*=\s*[\"'](0\.0\.0\.0|\*)[\"']", text) is not None
                if (no_token or no_password) and open_bind:
                    yield _finding(
                        "notebook-unauthenticated",
                        asset_id,
                        {"kind": "file", "file": _rel(path, root), "line": 0},
                        "critical",
                        {
                            "why": "notebook listens on all interfaces with no token or password",
                            "no_token": no_token,
                            "no_password": no_password,
                        },
                    )


# ── the scan ─────────────────────────────────────────────────────────────────

CHECKS: tuple[Callable[[Path, str, ModeReader], Iterator[Finding]], ...] = (
    check_cron,
    check_sudoers,
    check_service_units,
    check_credential_file_permissions,
    check_docker_exposure,
    check_default_credentials,
    check_notebook_exposure,
)


def scan_host(
    root: Path | str = "/",
    *,
    asset_id: str = "localhost",
    mode_of: ModeReader = _real_mode,
) -> list[Finding]:
    """Run every host check under `root`.

    Deterministic: same tree in, same findings out, in the same order. Sorted by
    finding_id so two runs are byte-comparable.

    A check that raises is not allowed to lose the other six - the exception is
    swallowed and that check contributes nothing. Detection failing quietly is bad,
    but detection failing *completely* because one rule hit an odd file is worse.
    """
    base = Path(root)
    found: list[Finding] = []
    for check in CHECKS:
        try:
            found.extend(check(base, asset_id, mode_of))
        except Exception:  # noqa: BLE001 - one bad rule must not sink the scan
            continue
    return sorted(found, key=lambda f: f.finding_id)


__all__ = [
    "CHECKS",
    "DEFAULT_PAIRS",
    "ModeReader",
    "check_cron",
    "check_credential_file_permissions",
    "check_default_credentials",
    "check_docker_exposure",
    "check_notebook_exposure",
    "check_service_units",
    "check_sudoers",
    "scan_host",
]
