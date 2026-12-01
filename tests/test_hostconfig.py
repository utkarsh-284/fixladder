"""Behaviour contracts for the host configuration checks.

Every check gets three tests, because a detector needs all three to be worth anything:

    1. it FIRES on the weakness            (otherwise it detects nothing)
    2. it stays QUIET on the safe version  (otherwise it cries wolf and gets switched off)
    3. it never leaks the secret it found  (otherwise it made the problem worse)

The permission bits are supplied by a fake mode reader rather than the filesystem, so
these run identically on Windows, macOS and Linux. Real POSIX modes cannot be set on
Windows, and a test that only runs on one OS is a test that stops being run.
"""

from pathlib import Path

import pytest

from fixladder.hostconfig import (
    check_credential_file_permissions,
    check_cron,
    check_default_credentials,
    check_docker_exposure,
    check_notebook_exposure,
    check_service_units,
    check_sudoers,
    scan_host,
)

SAFE = 0o600  # owner only
WORLD_W = 0o666
GROUP_W = 0o660
WORLD_R = 0o644


class Tree:
    """A fake host filesystem with declared permission bits."""

    def __init__(self, root: Path):
        self.root = root
        self.modes: dict[Path, int] = {}

    def file(self, rel: str, text: str = "", mode: int = SAFE) -> Path:
        path = self.root / rel.lstrip("/")
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
        self.modes[path.resolve()] = mode
        return path

    def mode_of(self, path: Path) -> int:
        return self.modes.get(Path(path).resolve(), SAFE)

    def scan(self, check=None):
        if check is None:
            return scan_host(self.root, asset_id="t", mode_of=self.mode_of)
        return list(check(self.root, "t", self.mode_of))


@pytest.fixture
def tree(tmp_path):
    return Tree(tmp_path)


# ── 1. cron ──────────────────────────────────────────────────────────────────


def test_cron_flags_a_root_job_whose_script_anyone_can_edit(tree):
    """The worm's strongest category: a free root shell for anyone who can write a file."""
    tree.file("/etc/crontab", "*/5 * * * * root /opt/backup/run.sh\n")
    tree.file("/opt/backup/run.sh", "#!/bin/sh\n", mode=WORLD_W)

    found = tree.scan(check_cron)
    assert len(found) == 1
    assert found[0].rule_id == "hostconfig/cron-writable-script"
    assert found[0].severity == "critical"
    assert found[0].location["file"] == "/opt/backup/run.sh"


def test_cron_is_quiet_when_the_script_is_locked_down(tree):
    tree.file("/etc/crontab", "*/5 * * * * root /opt/backup/run.sh\n")
    tree.file("/opt/backup/run.sh", "#!/bin/sh\n", mode=SAFE)
    assert tree.scan(check_cron) == []


def test_cron_ignores_jobs_that_do_not_run_as_root(tree):
    """A writable script run by an unprivileged user is not a privilege escalation."""
    tree.file("/etc/crontab", "*/5 * * * * nobody /opt/backup/run.sh\n")
    tree.file("/opt/backup/run.sh", "#!/bin/sh\n", mode=WORLD_W)
    assert tree.scan(check_cron) == []


def test_cron_reads_cron_d_as_well_as_crontab(tree):
    tree.file("/etc/cron.d/backup", "0 2 * * * root /usr/local/bin/nightly.sh\n")
    tree.file("/usr/local/bin/nightly.sh", "#!/bin/sh\n", mode=GROUP_W)
    found = tree.scan(check_cron)
    assert len(found) == 1
    assert found[0].detail["permission"] == "group-writable"


def test_cron_ignores_comments_and_environment_lines(tree):
    """A crontab is mostly not cron entries. Those must not be parsed as jobs."""
    tree.file(
        "/etc/crontab",
        "# a comment\nSHELL=/bin/sh\nPATH=/usr/bin\n\n*/5 * * * * root /opt/ok.sh\n",
    )
    tree.file("/opt/ok.sh", "", mode=SAFE)
    assert tree.scan(check_cron) == []


def test_cron_ignores_a_script_that_does_not_exist(tree):
    """A missing script cannot be edited. Reporting it would be a false alarm."""
    tree.file("/etc/crontab", "*/5 * * * * root /opt/gone.sh\n")
    assert tree.scan(check_cron) == []


# ── 2. sudo ──────────────────────────────────────────────────────────────────


def test_sudo_flags_a_nopasswd_rule(tree):
    tree.file("/etc/sudoers", "deploy ALL=(ALL) NOPASSWD: ALL\n")
    found = tree.scan(check_sudoers)
    assert len(found) == 1
    assert found[0].rule_id == "hostconfig/sudo-nopasswd"
    assert found[0].detail["principal"] == "deploy"


def test_sudo_is_quiet_when_a_password_is_required(tree):
    tree.file("/etc/sudoers", "deploy ALL=(ALL) ALL\n%admin ALL=(ALL) ALL\n")
    assert tree.scan(check_sudoers) == []


def test_sudo_reads_sudoers_d(tree):
    tree.file("/etc/sudoers.d/ci", "ci ALL=(ALL) NOPASSWD: /usr/bin/systemctl\n")
    assert len(tree.scan(check_sudoers)) == 1


def test_sudo_ignores_a_commented_rule(tree):
    """A commented rule does nothing. Flagging it trains people to ignore the tool."""
    tree.file("/etc/sudoers", "# deploy ALL=(ALL) NOPASSWD: ALL\n")
    assert tree.scan(check_sudoers) == []


def test_sudo_records_the_line_number(tree):
    tree.file("/etc/sudoers", "root ALL=(ALL) ALL\n\nci ALL=(ALL) NOPASSWD: ALL\n")
    assert tree.scan(check_sudoers)[0].location["line"] == 3


# ── 3. service units ─────────────────────────────────────────────────────────


def test_service_unit_flags_a_writable_unit(tree):
    tree.file("/etc/systemd/system/app.service", "[Service]\nExecStart=/opt/app\n", mode=WORLD_W)
    found = tree.scan(check_service_units)
    assert len(found) == 1
    assert found[0].rule_id == "hostconfig/service-unit-writable"


def test_service_unit_is_quiet_when_locked_down(tree):
    tree.file("/etc/systemd/system/app.service", "[Service]\n", mode=SAFE)
    assert tree.scan(check_service_units) == []


# ── 4. credential file permissions ───────────────────────────────────────────


def test_credential_file_flags_a_world_readable_config_with_a_password(tree):
    tree.file("/etc/app/db.conf", "host=localhost\npassword=hunter2\n", mode=WORLD_R)
    found = tree.scan(check_credential_file_permissions)
    assert len(found) == 1
    assert found[0].detail["secret_kinds"] == ["password"]
    assert found[0].detail["exposure"] == "world-readable"


def test_credential_file_never_carries_the_secret_value(tree):
    """The whole finding is serialised. The password must not be anywhere in it."""
    tree.file("/etc/app/db.conf", "password=SuperSecret123\napi_key=AKIAEXAMPLE\n", mode=WORLD_R)
    blob = tree.scan(check_credential_file_permissions)[0].to_json()
    assert "SuperSecret123" not in blob
    assert "AKIAEXAMPLE" not in blob


def test_credential_file_is_quiet_when_only_the_owner_can_read_it(tree):
    """Secrets in a config are normal. Secrets everyone can read are not."""
    tree.file("/etc/app/db.conf", "password=hunter2\n", mode=SAFE)
    assert tree.scan(check_credential_file_permissions) == []


def test_credential_file_is_quiet_for_a_readable_config_with_no_secrets(tree):
    tree.file("/etc/app/site.conf", "listen=8080\nworkers=4\n", mode=WORLD_R)
    assert tree.scan(check_credential_file_permissions) == []


# ── 5. container exposure ────────────────────────────────────────────────────


def test_docker_flags_a_tcp_api_with_no_tls(tree):
    tree.file("/etc/docker/daemon.json", '{"hosts": ["tcp://0.0.0.0:2375"]}')
    found = tree.scan(check_docker_exposure)
    assert len(found) == 1
    assert found[0].rule_id == "hostconfig/docker-api-unauthenticated"
    assert found[0].location == {"kind": "service", "host": "tcp://0.0.0.0:2375", "port": "2375"}


def test_docker_is_quiet_when_tls_is_verified(tree):
    tree.file("/etc/docker/daemon.json", '{"hosts": ["tcp://0.0.0.0:2376"], "tlsverify": true}')
    assert tree.scan(check_docker_exposure) == []


def test_docker_is_quiet_for_a_socket_only_daemon(tree):
    tree.file("/etc/docker/daemon.json", '{"hosts": ["unix:///var/run/docker.sock"]}')
    assert tree.scan(check_docker_exposure) == []


def test_docker_flags_a_world_writable_socket(tree):
    tree.file("/var/run/docker.sock", "", mode=WORLD_W)
    found = tree.scan(check_docker_exposure)
    assert len(found) == 1
    assert found[0].rule_id == "hostconfig/docker-socket-writable"


def test_docker_survives_a_malformed_config(tree):
    """Real machines have broken files. A parse error must not sink the check."""
    tree.file("/etc/docker/daemon.json", "{not json at all")
    assert tree.scan(check_docker_exposure) == []


# ── 6. default credentials ───────────────────────────────────────────────────


def test_default_credentials_are_flagged(tree):
    tree.file("/etc/app/config.ini", "username = admin\npassword = admin\n")
    found = tree.scan(check_default_credentials)
    assert len(found) == 1
    assert found[0].detail["pairs"] == ["admin/admin"]


def test_a_changed_password_is_not_flagged(tree):
    """The check is about defaults, not about any password being present."""
    tree.file("/etc/app/config.ini", "username = admin\npassword = 7Gk!x2Qp\n")
    assert tree.scan(check_default_credentials) == []


def test_a_default_password_with_a_different_user_is_not_flagged(tree):
    """Both halves of the pair must match, or every 'password' string would fire."""
    tree.file("/etc/app/config.ini", "username = svc_billing\npassword = guest\n")
    assert tree.scan(check_default_credentials) == []


# ── 7. notebook exposure ─────────────────────────────────────────────────────


def test_notebook_open_to_the_world_with_no_token_is_flagged(tree):
    tree.file(
        "/opt/nb/jupyter_server_config.py",
        "c.ServerApp.ip = '0.0.0.0'\nc.ServerApp.token = ''\n",
    )
    found = tree.scan(check_notebook_exposure)
    assert len(found) == 1
    assert found[0].rule_id == "hostconfig/notebook-unauthenticated"


def test_notebook_with_a_token_is_not_flagged(tree):
    tree.file(
        "/opt/nb/jupyter_server_config.py",
        "c.ServerApp.ip = '0.0.0.0'\nc.ServerApp.token = 'a-real-token'\n",
    )
    assert tree.scan(check_notebook_exposure) == []


def test_notebook_bound_to_localhost_is_not_flagged(tree):
    """No token on a loopback-only notebook is a normal local setup."""
    tree.file(
        "/opt/nb/jupyter_server_config.py",
        "c.ServerApp.ip = '127.0.0.1'\nc.ServerApp.token = ''\n",
    )
    assert tree.scan(check_notebook_exposure) == []


# ── the whole scan ───────────────────────────────────────────────────────────


def plant_everything(tree: Tree) -> None:
    """One of each weakness, matching the FakeCorp list in IMPLEMENTATION-PLAN.md."""
    tree.file("/etc/crontab", "*/5 * * * * root /opt/backup/run.sh\n")
    tree.file("/opt/backup/run.sh", "#!/bin/sh\n", mode=WORLD_W)
    tree.file("/etc/sudoers", "deploy ALL=(ALL) NOPASSWD: ALL\n")
    tree.file("/etc/systemd/system/app.service", "[Service]\n", mode=WORLD_W)
    tree.file("/etc/app/db.conf", "password=hunter2\n", mode=WORLD_R)
    tree.file("/etc/docker/daemon.json", '{"hosts": ["tcp://0.0.0.0:2375"]}')
    tree.file("/etc/svc/config.ini", "username = admin\npassword = admin\n")
    tree.file(
        "/opt/nb/jupyter_server_config.py",
        "c.ServerApp.ip = '0.0.0.0'\nc.ServerApp.token = ''\n",
    )


def test_a_fully_vulnerable_host_produces_one_finding_per_weakness(tree):
    plant_everything(tree)
    rules = {f.rule_id for f in tree.scan()}
    assert rules == {
        "hostconfig/cron-writable-script",
        "hostconfig/sudo-nopasswd",
        "hostconfig/service-unit-writable",
        "hostconfig/credentials-readable",
        "hostconfig/docker-api-unauthenticated",
        "hostconfig/default-credentials",
        "hostconfig/notebook-unauthenticated",
    }


def test_a_clean_host_produces_nothing(tree):
    """The false-alarm test. A scanner that cries wolf gets switched off."""
    tree.file("/etc/crontab", "*/5 * * * * root /opt/backup/run.sh\n")
    tree.file("/opt/backup/run.sh", "#!/bin/sh\n", mode=SAFE)
    tree.file("/etc/sudoers", "deploy ALL=(ALL) ALL\n")
    tree.file("/etc/systemd/system/app.service", "[Service]\n", mode=SAFE)
    tree.file("/etc/app/db.conf", "password=7Gk!x2Qp\n", mode=SAFE)
    tree.file("/etc/docker/daemon.json", '{"hosts": ["unix:///var/run/docker.sock"]}')
    tree.file("/etc/svc/config.ini", "username = svc\npassword = 7Gk!x2Qp\n")
    tree.file(
        "/opt/nb/jupyter_server_config.py",
        "c.ServerApp.ip = '127.0.0.1'\nc.ServerApp.token = 'real'\n",
    )
    assert tree.scan() == []


def test_an_empty_host_produces_nothing_and_does_not_raise(tree):
    assert tree.scan() == []


def test_every_finding_validates_and_explains_itself(tree):
    plant_everything(tree)
    for f in tree.scan():
        f.validate()
        assert f.source == "hostconfig"
        assert f.detail.get("why"), f"{f.rule_id} has no explanation"
        assert f.reachable is None, "a config states intent, never observed reachability"


def test_scanning_the_same_host_twice_gives_identical_findings(tree):
    """Determinism. Two runs must be byte-comparable, or the ledger sees churn."""
    plant_everything(tree)
    first = [f.to_dict() for f in tree.scan()]
    for _ in range(3):
        assert [f.to_dict() for f in tree.scan()] == first


def test_findings_come_back_sorted_by_id(tree):
    """scan_host documents this, so it needs a test.

    Determinism alone does not cover it: the unsorted order is stable too, just
    stable in a different arrangement. Only an explicit sort assertion catches a
    dropped sort - which is exactly what the mutation check found.
    """
    plant_everything(tree)
    ids = [f.finding_id for f in tree.scan()]
    assert ids == sorted(ids)


def test_findings_are_stable_ids_across_scans(tree):
    plant_everything(tree)
    a = {f.finding_id for f in tree.scan()}
    b = {f.finding_id for f in tree.scan()}
    assert a == b and len(a) == 7


def test_one_broken_check_does_not_lose_the_others(tree, monkeypatch):
    """Detection failing quietly is bad. Detection failing completely is worse."""
    import fixladder.hostconfig as hc

    def exploding(*_args, **_kw):
        raise RuntimeError("this rule hit an odd file")

    monkeypatch.setattr(hc, "CHECKS", (exploding, *hc.CHECKS))
    plant_everything(tree)
    assert len(scan_host(tree.root, asset_id="t", mode_of=tree.mode_of)) == 7
