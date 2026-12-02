"""Behaviour contracts for build_actions — the backtested prioritisation core.

These tests assert how inputs RELATE to outputs. They never freeze a current value,
because a snapshot test would pass while the ranking silently changed meaning.

build_actions collapses raw findings into ranked upgrade actions. Its rank ladder:

    0  confirmed exploited (CISA KEV)      — outranks everything
    1  auth/crypto, attacker-facing input, or high EPSS
    2  ten or more advisories on one component
    3  routine hygiene
    4  build tooling only

Sort order is (rank asc, max_epss desc, n_cves desc).
"""

import pytest

from fixladder.security_pipeline import build_actions

# ── helpers ──────────────────────────────────────────────────────────────────


def finding(
    package,
    version="1.0.0",
    ecosystem="PyPI",
    dev_only=False,
    cves=("CVE-2024-0001",),
    fixed_in=("2.0.0",),
):
    """One raw advisory hit, in the shape stage_dependencies produces."""
    return {
        "package": package,
        "version": version,
        "ecosystem": ecosystem,
        "dev_only": dev_only,
        "cves": list(cves),
        "fixed_in": list(fixed_in),
    }


def only(actions):
    assert len(actions) == 1, f"expected one action, got {len(actions)}"
    return actions[0]


NO_LIVE = None
NO_CSP = {"headers_missing": [{"header": "content-security-policy"}]}
NO_HSTS = {"headers_missing": [{"header": "strict-transport-security"}]}


# ── the rank ladder ──────────────────────────────────────────────────────────


def test_kev_outranks_everything_including_dev_only():
    """A confirmed-exploited flaw is rank 0 even in build-only tooling.

    This is the contract that matters most: KEV is checked before dev_only, so
    "it's only a dev dependency" can never demote a flaw known to be under attack.
    """
    f = finding("some-build-tool", dev_only=True, cves=["CVE-2021-44228"])
    a = only(build_actions([f], epss_map={}, kev_map={"CVE-2021-44228": {}}, live=NO_LIVE))
    assert a["rank"] == 0
    assert a["in_kev"] == ["CVE-2021-44228"]


def test_kev_beats_high_epss_in_ordering():
    """Two findings, one KEV and one with near-certain EPSS. KEV sorts first."""
    kev_pkg = finding("pkg-kev", cves=["CVE-2000-0001"])
    epss_pkg = finding("pkg-epss", cves=["CVE-2000-0002"])
    actions = build_actions(
        [epss_pkg, kev_pkg],
        epss_map={"CVE-2000-0002": 0.99},
        kev_map={"CVE-2000-0001": {}},
        live=NO_LIVE,
    )
    assert actions[0]["package"] == "pkg-kev"
    assert actions[0]["rank"] < actions[1]["rank"]


def test_dev_only_is_ranked_below_production():
    """Identical findings differ only by dev_only. Production must rank higher."""
    prod = finding("prod-pkg")
    dev = finding("dev-pkg", dev_only=True)
    actions = build_actions([prod, dev], epss_map={}, kev_map={}, live=NO_LIVE)
    by_pkg = {a["package"]: a for a in actions}
    assert by_pkg["dev-pkg"]["rank"] > by_pkg["prod-pkg"]["rank"]


def test_auth_critical_package_is_escalated():
    """An auth/crypto package outranks a package with no special context."""
    auth = finding("pyjwt")
    plain = finding("some-random-lib")
    actions = build_actions([auth, plain], epss_map={}, kev_map={}, live=NO_LIVE)
    by_pkg = {a["package"]: a for a in actions}
    assert by_pkg["pyjwt"]["rank"] < by_pkg["some-random-lib"]["rank"]
    assert by_pkg["pyjwt"]["context"] == "authentication / crypto"


def test_attacker_facing_package_is_escalated():
    """A package that parses anonymous user input outranks routine hygiene."""
    parser = finding("pypdf")
    plain = finding("some-random-lib")
    actions = build_actions([parser, plain], epss_map={}, kev_map={}, live=NO_LIVE)
    by_pkg = {a["package"]: a for a in actions}
    assert by_pkg["pypdf"]["rank"] < by_pkg["some-random-lib"]["rank"]


@pytest.mark.parametrize("score,expect_escalated", [(0.9, True), (0.5, True), (0.49, False)])
def test_epss_escalates_at_the_documented_threshold(score, expect_escalated):
    """EPSS at or above 0.5 escalates. Below it does not.

    Asserted as a relationship to the unscored baseline, so the test still means
    something if the threshold is deliberately retuned.
    """
    scored = finding("pkg-a", cves=["CVE-2000-0001"])
    baseline = finding("pkg-b", cves=["CVE-2000-0002"])
    actions = build_actions(
        [scored, baseline], epss_map={"CVE-2000-0001": score}, kev_map={}, live=NO_LIVE
    )
    by_pkg = {a["package"]: a for a in actions}
    if expect_escalated:
        assert by_pkg["pkg-a"]["rank"] < by_pkg["pkg-b"]["rank"]
    else:
        assert by_pkg["pkg-a"]["rank"] == by_pkg["pkg-b"]["rank"]


def test_many_advisories_on_one_component_is_escalated():
    """Ten or more CVEs on one component outranks routine hygiene, below the urgent tiers."""
    many = finding("pkg-many", cves=[f"CVE-2000-{i:04d}" for i in range(12)])
    one = finding("pkg-one", cves=["CVE-2000-9999"])
    actions = build_actions([many, one], epss_map={}, kev_map={}, live=NO_LIVE)
    by_pkg = {a["package"]: a for a in actions}
    assert by_pkg["pkg-many"]["rank"] < by_pkg["pkg-one"]["rank"]
    assert by_pkg["pkg-many"]["n_cves"] == 12


# ── grouping: 316 advisories into 17 upgrades ──────────────────────────────────


def test_advisories_against_one_package_version_collapse_into_one_action():
    """Three advisories on the same package+version produce ONE action, not three.

    This is the behaviour behind "316 advisories became 17 upgrades" on the demo app —
    the thing that makes the output actionable rather than a list.
    """
    findings = [
        finding("requests", cves=["CVE-2000-0001"], fixed_in=["2.1.0"]),
        finding("requests", cves=["CVE-2000-0002"], fixed_in=["2.2.0"]),
        finding("requests", cves=["CVE-2000-0003"], fixed_in=["2.3.0"]),
    ]
    a = only(build_actions(findings, epss_map={}, kev_map={}, live=NO_LIVE))
    assert a["advisories"] == 3
    assert a["n_cves"] == 3


def test_same_package_at_different_versions_stays_separate():
    """Two installed versions of one package are two distinct upgrade decisions."""
    findings = [finding("requests", version="1.0.0"), finding("requests", version="2.0.0")]
    actions = build_actions(findings, epss_map={}, kev_map={}, live=NO_LIVE)
    assert len(actions) == 2


def test_duplicate_cves_are_deduplicated():
    """The same CVE reported by two advisories is counted once."""
    findings = [
        finding("requests", cves=["CVE-2000-0001"]),
        finding("requests", cves=["CVE-2000-0001", "CVE-2000-0002"]),
    ]
    a = only(build_actions(findings, epss_map={}, kev_map={}, live=NO_LIVE))
    assert a["n_cves"] == 2
    assert a["cves"] == ["CVE-2000-0001", "CVE-2000-0002"]


# ── upgrade target: the version-branch trap ──────────────────────────────────


def test_upgrade_target_satisfies_every_advisory_not_just_the_first():
    """THE version-branch trap, and the reason this function exists.

    Advisory A is fixed in 1.2.0. Advisory B is fixed in 3.0.0. Upgrading to 1.2.0
    would close A and silently leave B open. The target must be 3.0.0.
    """
    findings = [
        finding("pkg", version="1.0.0", cves=["CVE-2000-0001"], fixed_in=["1.2.0"]),
        finding("pkg", version="1.0.0", cves=["CVE-2000-0002"], fixed_in=["3.0.0"]),
    ]
    a = only(build_actions(findings, epss_map={}, kev_map={}, live=NO_LIVE))
    assert a["upgrade_to"] == "3.0.0"


def test_upgrade_target_picks_the_lowest_sufficient_fix_per_advisory():
    """Within one advisory, prefer the smallest jump that fixes it.

    Fixes at 1.2.0 and 9.9.9 both work; 1.2.0 is chosen because a smaller upgrade is
    less likely to break the build.
    """
    f = finding("pkg", version="1.0.0", fixed_in=["1.2.0", "9.9.9"])
    a = only(build_actions([f], epss_map={}, kev_map={}, live=NO_LIVE))
    assert a["upgrade_to"] == "1.2.0"


def test_upgrade_target_ignores_fixes_at_or_below_installed_version():
    """A 'fix' not newer than what is installed is not a fix."""
    f = finding("pkg", version="5.0.0", fixed_in=["1.0.0", "5.0.0"])
    a = only(build_actions([f], epss_map={}, kev_map={}, live=NO_LIVE))
    assert a["upgrade_to"] == "no fix published"


def test_upgrade_target_says_so_when_no_fix_exists():
    """An empty fix list must say so plainly, never guess a version."""
    f = finding("pkg", version="1.0.0", fixed_in=[])
    a = only(build_actions([f], epss_map={}, kev_map={}, live=NO_LIVE))
    assert a["upgrade_to"] == "no fix published"


def test_unparseable_versions_do_not_crash():
    """Real manifests contain junk versions. They must degrade, not raise."""
    f = finding("pkg", version="not-a-version", fixed_in=["also-junk", "2.0.0"])
    a = only(build_actions([f], epss_map={}, kev_map={}, live=NO_LIVE))
    assert a["upgrade_to"] == "no fix published"


# ── live-site amplifiers ─────────────────────────────────────────────────────


def test_missing_csp_escalates_an_xss_capable_package():
    """Same finding, with and without a Content-Security-Policy on the live site.

    No CSP means an XSS bug is less contained, so it must not rank lower than with one.
    """
    f = finding("dompurify", ecosystem="npm")
    with_csp = only(build_actions([f], epss_map={}, kev_map={}, live={"headers_missing": []}))
    without = only(build_actions([f], epss_map={}, kev_map={}, live=NO_CSP))
    assert without["rank"] <= with_csp["rank"]
    assert any("Content-Security-Policy" in r for r in without["amplifiers"])


def test_missing_csp_does_not_escalate_dev_only_packages():
    """A build-time package cannot be exploited through the live site."""
    f = finding("dompurify", ecosystem="npm", dev_only=True)
    a = only(build_actions([f], epss_map={}, kev_map={}, live=NO_CSP))
    assert a["amplifiers"] == []


def test_missing_hsts_explains_itself_without_changing_rank():
    """HSTS adds context for auth packages but is not itself a reason to reprioritise."""
    f = finding("pyjwt")
    baseline = only(build_actions([f], epss_map={}, kev_map={}, live={"headers_missing": []}))
    with_note = only(build_actions([f], epss_map={}, kev_map={}, live=NO_HSTS))
    assert with_note["rank"] == baseline["rank"]
    assert any("HSTS" in r for r in with_note["amplifiers"])


# ── output contract ──────────────────────────────────────────────────────────


def test_every_action_explains_itself():
    """No action may reach a report without a plain-language reason.

    Explainability is a stated product guarantee, not a nicety.
    """
    findings = [
        finding("pyjwt"),
        finding("dev-tool", dev_only=True),
        finding("pkg-kev", cves=["CVE-2000-0001"]),
        finding("plain-lib"),
    ]
    actions = build_actions(findings, epss_map={}, kev_map={"CVE-2000-0001": {}}, live=NO_LIVE)
    for a in actions:
        assert a["why"], f"{a['package']} has no explanation"
        assert isinstance(a["why"], str)


def test_results_are_sorted_by_rank_then_epss_then_cve_count():
    """The documented sort order, asserted as a monotonic sequence."""
    findings = [
        finding("low", cves=["CVE-2000-0005"]),
        finding("kev", cves=["CVE-2000-0001"]),
        finding("dev", dev_only=True, cves=["CVE-2000-0004"]),
        finding("hot", cves=["CVE-2000-0002"]),
    ]
    actions = build_actions(
        findings,
        epss_map={"CVE-2000-0002": 0.95},
        kev_map={"CVE-2000-0001": {}},
        live=NO_LIVE,
    )
    keys = [(a["rank"], -(a["max_epss"] or 0), -a["n_cves"]) for a in actions]
    assert keys == sorted(keys), "actions are not in documented sort order"


def test_empty_input_returns_empty_output():
    """No findings is a valid state and must not raise."""
    assert build_actions([], epss_map={}, kev_map={}, live=NO_LIVE) == []


def test_same_input_produces_same_output():
    """Determinism. A verdict that changes between identical runs is not auditable."""
    findings = [finding("pyjwt"), finding("pypdf"), finding("plain-lib")]
    kwargs = dict(epss_map={"CVE-2024-0001": 0.7}, kev_map={}, live=NO_CSP)
    first = build_actions(findings, **kwargs)
    for _ in range(5):
        assert build_actions(findings, **kwargs) == first
