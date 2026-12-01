"""Behaviour contracts for the Finding schema.

The schema is the interface every later phase plugs into, so these tests guard the three
properties that make it worth having: stable identity, enforced "not computed", and
required provenance.
"""

import dataclasses

import pytest

from fixladder.finding import (
    Finding,
    InvalidFinding,
    Provenance,
    canonical_location,
    make_finding_id,
)

PROV = Provenance(scanner="test", scanner_version="1")


def make(**over):
    kwargs = dict(
        source="osv",
        rule_id="dependency/PyPI/requests",
        asset_id="asset-1",
        location={
            "kind": "package",
            "manifest": "requirements.txt",
            "package": "requests",
            "version": "2.0.0",
        },
        provenance=PROV,
    )
    kwargs.update(over)
    return Finding(**kwargs)


# ── identity ─────────────────────────────────────────────────────────────────


def test_same_weakness_in_same_place_gets_the_same_id():
    """The contract the ledger depends on: one finding, one id, every run."""
    assert make().finding_id == make().finding_id


def test_id_is_stable_across_processes():
    """Derived from a content hash, not from memory addresses or insertion order."""
    expected = make_finding_id(
        "asset-1",
        "dependency/PyPI/requests",
        {
            "kind": "package",
            "manifest": "requirements.txt",
            "package": "requests",
            "version": "2.0.0",
        },
    )
    assert make().finding_id == expected
    assert len(expected) == 16


def test_id_does_not_depend_on_location_key_order():
    """Two dicts with the same content in a different order are the same location."""
    a = make(location={"kind": "package", "manifest": "r.txt", "package": "x", "version": "1"})
    b = make(location={"version": "1", "package": "x", "manifest": "r.txt", "kind": "package"})
    assert a.finding_id == b.finding_id


@pytest.mark.parametrize(
    "field,value",
    [
        ("asset_id", "asset-2"),
        ("rule_id", "dependency/PyPI/urllib3"),
    ],
)
def test_changing_an_identity_field_changes_the_id(field, value):
    assert make(**{field: value}).finding_id != make().finding_id


def test_different_version_is_a_different_finding():
    """Upgrading a package does not inherit the old version's identity."""
    v1 = make(location={"kind": "package", "manifest": "r.txt", "package": "x", "version": "1.0.0"})
    v2 = make(location={"kind": "package", "manifest": "r.txt", "package": "x", "version": "2.0.0"})
    assert v1.finding_id != v2.finding_id


def test_descriptive_extras_in_location_do_not_change_the_id():
    """Enriching a finding later must not change what it IS.

    Only the fields named in LOCATION_KINDS take part in identity, so adding a label or
    a summary is safe.
    """
    plain = make(location={"kind": "file", "file": "a.py", "line": 3})
    rich = make(
        location={"kind": "file", "file": "a.py", "line": 3, "label": "extra", "why": "explanation"}
    )
    assert plain.finding_id == rich.finding_id


def test_finding_id_cannot_be_set_by_hand():
    """Supplying an id would let two different weaknesses share an identity."""
    with pytest.raises(InvalidFinding, match="derived"):
        make(finding_id="deadbeefdeadbeef")


def test_supplying_the_correct_id_is_accepted():
    """Round-tripping through to_dict/from_dict must not be blocked."""
    f = make()
    assert Finding.from_dict(f.to_dict()).finding_id == f.finding_id


def test_unknown_location_kind_is_rejected():
    with pytest.raises(InvalidFinding, match="location kind"):
        make(location={"kind": "telepathy", "file": "a.py"})


def test_canonical_location_is_deterministic():
    loc = {"kind": "service", "host": "h1", "port": 8080}
    assert canonical_location(loc) == canonical_location(dict(loc))


# ── "not computed" is a real value ───────────────────────────────────────────


def test_reachable_defaults_to_not_computed():
    """A scanner that cannot prove reachability must leave it unknown."""
    assert make().reachable is None


@pytest.mark.parametrize("value", ["unknown", "yes", 0, 1, "", "false"])
def test_reachable_rejects_anything_that_is_not_a_bool_or_none(value):
    """The rule that stops a guess being smuggled in as a value."""
    with pytest.raises(InvalidFinding, match="reachable"):
        make(reachable=value)


@pytest.mark.parametrize("value", [True, False, None])
def test_reachable_accepts_exactly_three_values(value):
    assert make(reachable=value).reachable is value


# ── provenance is required ───────────────────────────────────────────────────


def test_provenance_is_required():
    with pytest.raises(InvalidFinding, match="provenance"):
        make(provenance=None)


def test_provenance_needs_scanner_and_version():
    with pytest.raises(InvalidFinding, match="scanner"):
        make(provenance=Provenance(scanner="", scanner_version="1"))
    with pytest.raises(InvalidFinding, match="scanner"):
        make(provenance=Provenance(scanner="x", scanner_version=""))


def test_model_fields_stay_empty_for_deterministic_sources():
    """Nothing deterministic may claim a model touched it."""
    f = make()
    assert f.provenance.model is None
    assert f.provenance.prompt_version is None


# ── vocabularies ─────────────────────────────────────────────────────────────


@pytest.mark.parametrize("bad", ["nmap", "guesswork", "", "OSV"])
def test_unknown_source_is_rejected(bad):
    with pytest.raises(InvalidFinding, match="source"):
        make(source=bad)


@pytest.mark.parametrize("bad", ["found", "OPEN", "closed", ""])
def test_unknown_state_is_rejected(bad):
    with pytest.raises(InvalidFinding, match="state"):
        make(state=bad)


def test_new_findings_start_in_found():
    assert make().state == "FOUND"


@pytest.mark.parametrize("bad", ["severe", "P1", ""])
def test_unknown_severity_is_rejected(bad):
    with pytest.raises(InvalidFinding, match="severity"):
        make(severity=bad)


@pytest.mark.parametrize("bad", [-0.1, 1.1, "0.5", True])
def test_epss_must_be_a_probability(bad):
    with pytest.raises(InvalidFinding, match="epss"):
        make(epss=bad)


@pytest.mark.parametrize("good", [0.0, 0.5, 1.0, None])
def test_epss_accepts_valid_probabilities(good):
    assert make(epss=good).epss == good


def test_kev_must_be_a_bool():
    with pytest.raises(InvalidFinding, match="kev"):
        make(kev="yes")


# ── evolve ───────────────────────────────────────────────────────────────────


def test_evolve_changes_state_without_changing_identity():
    f = make()
    later = f.evolve(state="CONFIRMED")
    assert later.state == "CONFIRMED"
    assert later.finding_id == f.finding_id
    assert f.state == "FOUND", "the original must be untouched"


@pytest.mark.parametrize("field", ["finding_id", "asset_id", "rule_id", "location"])
def test_evolve_refuses_to_change_identity(field):
    """A changed identity is a different finding, not an evolved one."""
    with pytest.raises(InvalidFinding, match="identity"):
        make().evolve(**{field: "anything"})


def test_evolve_still_validates():
    with pytest.raises(InvalidFinding):
        make().evolve(reachable="probably")


# ── serialisation ────────────────────────────────────────────────────────────


def test_round_trip_preserves_everything():
    f = make(
        severity="high",
        epss=0.42,
        kev=True,
        reachable=False,
        state="CONFIRMED",
        detail={"cves": ["CVE-1"]},
    )
    assert Finding.from_dict(f.to_dict()).to_dict() == f.to_dict()


def test_serialisation_key_order_is_stable():
    """Unstable serialisation of the same data breaks prompt caches.

    See docs/HARNESS-PRACTICES.md 6 - deterministic serialisation is a cache requirement,
    not a formatting preference.
    """
    a = make(detail={"z": 1, "a": 2}, location={"kind": "file", "line": 1, "file": "x.py"})
    b = make(detail={"a": 2, "z": 1}, location={"file": "x.py", "kind": "file", "line": 1})
    assert a.to_json() == b.to_json()


def test_a_finding_is_immutable():
    """Findings are evidence. Changing one in place would lose the history."""
    f = make()
    with pytest.raises(dataclasses.FrozenInstanceError):
        f.state = "DONE"
