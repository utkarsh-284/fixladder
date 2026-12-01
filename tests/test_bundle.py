"""Behaviour contracts for change requests and evidence bundles.

Phase 9. Nothing here needs Semgrep, a model or the network: a bundle is assembled from
recorded facts, and that is exactly the property being tested.

The contracts that carry this phase:

  1. **A reviewer needs no access to the code.** The diff is inline. A path is not
     evidence.
  2. **A gap is printed, never dropped.** Four green rows with a silent fifth is a
     document in which every statement is true and the whole is misleading.
  3. **A bundle never carries a secret.** It is made to be pasted into a ticket.
  4. **Two bundles from the same facts are byte-identical.** An audit record that drifts
     cannot be diffed or trusted.
  5. Nothing in it is written by a model, and where a model contributed it is named.
"""

import json

import pytest

from fixladder.bundle import (
    BUNDLE_VERSION,
    REDACTED_SOURCES,
    ChangeRequest,
    build,
    build_from_layers,
    stable,
    write,
)
from fixladder.finding import Finding, Provenance
from fixladder.ladder import LayerResult
from fixladder.ledger import Actor, Ledger

VULNERABLE = '''\
"""User lookup."""


def find_user(cur, name):
    cur.execute("SELECT * FROM users WHERE name = '" + name + "'")
'''

FIXED = '''\
"""User lookup."""


def find_user(cur, name):
    cur.execute("SELECT * FROM users WHERE name = ?", (name,))
'''


def finding(source="semgrep", rule_id="semgrep/sqli-dynamic-query", **kw):
    return Finding(
        source=source,
        rule_id=rule_id,
        asset_id="sample-app",
        location=kw.pop("location", {"kind": "file", "file": "app/users.py", "line": 5}),
        provenance=Provenance(scanner="fixladder.sast", scanner_version="1", ruleset_hash="abc123"),
        severity=kw.pop("severity", "high"),
        detail=kw.pop("detail", {"why": "SQL query built from a dynamic string"}),
        **kw,
    )


def layers(*, l3=True, l5=None):
    out = [
        LayerResult(1, "builds", True, "compiles and imports cleanly"),
        LayerResult(2, "warning gone", True, "rule silent, nothing deleted"),
    ]
    if l3 is None:
        out.append(
            LayerResult(3, "tests pass", None, "this project has no test suite", blocking=False)
        )
    else:
        out.append(LayerResult(3, "tests pass", l3, "1 passed in 0.02s"))
    out.append(LayerResult(4, "trigger replay", True, "the attack no longer works"))
    if l5 is not None:
        out.append(LayerResult(5, "second opinion", l5, "an opinion", blocking=False))
    return out


def request(**kw):
    kw.setdefault("original", VULNERABLE)
    kw.setdefault("proposed", FIXED)
    kw.setdefault("model", "gpt-oss:20b")
    kw.setdefault("prompt_version", "phase5-single-v1")
    found = kw.pop("finding", None) or finding()
    given = kw.pop("layers", None)
    return build_from_layers(found, given if given is not None else layers(), **kw)


# ── the reviewer needs no access to the code ─────────────────────────────────


def test_the_diff_is_inline_because_a_path_is_not_evidence():
    text = request().to_markdown()
    assert "```diff" in text
    assert '-    cur.execute("SELECT * FROM users WHERE name = \'" + name + "\'")' in text
    assert '+    cur.execute("SELECT * FROM users WHERE name = ?", (name,))' in text


def test_every_layer_appears_with_its_verdict():
    text = request(layers=layers(l5=None)).to_markdown()
    for number in (1, 2, 3, 4):
        assert f"L{number}" in text


def test_the_reviewer_is_asked_a_decision():
    text = request().to_markdown()
    assert "Approve" in text and "Reject" in text


def test_provenance_names_the_scanner_and_the_ruleset():
    text = request().to_markdown()
    assert "fixladder.sast" in text
    assert "abc123" in text


def test_the_finding_itself_is_explained_not_just_named():
    text = request().to_markdown()
    assert "SQL query built from a dynamic string" in text
    assert "app/users.py" in text


def test_a_package_finding_says_where_without_a_file():
    """An OSV finding has no line number. The bundle still has to say what and where."""
    package = finding(
        source="osv",
        rule_id="osv/CVE-2024-53981",
        location={
            "kind": "package",
            "manifest": "requirements.txt",
            "package": "python-multipart",
            "version": "0.0.9",
        },
        detail={"why": "denial of service", "fixed_in": "0.0.18", "aliases": ["GHSA-59g5"]},
    )
    text = build_from_layers(package, layers(), original="", proposed="").to_markdown()
    assert "python-multipart" in text
    assert "0.0.18" in text
    assert "GHSA-59g5" in text


# ── gaps are printed, never dropped ──────────────────────────────────────────


def gaps_section(text: str) -> str:
    """Just the "what we did NOT check" part, which is what a reviewer skims for."""
    _, _, rest = text.partition("## What we did NOT check")
    return rest


def test_a_layer_that_could_not_run_is_shown_as_not_proven():
    text = request(layers=layers(l3=None)).to_markdown()
    assert "NOT PROVEN" in text
    assert "no test suite" in text


def test_an_unproven_layer_reaches_the_gaps_section_not_just_the_table():
    """Both places, and the gaps section is the one that matters.

    A mutation deleting the unproven-layer branch of `gaps()` survived, because the
    layer is still listed in the results TABLE with a NOT PROVEN mark - so assertions
    against the whole document passed through a different code path. A reviewer skimming
    "what we did NOT check" would have seen nothing.
    """
    body = request(layers=layers(l3=None))
    assert any("tests pass" in gap for gap in body.gaps())
    assert "no test suite" in gaps_section(body.to_markdown())


def test_an_unrun_layer_is_listed_as_never_reached():
    """Layer 5 absent from the results is still absent from the evidence."""
    body = request(layers=layers(l5=None))
    assert any("never reached" in gap for gap in body.gaps())
    assert "never reached" in body.to_markdown()


def test_uncomputed_reachability_is_a_gap_not_a_silence():
    body = request()
    assert any("Reachability" in gap for gap in body.gaps())
    assert "not computed" in body.to_markdown()


def test_a_bundle_with_no_verdict_says_nothing_was_proven():
    body = build(finding(), original=VULNERABLE, proposed=FIXED)
    assert body.accepted is False
    text = body.to_markdown()
    assert "ladder was not run" in text


def test_every_gap_reaches_the_gaps_section():
    """The failure to avoid: a true table with a missing row.

    Asserted against the gaps SECTION, and with the expected count pinned, so a shorter
    gaps() list cannot make this pass by having less to check.
    """
    body = request(layers=layers(l3=None, l5=None))
    section = gaps_section(body.to_markdown())
    found = body.gaps()
    assert len(found) == 3, f"expected L3 unproven, L5 never reached, reachability: {found}"
    for gap in found:
        assert gap.split(":")[0] in section


def test_the_document_says_what_a_machine_cannot_judge():
    """The reviewer has to know what they are FOR, or they rubber-stamp."""
    text = request().to_markdown()
    assert "proportionate" in text


# ── a bundle never carries a secret ──────────────────────────────────────────

SECRET = "AKIAIOSFODNN7EXAMPLE"


def secret_request():
    return build(
        finding(
            source="secrets",
            rule_id="secrets/aws-access-key",
            severity="critical",
            detail={"why": "an AWS access key is committed"},
        ),
        original=f'KEY = "{SECRET}"\n',
        proposed='KEY = os.environ["AWS_ACCESS_KEY_ID"]\n',
    )


def test_a_secret_never_appears_in_the_markdown():
    """A bundle is made to be pasted into a ticket, and a ticket is forever."""
    assert SECRET not in secret_request().to_markdown()


def test_a_secret_never_appears_in_the_json_either():
    assert SECRET not in json.dumps(secret_request().to_dict())


def test_a_withheld_patch_says_why_it_is_withheld():
    text = secret_request().to_markdown()
    assert "withheld" in text
    assert "line(s) added" in text, "the reviewer still needs the shape of the change"


def test_an_ordinary_finding_is_not_redacted():
    assert request().redacted is False
    assert "secrets" in REDACTED_SOURCES


# ── an audit record does not drift ───────────────────────────────────────────


def test_two_bundles_from_the_same_facts_are_identical():
    one, two = request(), request()
    a = one.to_markdown().replace(one.created_at, "T").replace(one.bundle_id, "ID")
    b = two.to_markdown().replace(two.created_at, "T").replace(two.bundle_id, "ID")
    assert a == b


def test_run_to_run_timing_is_normalised_out():
    """Found by the eval's own determinism check: pytest said 0.02s, then 0.03s.

    A duration is telemetry, not evidence about the fix. Leaving it in means every
    re-render of the same decision looks like a change.
    """
    assert stable("1 passed in 0.02s") == stable("1 passed in 0.03s")
    assert "<duration>" in stable("1 passed in 0.02s")


def test_normalising_does_not_eat_real_detail():
    assert stable("compiles and imports cleanly") == "compiles and imports cleanly"
    assert stable("") == ""


def test_a_timing_difference_does_not_change_the_document():
    fast = request(layers=[LayerResult(3, "tests pass", True, "1 passed in 0.01s")])
    slow = request(layers=[LayerResult(3, "tests pass", True, "1 passed in 9.99s")])
    a = fast.to_markdown().replace(fast.created_at, "T").replace(fast.bundle_id, "ID")
    b = slow.to_markdown().replace(slow.created_at, "T").replace(slow.bundle_id, "ID")
    assert a == b


# ── nothing here is written by a model ───────────────────────────────────────


def test_the_model_that_wrote_the_patch_is_named():
    """Where a model DID contribute, the bundle says so rather than hiding it."""
    text = request().to_markdown()
    assert "gpt-oss:20b" in text
    assert "phase5-single-v1" in text


def test_acceptance_is_computed_from_the_verdict_not_supplied():
    good = request()
    bad = request(layers=[LayerResult(4, "trigger replay", False, "the attack still works")])
    assert good.accepted is True
    assert bad.accepted is False
    assert "NOT approved" in bad.to_markdown()


def test_a_rejected_fix_still_gets_a_bundle_and_says_so():
    """A reviewer may need to see why an attempt failed. It must not look approved."""
    body = request(layers=[LayerResult(4, "trigger replay", False, "the attack still works")])
    text = body.to_markdown()
    assert "NOT approved by the checks" in text
    assert "the attack still works" in text


# ── the history ──────────────────────────────────────────────────────────────


def test_the_ledger_history_is_carried_into_the_bundle():
    found = finding()
    with Ledger() as ledger:
        ledger.record_found(found, actor=Actor(kind="rule", name="fixladder.sast", version="1"))
        body = build(found, original=VULNERABLE, proposed=FIXED, ledger=ledger)
    assert body.history
    assert "FOUND" in body.to_markdown()


def test_a_missing_history_is_a_gap_not_a_crash():
    """A ledger that cannot answer must not take the bundle down with it."""

    class Broken:
        def history(self, _finding_id):
            raise RuntimeError("the ledger is unavailable")

    body = build(finding(), original=VULNERABLE, proposed=FIXED, ledger=Broken())
    assert body.history == []
    assert body.to_markdown()


# ── writing it out ───────────────────────────────────────────────────────────


def test_a_bundle_writes_markdown_and_json_side_by_side(tmp_path):
    body = request()
    path = write(body, tmp_path)
    assert path.exists()
    assert path.with_suffix(".json").exists()
    stored = json.loads(path.with_suffix(".json").read_text(encoding="utf-8"))
    assert stored["bundle_version"] == BUNDLE_VERSION
    assert stored["diff"]


def test_the_bundle_id_is_derived_from_the_finding():
    """Two bundles for one finding get one id, so a re-render replaces rather than adds."""
    assert request().bundle_id == request().bundle_id
    assert request().bundle_id.startswith("CR-")


def test_a_change_request_serialises_everything_the_markdown_shows():
    body = request(layers=layers(l3=None)).to_dict()
    assert body["diff"]
    assert body["gaps"]
    assert body["verdict"]["layers"]
    assert body["model"] == "gpt-oss:20b"


def test_an_empty_change_is_reported_rather_than_rendered_as_a_diff():
    body = ChangeRequest(finding=finding(), original="", proposed="")
    assert body.diff() == ""
    assert "No change was proposed" in body.to_markdown()


def test_a_verdict_with_a_blocking_gap_is_not_accepted():
    """build_from_layers computes acceptance the same way the ladder does."""
    body = build_from_layers(
        finding(),
        [LayerResult(4, "trigger replay", None, "no probe", blocking=True)],
        original=VULNERABLE,
        proposed=FIXED,
    )
    assert body.accepted is False


def test_a_non_blocking_gap_does_not_block_acceptance():
    body = build_from_layers(
        finding(),
        [
            LayerResult(1, "builds", True, "ok"),
            LayerResult(3, "tests pass", None, "no suite", blocking=False),
        ],
        original=VULNERABLE,
        proposed=FIXED,
    )
    assert body.accepted is True


def test_the_layer_mark_distinguishes_all_three_outcomes():
    from fixladder.bundle import LAYER_MARK

    assert LAYER_MARK[True] != LAYER_MARK[False] != LAYER_MARK[None]
    assert LAYER_MARK[None] == "NOT PROVEN"


@pytest.mark.parametrize("severity", ["critical", "high", "medium", "low", "unknown"])
def test_every_severity_renders(severity):
    assert severity in request(finding=finding(severity=severity)).to_markdown()


# ── the id identifies the change, not just the finding ───────────────────────


def test_two_fixes_for_one_finding_get_different_ids():
    """Ten bundles in the Phase 9 pack once collapsed onto four ids.

    `finding_id` is hash(asset_id, rule_id, location), so several candidate fixes for the
    same weakness share it. The grader keys its answer table on the bundle id, so the
    human review would have been scored against the wrong cases.
    """
    one = request(proposed=FIXED)
    two = request(proposed=FIXED.replace("?", ":name"))
    assert one.bundle_id != two.bundle_id
    assert one.finding.finding_id == two.finding.finding_id


def test_the_same_change_always_gets_the_same_id():
    """Still deterministic: a re-render replaces rather than adds."""
    assert request().bundle_id == request().bundle_id


def test_the_id_keeps_the_finding_prefix_so_attempts_sort_together():
    body = request()
    assert body.bundle_id.startswith(f"CR-{body.finding.finding_id[:8]}")


def test_the_id_matches_what_the_grader_looks_for():
    """The grader parses this shape out of a filled-in DECISIONS.md.

    Its character class once excluded the hyphen, so it silently found zero decisions and
    told a reviewer who had just filled the form in to go and fill it in.
    """
    import re

    pattern = re.compile(r"^CR-[0-9a-f-]+$")
    assert pattern.match(request().bundle_id)


# ── what else this change does: the section a non-expert acts on ─────────────
#
# The bundle's other contracts are about not misleading an expert. These are about a
# reader who cannot check our work, which is a stricter standard: a wrong statement here
# is not caught downstream by anybody.


def behaviour(**kw):
    from fixladder.behaviour import BehaviourDiff

    return BehaviourDiff(**kw)


def test_the_flaw_is_explained_before_it_is_identified():
    """The rule id, the file and the severity are for the record. They are not an
    explanation, and an earlier version of this document opened with them as though they
    were - leaving a reader who does not know what SQL injection is with nothing to go on
    but the scanner's own sentence, which is written for somebody who already knows."""
    text = request().to_markdown()

    assert "## What was wrong" in text
    assert "database obeys as an instruction" in text  # the headline, in plain words
    assert "What a proper fix looks like" in text
    assert text.index("## What was wrong") < text.index("## The details, for the record")


def test_a_rule_with_no_explanation_says_so_rather_than_bluffing():
    """A bundle for a rule nobody has written up must admit it. Quietly showing only the
    scanner's sentence looks identical to a document that explained itself."""
    text = request(finding=finding(rule_id="semgrep/invented-rule")).to_markdown()

    assert "No plain-English explanation has been written" in text
    assert "turn it down" in text  # and says what to do about it


def test_the_judgement_is_read_before_the_machines_verdict():
    """A reader who has just been shown five green rows is no longer reading critically,
    so the thing only they can answer comes first."""
    text = request(behaviour=behaviour(checked=6)).to_markdown()

    assert text.index("## What else this change does") < text.index(
        "## What the automated checks proved"
    )


def test_the_header_does_not_tell_the_reviewer_the_answer():
    """ "Ready for approval" is the machine answering the question it was not asked. The
    ladder proved the flaw is gone; it has no view on whether the change should ship."""
    text = request().to_markdown()

    assert "Awaiting your decision" in text
    assert "Ready for approval" not in text


def test_an_unchanged_behaviour_says_so_in_words_a_non_expert_can_use():
    text = request(behaviour=behaviour(checked=6)).to_markdown()

    assert "## What else this change does" in text
    assert "All 6 ordinary inputs" in text


def test_a_comparison_that_failed_never_reads_as_nothing_changed():
    """The whole three-valued discipline, at the one place a person reads it. "We did not
    look" must not render as "we looked and it was fine"."""
    text = request(behaviour=behaviour(error="the module would not load")).to_markdown()

    assert "We could not check this" in text
    assert "the module would not load" in text
    assert "behave exactly as" not in text


def test_a_changed_input_is_shown_with_its_before_and_after():
    """Both outcomes appear, and the KIND of change is named in words. A reader who has to
    work out for themselves that `rejected: ValueError` means "this person can no longer
    be looked up" is being asked to read a stack trace, which is the one thing a
    non-expert reviewer certainly cannot do."""
    diff = behaviour(checked=6, changed=[("O'Brien", "SELECT 1", "rejected: ValueError")])
    text = request(behaviour=diff).to_markdown()

    assert "worked before, refused now" in text
    assert "the code refuses it and stops" in text
    assert "O'Brien" in text
    assert "SELECT 1" in text
    assert "ValueError" in text  # the exact error is kept for whoever implements the change


def test_a_change_is_not_asserted_to_be_more_than_the_fix():
    """md5 -> sha256 changes every digest, and that difference IS the fix. Telling the
    reader the change "does more than fix the flaw" would make them reject a good fix -
    the same false alarm this section exists to prevent, pointed the other way."""
    diff = behaviour(checked=5, changed=[(f"pw{n}", "a", "b") for n in range(5)])
    text = request(behaviour=diff).to_markdown()

    assert "does more than fix the flaw" not in text
    # A generic hedge talked about password hashes on a SQL finding. The reader is now
    # pointed at THIS rule's own description of a correct repair instead.
    assert "**What a proper fix looks like**, above" in text


def test_a_lost_distinction_is_called_out_separately_from_a_change():
    """`changed` is noise on a hash upgrade; a collision never is. If they render the
    same way the reviewer cannot tell the honest fix from the trap."""
    diff = behaviour(checked=5, collapsed=[("Secret123", "secret123", "returned 7")])
    text = request(behaviour=diff).to_markdown()

    assert "now give the same answer" in text
    assert "Secret123" in text and "secret123" in text
    # What the pair now SHARES, not merely that it collides. "both are refused" and "both
    # give back the same value" are different findings; a bare pair of names says neither.
    assert "both give back 7" in text


def test_a_pair_that_is_now_refused_says_so_rather_than_naming_an_error():
    """Both halves of the pair being turned away is a different finding from both
    producing one value, and the reader acts differently on each."""
    diff = behaviour(
        checked=6, collapsed=[("O'Brien", "Anne-Marie", "rejected: ValueError: invalid name")]
    )

    assert "both are refused" in request(behaviour=diff).to_markdown()


def test_a_pipe_in_a_value_is_shown_as_the_user_typed_it():
    """This section used to be a Markdown table, where a raw pipe split the row, so every
    value was escaped. It is a list now, and the values sit inside backticks - where a
    backslash is a character rather than an escape. Escaping would print a stray
    backslash at somebody whose input contained a pipe."""
    diff = behaviour(checked=2, changed=[("a|b", "ran x | y", "ran z")])
    text = request(behaviour=diff).to_markdown()

    assert "`a|b`" in text
    assert "\\|" not in text


def test_a_bundle_without_a_comparison_renders_without_the_section():
    """Not every finding can be compared. A missing section is honest; an empty one that
    implies we checked is not."""
    text = request().to_markdown()

    assert "## What else this change does" not in text


def test_the_comparison_is_recorded_in_the_serialised_bundle():
    raw = request(behaviour=behaviour(checked=6)).to_dict()

    assert raw["behaviour"]["checked"] == 6
    assert raw["behaviour"]["clean"] is True
