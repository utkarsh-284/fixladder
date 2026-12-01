"""Behaviour contracts for the plain-language explanations.

This file is unusual for this repo: most of what it guards is prose, and prose is the one
thing a test cannot judge. It cannot tell whether an explanation is clear. What it CAN do
is hold the line on the properties that made the explanations necessary in the first
place, each of which was a real failure:

  1. **Every rule we can prove has one.** Probe coverage bounds what can be auto-fixed;
     this bounds what a non-expert can approve. A rule with no entry reaches a reviewer
     as a scanner sentence written for somebody who already knows.
  2. **A missing entry is None, never a generic paragraph.** Text that fits every flaw
     reads as though the reader has been told something, and they decide on it.
  3. **Nothing here is generated.** It is a hand-written table in version control,
     because it is the basis on which a human approves a change to production.
  4. **`a_good_fix` says what should be true of ORDINARY inputs.** That is the sentence
     that makes the behaviour diff legible - without it the reader sees that three names
     are refused and still has no way to judge whether that is acceptable.
  5. **No jargon in the headline.** The headline is the one line everybody reads.
"""

import re

from fixladder.behaviour import KINDS, UNSUPPORTED
from fixladder.plainly import PLAIN, Plain, plain_for
from fixladder.triggers import JS_PROBES, PROBES

# Words that assume the reader already knows the thing being explained. Some may appear
# further down, where there is room to unpack them; none may appear in the headline.
JARGON = (
    "sanitise",
    "sanitize",
    "escaping",
    "payload",
    "injection",
    "deserialization",
    "deserialisation",
    "parameterised",
    "parameterized",
    "xss",
    "csrf",
    "rce",
    "cve",
    "entropy",
    "cryptographic",
    "mitigation",
    "attack vector",
    "threat actor",
)


# ── coverage ─────────────────────────────────────────────────────────────────


def test_every_rule_we_can_prove_has_a_plain_explanation():
    """The same shape as the probe-coverage test in test_triggers.py, one step further
    along: a rule we can PROVE and cannot EXPLAIN produces a bundle whose reviewer is
    asked to approve something nobody has described to them."""
    provable = set(PROBES) | set(JS_PROBES)
    missing = sorted(provable - set(PLAIN))
    assert missing == [], f"rule(s) with a probe and no plain explanation: {missing}"


def test_every_rule_with_ordinary_inputs_has_a_plain_explanation():
    """A behaviour diff without an explanation is a table of differences the reader has
    no framework to judge - which is exactly the state that produced a wrong approval."""
    missing = sorted((set(KINDS) | set(UNSUPPORTED)) - set(PLAIN))
    assert missing == [], f"rule(s) compared but never explained: {missing}"


def test_a_rule_nobody_has_written_up_returns_none():
    """None, not a generic paragraph. Text that fits every flaw is worse than silence,
    because the reader believes they have been told something and decides on it."""
    assert plain_for("semgrep/not-a-real-rule") is None


# ── what each field has to do ────────────────────────────────────────────────


def test_a_good_fix_always_says_what_ordinary_inputs_should_do():
    """The sentence that makes the behaviour diff usable. Without it the reviewer can see
    that three names are now refused and still has no way to decide whether that is what
    a correct repair looks like."""
    for rule_id, copy in PLAIN.items():
        lowered = copy.a_good_fix.lower()
        assert any(
            phrase in lowered
            for phrase in ("before", "ordinary", "behaviour table", "still work", "change")
        ), f"{rule_id}: a_good_fix does not tell the reader what to expect of ordinary inputs"


def test_the_headline_is_free_of_jargon():
    for rule_id, copy in PLAIN.items():
        lowered = copy.headline.lower()
        found = [word for word in JARGON if word in lowered]
        assert not found, f"{rule_id}: headline assumes the reader knows {found}"


def test_the_headline_is_one_sentence_a_person_can_hold_in_their_head():
    for rule_id, copy in PLAIN.items():
        assert copy.headline.endswith("."), f"{rule_id}: headline is not a sentence"
        assert copy.headline.count(".") == 1, f"{rule_id}: headline is more than one sentence"
        assert len(copy.headline) <= 90, f"{rule_id}: headline is {len(copy.headline)} chars"


def test_every_field_is_filled_in():
    for rule_id, copy in PLAIN.items():
        for name in ("headline", "everyday", "if_ignored", "a_good_fix"):
            value = getattr(copy, name)
            assert value.strip(), f"{rule_id}: {name} is empty"
            assert len(value) > 40, f"{rule_id}: {name} is too short to explain anything"


def test_no_explanation_tells_the_reviewer_what_to_decide():
    """The harness says what changed. Whether that is acceptable is a fact about their
    product, and the moment this text starts recommending, the reviewer stops being the
    one deciding - which removes the only human judgement in the whole system."""
    telling = re.compile(r"\b(you should approve|approve this|reject this|safe to merge)\b", re.I)
    for rule_id, copy in PLAIN.items():
        for name in ("headline", "everyday", "if_ignored", "a_good_fix"):
            assert not telling.search(getattr(copy, name)), f"{rule_id}: {name} makes the decision"


# ── the table itself ─────────────────────────────────────────────────────────


def test_the_javascript_rules_reuse_their_python_twins_explanation():
    """The flaw is the same thing in another language and the reader does not care which.
    Two separately-worded explanations of one idea drift apart instead."""
    assert plain_for("semgrep/sqli-dynamic-query") is plain_for("semgrep/sqli-dynamic-query-js")
    assert plain_for("semgrep/dangerous-eval") is plain_for("semgrep/dangerous-eval-js")
    assert plain_for("semgrep/command-injection-shell") is plain_for(
        "semgrep/child-process-shell-injection"
    )


def test_the_copy_cannot_be_edited_at_runtime():
    """Frozen because it is evidence. A bundle built twice from the same facts must be
    byte-identical, and text something could rewrite mid-run is not that."""
    copy = plain_for("semgrep/weak-hash")
    assert isinstance(copy, Plain)
    try:
        copy.headline = "something else"  # type: ignore[misc]
    except Exception:
        return
    raise AssertionError("the explanation was editable at runtime")


def test_the_secret_explanation_leads_with_revoking_the_key():
    """The one case where the obvious repair is the wrong one. Deleting a key from the
    code changes nothing on its own - the key still works, and it is still in the
    history - so a reviewer approving a tidy-up needs to know that first."""
    copy = plain_for("secrets/aws-access-key")
    assert copy is not None
    assert "cancel" in copy.a_good_fix.lower() or "revoke" in copy.a_good_fix.lower()
    assert copy.a_good_fix.lower().index("new one") < copy.a_good_fix.lower().index("outside")
