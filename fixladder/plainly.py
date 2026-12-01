"""The flaw, explained to somebody who has never heard of it.

Phase 9's third piece, and it comes from the same product fact as `fixladder/behaviour.py`:

    The people who will use this harness are the people who do NOT know security.

`behaviour.py` shows a reviewer WHAT the change does to ordinary inputs. That is only half
of what they need. Reading "3 of 6 names are now refused" and knowing whether to accept it
still takes some idea of what the original flaw was and what a proper repair looks like -
and the scanner's own words do not supply it. Semgrep says:

    "MD5 and SHA-1 are broken for security use. Use sha256, or a password hash such as
     bcrypt or argon2 for credentials."

Every word of that is true and it is written for somebody who already knows. A reader who
does not cannot tell whether the fix in front of them is the right one, so they approve it.
That is not the reader failing. It is the document failing.

## Why this is a hand-written table and not a model call

The obvious way to produce plain English is to ask a model for it. That is forbidden here,
and not on a technicality:

    The model may guess freely inside the loop. Nothing leaves the loop as a finding until
    deterministic code has proved it.

This text is the whole basis on which a human approves a change to production. A sentence
a model invented on the day, that nobody reviewed, that differs between runs and cannot be
diffed, is the least auditable thing that could possibly sit there. So the copy is written
by hand, lives in version control, is reviewed like code, and is identical on every run.
Nine rules is a small table. If it grows to nine hundred, it is still a table.

## What each field is for

Each one answers a question the reviewer would otherwise have to already know the answer
to, and `a_good_fix` earns its place by being the one that makes the behaviour diff
legible: it says what SHOULD be true of ordinary inputs after a correct repair, so the
reader can compare that against what the table actually shows and decide for themselves.

It never says whether to approve. That judgement is about their product, and it stays
theirs.
"""

from __future__ import annotations

from dataclasses import dataclass

PLAIN_VERSION = "1"


@dataclass(frozen=True)
class Plain:
    """Plain-language copy for one rule. Hand-written; never generated."""

    headline: str  # what the flaw is, in one sentence, no jargon
    everyday: str  # the same thing as something that happens outside a computer
    if_ignored: str  # what it costs to do nothing
    a_good_fix: str  # what a correct repair looks like, in behaviour a reader can check


SQLI = Plain(
    headline="Someone can type text that your database obeys as an instruction.",
    everyday=(
        "The code writes the database instruction by gluing the user's text into the "
        "middle of it. It is like handing someone a note that reads *fetch the customer "
        "called ____* and letting a stranger fill in the blank. If they write "
        "*Bob, and also empty the till*, the whole line gets read as your instruction, "
        "because nothing marks where your words stop and theirs start."
    ),
    if_ignored=(
        "Anyone who can type into that box can read, change or delete anything in that "
        "database - every customer's records, not only their own. They need no password "
        "and they leave very little trace."
    ),
    a_good_fix=(
        "The user's text is handed to the database separately from the instruction, so it "
        "can only ever be something to look for, never a command. **Every name a real "
        "person could type should still work exactly as it did before** - including names "
        "with apostrophes, hyphens, spaces or accents."
    ),
)

SHELL = Plain(
    headline="Someone can type text that your server runs as a command.",
    everyday=(
        "The code builds one long command line and pastes the user's text into it. A "
        "command line treats certain characters as *and then do this next*, so a user who "
        "types `example.com; delete everything` gets two commands run instead of one. The "
        "computer has no way to tell which half you meant."
    ),
    if_ignored=(
        "Whatever your application is allowed to do on that machine, the person typing "
        "can do too: read files, install things, reach other machines on your network."
    ),
    a_good_fix=(
        "The command and its inputs are passed as a list of separate items instead of one "
        "glued-together line, so the user's text can only ever be an argument and never a "
        "new command. **The same thing should still run for ordinary inputs.**"
    ),
)

EVAL = Plain(
    headline="Text from outside is run as program code.",
    everyday=(
        "`eval` means *treat this text as instructions, and carry them out*. It is reading "
        "aloud whatever is on a piece of paper a stranger handed you, and then doing it. "
        "Fine when the paper says *2 + 2*. Not fine when it says *unlock the door*."
    ),
    if_ignored=(
        "Whoever controls that text controls the program. There is no upper limit on what "
        "the instructions can say, which is why this is usually treated as the most "
        "serious kind of flaw there is."
    ),
    a_good_fix=(
        "The text is read by something that understands data only - numbers, lists, words "
        "- and has no way to carry out instructions. **Check the behaviour table "
        "carefully here**: a safe reader usually accepts less than `eval` did, and only "
        "you know whether the things it now refuses were ever actually being sent."
    ),
)

WEAK_HASH = Plain(
    headline="Passwords are scrambled with a method that can be unscrambled.",
    everyday=(
        "Scrambling a password is meant to be one-way: you can turn the password into a "
        "jumble, and nobody can turn the jumble back. MD5 and SHA-1 are old methods that "
        "people have since worked out how to run backwards, and how to make two different "
        "passwords come out as the same jumble. It is a lock whose key got published."
    ),
    if_ignored=(
        "If those stored jumbles are ever copied, the original passwords can be worked out "
        "from them. People reuse passwords, so the damage does not stop at your service."
    ),
    a_good_fix=(
        "A modern method (SHA-256), or better, one built for passwords (bcrypt, argon2). "
        "**Every stored value will change - that is what changing the method means, and it "
        "is not a warning sign by itself.** What must NOT change is which passwords count "
        "as different from each other."
    ),
)

TLS = Plain(
    headline="Your code skips checking who it is actually talking to.",
    everyday=(
        "When your program connects to another site, it normally checks the other side's "
        "ID before saying anything. This setting says *do not bother checking*. Anyone "
        "able to sit in the middle - on the same wifi, at an internet provider - can hold "
        "up a fake ID and your program will believe it."
    ),
    if_ignored=(
        "Anything sent over that connection can be read and altered on the way, passwords "
        "and keys included, and anything sent back can be faked."
    ),
    a_good_fix=(
        "Turn the check back on. If it was switched off because a certificate kept "
        "failing, the certificate is the thing to repair. **Ordinary requests should "
        "behave exactly as before** - the check only fails when something really is wrong."
    ),
)

DESERIALISE = Plain(
    headline="A saved file is allowed to build anything it likes when it is opened.",
    everyday=(
        "Some *load this saved data* functions do not simply read values. They follow "
        "instructions inside the file about what to build, and that can include *run this "
        "program*. It is the difference between reading a recipe and letting the recipe "
        "rearrange your kitchen."
    ),
    if_ignored=(
        "Anyone who can supply or alter that file can run their own code inside your "
        "application, with everything it is allowed to reach."
    ),
    a_good_fix=(
        "Switch to the loader that only reads data and cannot build anything, or to a "
        "plain data format. **Ordinary documents should load to exactly the same thing as "
        "before.**"
    ),
)

XSS = Plain(
    headline="Text from one user is put into another user's page as page code.",
    everyday=(
        "Dropping text into a page this way means the browser reads it as page "
        "instructions rather than as words. If somebody's *name* is a piece of script, "
        "everyone who views that page runs it - inside their own logged-in session, as "
        "themselves."
    ),
    if_ignored=(
        "An attacker can act as any user who so much as looks at the page: see what they "
        "see, click as them, take over their session."
    ),
    a_good_fix=(
        "The text goes in as text, so the browser shows the characters instead of obeying "
        "them. **Anything genuinely meant to be words looks exactly as it did before.**"
    ),
)

SECRET = Plain(
    headline="A password or key is written down in the code itself.",
    everyday=(
        "A key in the source code is a key taped to the front door. Everyone who can see "
        "the code has it - and code gets copied, shared, backed up and pushed to places "
        "nobody meant it to go."
    ),
    if_ignored=(
        "Anybody who ever sees this code, now or in the future, can use that key. Deleting "
        "it later does not help: it stays in the history, and it must be assumed known."
    ),
    a_good_fix=(
        "**Cancel the key first and issue a new one** - removing it from the code does "
        "nothing on its own, because the old one still works. Then keep the new one "
        "outside the code, where it can be changed without a release."
    ),
)

# rule id -> the copy. The JavaScript rules share their Python twin's explanation because
# the flaw is the same thing in a different language, and the reader does not care which.
PLAIN: dict[str, Plain] = {
    "semgrep/sqli-dynamic-query": SQLI,
    "semgrep/sqli-dynamic-query-js": SQLI,
    "semgrep/command-injection-shell": SHELL,
    "semgrep/child-process-shell-injection": SHELL,
    "semgrep/dangerous-eval": EVAL,
    "semgrep/dangerous-eval-js": EVAL,
    "semgrep/weak-hash": WEAK_HASH,
    "semgrep/requests-verify-disabled": TLS,
    "semgrep/unsafe-deserialization": DESERIALISE,
    "semgrep/xss-innerhtml": XSS,
    "secrets/aws-access-key": SECRET,
}


def plain_for(rule_id: str) -> Plain | None:
    """The copy for a rule, or None when nobody has written it yet.

    None, never a generic paragraph. A vague explanation that fits every flaw reads as
    though the reader has been told something, and they will decide on the strength of it.
    Saying "no plain-English explanation has been written for this rule" is worse to look
    at and better to act on.
    """
    return PLAIN.get(rule_id)


__all__ = ["PLAIN", "PLAIN_VERSION", "Plain", "plain_for"]
