# fixladder 0.1: a one-page note

**What it is.** A command-line tool that finds the security flaws in a project and puts them in the
order an attacker would get to them. `pip install "fixladder[sast]"`, then `fixladder scan .`
Open source, Apache-2.0, on [GitHub](https://github.com/utkarsh-284/fixladder) and
[PyPI](https://pypi.org/project/fixladder/).

## The problem

Security scanners are good at finding things and bad at saying what matters. A small web app with
18 dependencies gets **316 advisories**. Nobody fixes 316 things, so in practice people fix none, or
fix them in whatever order the list happens to be in. The real question is shorter: *what should I
do first, and why?*

## What I built

One command that runs four checks and writes one ranked answer:

- **Dependencies**, checked against OSV.dev.
- **Source code**, with eleven pinned Semgrep rules for Python and JavaScript.
- **Secrets** left in files, reported by place and type, never by value.
- **Ranking** by two public signals: EPSS (how likely a flaw is to be attacked in the next 30 days)
  and CISA's KEV list (flaws confirmed to be under attack).

The output is a report for people, JSON for machines, and SARIF for GitHub's Security tab. It also
ships as a GitHub Action and a Docker image. On the demo app, **316 advisories become 17
upgrades**, and the first one is a flaw CISA has confirmed is being exploited.

## Why it is built this way

One rule runs through the whole project: **a model may propose, only deterministic code proves,
and only a person approves.** Version 0.1 reports nothing from a model at all. The two choices
that follow from that rule:

- **It fails closed.** If a check cannot run, the scan exits 2 and the report opens with
  INCOMPLETE. A scan that could not look and a scan that found nothing must never look the same.
  The first CI run on GitHub caught exactly this: inside Docker, Semgrep crashed, and the tool
  refused to call the result clean.
- **A person stays in charge.** Live checks against a website need `--i-own-this`. Publishing to
  PyPI waits for my own approval, even after the release starts.

## How I know it works

| Claim | Check it yourself | Limit |
|---|---|---|
| 18 packages, 316 advisories, 17 upgrades; 11 of 11 planted code flaws and the planted secret found | `fixladder scan examples/vulnerable-app` | A made-up app. Advisory counts change as OSV publishes |
| 100% of planted flaws found, 0 false alarms | `python scripts/eval_phase4.py` | A small test set I wrote. A floor, not a real-world rate |
| Over 650 tests, and they catch 130 of 130 deliberate breakages of the code | `python scripts/verify.py`, `python scripts/mutation_check.py` | Tests of my own code, not of real projects |

## What it does not do

It does not replace a security review. It does not change your code. It does not work out whether
an attacker can actually reach a flaw; it leaves that blank rather than guess.

## What comes next

Version 0.2 lets a model *propose* a fix, then makes the fix climb a five-step ladder before a person
sees it. The hardest step replays a stored attack against the fixed code. So far, 10 of 10
deliberately wrong fixes are rejected, and 92% (±5%) of 20 planted flaws are fixed and proven.
That is on small test files, and the numbers are in the README with the command to rerun them.

*Utkarsh Bhardwaj · utkarsh@utniv.com*
