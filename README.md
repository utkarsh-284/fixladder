# fixladder

**Find the security flaws in a project, and rank them by how likely they are to be attacked.**

Most scanners hand you a long list. fixladder hands you a short one, in order: what attackers are
exploiting today first, then what they are likely to exploit next, then routine upkeep. On the demo
app in this repository, 316 published advisories become 17 upgrades, and the first one on the list
is the one CISA has confirmed is being exploited.

> **Status: 0.1.0.** Scan and rank. No AI model is involved in anything this version reports.

## Quickstart

```bash
pip install "fixladder[sast]"     # [sast] adds Semgrep, for scanning source code
fixladder fetch                   # download the risk data (EPSS and CISA KEV)
fixladder scan .                  # scan the project in this folder
```

The report is in `fixladder-report/`:

| File | For |
|---|---|
| `report.md` | People. What ran, what it found, ranked, with a plain-English line for each flaw |
| `scan.json` | Machines. Every finding with its rule, file and line, and the data it was ranked with |
| `scan.sarif` | GitHub's Security tab, or any tool that reads SARIF 2.1.0 |

To see it work before pointing it at your own code, clone this repository and scan the demo app,
which is insecure on purpose:

```bash
git clone https://github.com/utkarsh-284/fixladder && cd fixladder
fixladder scan examples/vulnerable-app
```

## What it checks

| Check | How | Needs |
|---|---|---|
| **Dependencies** | Reads `requirements*.txt` and `package-lock.json`, asks [OSV.dev](https://osv.dev) which versions have known flaws | Network |
| **Ranking** | Scores each flaw by [EPSS](https://www.first.org/epss/) (the chance it is attacked in the next 30 days) and [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) (confirmed attacked), then groups them into one upgrade per package | `fixladder fetch` |
| **Source code** | Eleven pinned [Semgrep](https://semgrep.dev) rules for Python and JavaScript: SQL and command injection, `eval`, unsafe deserialisation, weak hashing, disabled TLS checks, cross-site scripting, a service open to every network | Semgrep |
| **Secrets** | Keys and passwords written into files git tracks. Reported by file, line and type, never by value | git |
| **Live site** *(opt-in)* | Security headers of a site you own. Only with both `--url` and `--i-own-this` | Network |

## Exit codes

| Code | Meaning |
|---|---|
| `0` | Every check you asked for ran |
| `1` | Only with `--fail-on`: a finding at or above that severity exists |
| `2` | A check could not run, or ran only in part. The report says which, at the top |

```bash
fixladder scan . --fail-on high   # exit 1 if anything high or critical is found
```

A check that could not run is never shown as clean. If Semgrep is missing, or OSV.dev answered only
in part, the run exits 2 and the report opens with **INCOMPLETE**. An empty result and an
impossible one must never look the same.

## Use it in GitHub Actions

Findings appear in the repository's **Security** tab. Pin the action to a full commit hash, not a
tag:

```yaml
name: fixladder
on: [push, pull_request]
permissions:
  contents: read
jobs:
  scan:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write   # to upload the results
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
      - uses: utkarsh-284/fixladder@FULL_COMMIT_HASH # v0.1.0: the hash of the tag, on the Releases page
        with:
          fail-on: high   # optional: fail the job on high or critical findings
```

Inputs: `path` (default `.`), `fail-on` (`critical`, `high`, `medium` or `low`; empty never fails on
findings), `out-dir`, `upload-sarif` (default `true`), `category` and `python-version`. The job
always fails if a check could not run, because an incomplete scan must not look like a clean one.

## Run it in Docker

Nothing to install but Docker. From a clone of this repository:

```bash
docker build -t fixladder .
docker run --rm -v "$PWD:/src" fixladder scan /src       # Linux, macOS
```

```powershell
docker run --rm -v "${PWD}:/src" fixladder scan /src     # Windows PowerShell
```

In Git Bash on Windows, `$PWD` is a path Docker does not recognise, and it mounts an empty folder
instead of your project; use PowerShell. The report lands in `./fixladder-report`. The image downloads the risk data on each run; to keep it
between runs, add `-v fixladder-cache:/tmp/fixladder-cache`. On Linux, add
`--user "$(id -u):$(id -g)"` so the files it writes belong to you. The container runs as a non-root
user. The image is about 1.2 GB, most of it Semgrep.

## What leaves your machine

- **To OSV.dev:** the names and versions of your dependencies. No source code.
- **From EPSS and CISA:** two public data files, downloaded by `fixladder fetch`.
- **With `--url` and `--i-own-this` only:** a few ordinary requests to that site. Nothing is ever
  sent to a site you did not name.

Nothing else. No telemetry, no account, no AI service.

## Measured, and how to check it yourself

| Claim | Reproduce with | Limits |
|---|---|---|
| The demo app: **18 packages, 316 advisories, 17 upgrades; 11 of 11 planted code flaws and 1 of 1 planted secret found** | `fixladder scan examples/vulnerable-app` | A made-up project. Dependency counts move as OSV publishes new advisories; these are from 2 to 6 December 2026 |
| **100% of planted flaws found, 0 false alarms** on the source-rule corpus | `python scripts/eval_phase4.py` | A small corpus we wrote. A floor, not the rate on real code |
| **652 tests** pass, and deliberate breakages of the code are caught | `python scripts/verify.py`, `python scripts/mutation_check.py` | The suite takes about 6 minutes; the mutation check about 45 |

Every eval, and what it can and cannot prove, is in `IMPLEMENTATION-PLAN.md` and `evals/`.

## What it does not do

- It does not replace a security review or a penetration test.
- It does not change your code or your dependencies. It tells you which upgrade to make and why.
- A finding means the flawed code or package is present. Whether an attacker can reach it is not
  worked out; fixladder leaves that blank rather than guess.
- Source rules cover Python and JavaScript only, and eleven flaw classes.

## Coming in v0.2: fix, and prove the fix

The code for this is already in the repository, behind `fixladder run`, and is not yet supported. A
model proposes a patch for a source-code flaw; the patch then has to climb a five-layer ladder: it
builds, the warning is gone, your tests still pass, **a stored attack no longer works**, and a
second opinion finds no problem. A person approves the result. The model may propose and may
reject; it can never report a flaw or approve a change, and that is enforced in code.

| Measured so far | Reproduce with | Limits |
|---|---|---|
| **10 of 10** deliberately wrong fixes rejected, **10 of 10** correct fixes accepted; **9 of the 10** wrong fixes caught only by replaying the attack | `python scripts/eval_phase7.py` | A hand-built trap suite. No model needed |
| **92% (±5%)** of 20 planted flaws fixed *and proven* | `python scripts/remeasure_single_agent.py` | Mean of 3 runs on `gpt-oss:20b`; small standalone files |

The fix path runs the target project's tests, so it is not safe to point at code you do not trust
until v0.2 adds a sandbox.

## Develop

```bash
git clone https://github.com/utkarsh-284/fixladder && cd fixladder
python -m venv .venv && . .venv/bin/activate     # Windows: .venv\Scripts\activate
pip install -e ".[dev,sast]"
python scripts/verify.py                         # lint, format and every test
```

See `CONTRIBUTING.md`. To report a security flaw in fixladder itself, see `SECURITY.md`.

## Licence

Apache-2.0. See `LICENSE`. `tests/fixtures/sarif-schema-2.1.0.json` is OASIS's, under their terms;
see `tests/fixtures/README.md`.
