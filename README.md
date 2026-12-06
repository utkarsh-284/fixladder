# fixladder

**Find security flaws, rank them by real-world risk, and prove a fix works before a person approves it.**

> **Status: pre-release (0.1.0.dev0).** It runs from a clone today. A one-command install, a GitHub
> Action and SARIF output are the next milestone. Expect rough edges.

## The rule

> The model may guess freely inside the loop. Nothing leaves the loop as a finding, or as an
> accepted fix, until deterministic code has proved it.

A model may propose a fix and may reject one. It may never report a vulnerability and never approve
a change. That is enforced in code, not asked for in a prompt: the ledger refuses a finding written
by a model, and only a person can mark a fix done.

## What it does

| Stage | What happens | Model? |
|---|---|---|
| **Scan** | Reads package manifests and asks OSV.dev which versions have known flaws. Scans source with pinned Semgrep rules. Checks git hygiene and leaked credentials. Optional live header checks on a site you own. | No |
| **Rank** | Scores each flaw by EPSS (how likely it is to be attacked) and CISA KEV (confirmed attacked), then turns raw findings into a short list of upgrades. | No |
| **Fix** *(experimental)* | A model proposes a patch for a source-code flaw. Any OpenAI-compatible endpoint works; local Ollama is the default, so code never has to leave your machine. | Yes |
| **Prove** | The fix climbs a five-layer ladder: it builds, the warning is gone, your tests pass, **a stored attack no longer works**, and a second opinion finds no problem. Layers 1–4 fail closed. | Only layer 5, which can only reject |
| **Hand over** | A change request with the diff, the attack, every layer's result, and what changed for ordinary inputs, in plain words. A person approves or rejects it. Nothing is pushed. | No |

## Measured, and how to check it yourself

| Claim | Reproduce with | Limits |
|---|---|---|
| **10 of 10** deliberately wrong fixes rejected, **10 of 10** correct fixes accepted. **9 of the 10** wrong fixes were caught only by replaying the attack | `python scripts/eval_phase7.py` | Hand-built trap suite. No model needed |
| **92% (±5%)** of 20 planted flaws fixed *and proven* by the full ladder | `python scripts/remeasure_single_agent.py` | Mean of 3 runs, `gpt-oss:20b`, small standalone files, Python and JavaScript only |
| The demo app's scan: **18 packages, 316 raw advisories, 17 upgrade actions** | `fixladder pipeline --project examples/vulnerable-app` (recorded in `tests/fixtures/pipeline_sample.json`) | A made-up project with old versions pinned on purpose. The counts move as OSV publishes new advisories; the recording is from 2 December 2026 |
| **578 tests** pass | `pytest` | Runs in about 5 minutes |

The phase-by-phase gates and every eval are in `IMPLEMENTATION-PLAN.md` and `evals/`.

## Try it from a clone

```bash
git clone <repo-url> fixladder && cd fixladder
python -m venv .venv && . .venv/bin/activate     # Windows: .venv\Scripts\activate
pip install -e ".[dev,sast]"

# Risk data (EPSS and CISA KEV), into a per-user cache. Refreshed daily upstream.
fixladder fetch

# Scan and rank a project: writes fixladder-report/report.md, scan.json and scan.sarif.
# Only package names and versions are sent to OSV.dev.
fixladder scan /path/to/your/project

# Or try it on the deliberately insecure demo app
fixladder scan examples/vulnerable-app
```

## Use it in GitHub Actions

Findings appear in the repository's **Security** tab. Pin the action to a full commit hash, not
a tag:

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
      - uses: OWNER/fixladder@FULL_COMMIT_HASH # v0.1.0  (placeholder until the first release)
        with:
          fail-on: high   # optional: fail the job on high or critical findings
```

Inputs: `path` (default `.`), `fail-on` (`critical`, `high`, `medium` or `low`; empty never fails
on findings), `out-dir`, `upload-sarif` (default `true`), `category` and `python-version`. The job
always fails if a check could not run, because an incomplete scan must not look like a clean one.

## Run it in Docker

Nothing to install but Docker. From a clone:

```bash
docker build -t fixladder .
docker run --rm -v "$PWD:/src" fixladder scan /src
```

The report lands in `./fixladder-report`. The image downloads the risk data on each run; to keep
it between runs, add `-v fixladder-cache:/tmp/fixladder-cache`. On Linux, add
`--user "$(id -u):$(id -g)"` so the files it writes belong to you. The container runs as a
non-root user, and the image is about 1.2 GB, most of it Semgrep.

## Safety

- **The fix-and-prove path runs code.** Layers 3 and 4 run the target project's tests and attack
  probes. Probes replace dangerous calls with recorders, so no payload really runs, but the
  project's own tests do. Run `fix` only on code you trust, and inside a container with no network.
- Live checks are off unless you pass both `--url` and `--i-own-this`. They send a few ordinary
  requests and never attack anything. Scanning sites you do not own needs written permission.
- Detected secrets are reported by location and type, never by value.

## What it does not do

- It does not replace a security review or a penetration test.
- It does not fix dependencies itself. It tells you which upgrade to make and why.
- Source rules cover Python and JavaScript only, and a fix can be auto-proven only for flaw classes
  that have a hand-written attack probe.

## Licence

Apache-2.0. See `LICENSE`.
