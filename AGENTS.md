# Project: fixladder

An agent that wakes when a new vulnerability advisory is published, checks whether it touches us,
writes a fix, proves the fix works, and leaves a change request for a human to approve.

Built on the prioritisation engine already in this repo. Full plan: **`IMPLEMENTATION-PLAN.md`**.
Harness engineering lessons we build on: **`docs/HARNESS-PRACTICES.md`** — read before touching
memory, compaction, or the tool list.

---

## The rule that overrides everything

> **The model may guess freely inside the loop. Nothing leaves the loop as a finding until
> deterministic code has proved it.**

- A model may **reject** a finding or a fix. It may **never add or approve** one.
- Every reported item traces to a rule id, a file and a line, produced by deterministic code.
- If you are about to let an LLM decide that something *is* a vulnerability — stop. That is the one
  thing this architecture forbids.

## Four facts that are easy to get wrong

1. **`tests/fixtures/pipeline_sample.json` is the scanner's real output for `examples/vulnerable-app`,
   a project we made up.** The scan and the OSV data in it are real; the package list is ours, chosen
   to have advisories. Nothing in this repository comes from a real project, and nothing may.
2. **Detection is still entirely deterministic.** The model added in Phase 5 only *proposes* fixes;
   `fixladder/fixcheck.py` decides whether one worked, and it contains no model call. Nothing in this
   repo lets an LLM report a vulnerability. Do not describe detection as agentic.
3. **Layers 3 and 4 of the ladder EXECUTE the code under test.** Nothing before Phase 7 did. It
   happens only in a throwaway copy, in a subprocess, under a timeout, and only when the caller
   passes `allow_execution=True` — the same guard as `--i-own-this`. The probes never run a payload
   for real; they replace the dangerous sink and record what reached it.
4. **`data/` is evidence, not scratch.** It holds 28 months of EPSS snapshots used by the backtest.
   Overwriting it destroys our only measured claim. It is deny-listed for a reason.

---

## Structure

```
IMPLEMENTATION-PLAN.md   The build plan. Phases, gates, checks. Read this first
AGENTS.md / CLAUDE.md    This file
fixladder/               The harness itself. finding.py is the schema EVERYTHING plugs into
                         ledger.py holds the history. Events are canonical; findings is a cache
                         hostconfig.py checks host/container settings. No AI, injected root+modes
                         sast.py wraps Semgrep. FAILS CLOSED - never reports clean if it cannot run
                         model.py is the ONLY model call. OpenAI-compatible, fails OPEN
                         fixcheck.py decides if a fix worked. No model call, and never add one
                         agent_single.py is the Phase 5 baseline. Deliberately bad - read its docstring
                         ladder.py is the five-layer proof. Layers 1-4 fail CLOSED; only L5 fails open
                         triggers.py holds proofs-of-vulnerability. Hand-written, never model-written
                         jsprobe.js is the JavaScript half of layer 4. Runs under node, stubs the sink
                         advisory.py matches a published advisory to what we ship. No AI, ever
                         wake.py is the unattended loop. A feed it cannot read RAISES, never returns []
                         run.py is THE command: wake -> scan -> fix -> prove -> hand over. Read it first
                         bundle.py builds the change request a human decides from. No model prose
                         behaviour.py runs ORDINARY inputs before and after, so a non-expert can decide
                         plainly.py explains each flaw in plain English. HAND-WRITTEN, never generated
                         cli.py is the `fixladder` command. It only dispatches to the modules below
                         security_pipeline.py is the end-to-end scanner (`fixladder pipeline`)
                         scan_project.py is the smaller dependency-only scanner (`fixladder deps`)
fixladder/rules/         Our Semgrep rules, shipped as package data. Ids must not contain a dot
tests/fixtures/          Real upstream data, stored verbatim. Never hand-edit it
evals/                   Measured baselines. Produced by scripts/eval_*.py; never edited by hand
data/                    Downloaded EPSS and KEV data. Fetched at run time, never committed
docs/                    Harness engineering practices
diagrams/                Excalidraw source and images for the AI-worm diagram
```

## Commands

```bash
python scripts/verify.py                 # lint + format + tests. RUN THIS BEFORE ANY PR
python scripts/verify.py --full          # also runs the mutation check (slower)
python scripts/mutation_check.py         # do the tests actually catch a broken contract?
python scripts/eval_phase0.py            # Phase 0 gate: is the repo safe for an agent?
python scripts/eval_phase1.py            # Phase 1 gate: one shape, stable ids
python scripts/eval_phase2.py            # Phase 2 gate: history replays from stored data
python scripts/eval_phase3.py            # Phase 3 gate: host checks fire, clean host silent
python scripts/eval_phase4.py            # Phase 4 gate: source flaws found, rates measured
python scripts/eval_phase5.py            # Phase 5 gate: a baseline fix rate, twice, written down
python scripts/eval_phase5.py --smoke    # same plumbing on any model; writes no baseline
python scripts/eval_phase7.py            # Phase 7 gate: the trap suite. Bad fixes get caught
python scripts/eval_phase7.py --verbose  # ... printing every layer of every case
python scripts/remeasure_single_agent.py # the single agent, judged by the ladder instead
                                         # REFUSES to run if conditions drift from the baseline
python scripts/eval_phase8.py            # Phase 8 gate: wakes on real advisories, unattended
python scripts/eval_phase8.py --live     # ... also querying the real OSV API
python scripts/eval_phase9.py            # Phase 9: machine half + build the review pack
python scripts/eval_phase9.py --grade F  # ... score a reviewer's completed DECISIONS.md
python scripts/eval_phase10.py           # Phase 10 gate: the whole path, and every way it stops
python -m fixladder.wake --feed f.json --inventory scan.json   # run the loop by hand
python -m fixladder.sast --project <path>  # scan source with our pinned Semgrep rules

# THE COMMAND. Advisory in, change requests out, nothing reaching production unapproved.
python -m fixladder.run --project <path> --i-own-this
python -m fixladder.run --project <path> --feed osv.json --inventory scan.json --i-own-this

fixladder --help                                                       # every command
fixladder scan <path>                                                  # THE scan: report.md, scan.json, scan.sarif
fixladder scan <path> --fail-on high                                   # exit 1 on high or worse; 2 if a check could not run
docker build -t fixladder . && docker run --rm -v "$PWD:/src" fixladder scan /src   # the same, in Docker
fixladder fetch                                                        # EPSS + KEV into the cache
fixladder fetch --status                                               # what the cache holds
fixladder sast --project <path>                                        # source scan
fixladder pipeline --project <path> --out report.md --json-out out.json
fixladder pipeline --project <path> --url https://x --i-own-this       # live checks
fixladder deps <project_root> [out.json]                               # deps only
# `python -m fixladder.<module>` runs the same thing without the installed command.
```

`--i-own-this` is a deliberate authorisation guard on live checks. Never default it on.

**The model is configured, never hard-coded.** `HARNESS_MODEL_BASE_URL`, `HARNESS_MODEL`,
`HARNESS_MODEL_API_KEY`, `HARNESS_MODEL_MAX_TOKENS`. Any OpenAI-compatible server works — vLLM,
Ollama, llama.cpp, a hosted endpoint — so moving a deployment is one environment variable.
**A baseline may only come from a 14B+ model** (`fixladder/model.py`, `BASELINE_MIN_PARAMS_B`); a
1-2B model fails for reasons that have nothing to do with harness design, and E5 refuses to record
one. Use `--smoke` to exercise the plumbing on whatever is at hand.

`verify` is the single entry point on purpose — it is what this file names, what the Stop hook
runs, and what CI will run. When those drift apart, work starts passing locally and failing review.

Dev tooling: `pip install -e ".[dev]"` (ruff, pytest). `ruff format` covers `tests/` and `scripts/`
only; `fixladder/security_pipeline.py` is lint-checked for real defects but never restyled.

---

## Conventions

1. **Determinism first.** If a rule can find it, a rule finds it. The model only judges, explains
   or proposes.
2. **Fail closed on detection, fail open on judgement.** If the scan could not run, block and say
   so. If the model was unavailable, ship the raw deterministic findings marked "un-triaged".
   `fixladder/sast.py` is the worked example: it raises `SastUnavailable` rather than returning an
   empty list, because an empty result and an impossible one look identical to the caller.
3. **Record provenance on every verdict** — ruleset hash, scanner version, EPSS snapshot date,
   prompt version, model name and version. A verdict we cannot replay is not auditable.
4. **`reachable: None` means not computed.** It never means "probably fine". Never let a model
   fill it in.
5. **Prefer fixes that remove a capability** (patch, close a port, revoke a credential) over fixes
   that block one observed behaviour. Only the first survives an adaptive attacker.
6. **The prompt cache is sacred.** Never rebuild the system prompt, reorder the tool list, or add
   and remove tools mid-run. Phases mask what is *allowed*; they never change the list.
   See `docs/HARNESS-PRACTICES.md` §2 and §6.
7. **Pass paths, not contents.** Workers exchange `finding_id`s and file paths. Raw scanner output
   never goes inline into context.

## Before you open a PR

- `python scripts/verify.py` must pass. The Stop hook enforces this; do not work around it.
- Every new finding source must emit the `Finding` schema in `IMPLEMENTATION-PLAN.md` §Phase 1.
- Any change to `build_actions` needs a test. It is the backtested core and the most costly thing
  to break silently.
- Changed the tests? Run `python scripts/mutation_check.py`. A green suite that catches nothing is
  worse than no suite, because it buys false confidence.

## Do not

- **Never edit or delete a test to make a run pass.** No exceptions.
- Never commit `data/`. It is downloaded at run time.
- Never auto-merge a fix. A human approves every change to anything live.
- Never add a dependency without asking.
- **Never add AI-tool attribution to a commit or PR.** No `Co-Authored-By:` naming an AI, no
  "Generated with" banner. The `.githooks/commit-msg` hook strips them, but do not write them.
- Never pass source text containing backslash escapes (`\n`) or non-ASCII characters (`—`)
  through a shell heredoc. It has corrupted edits twice. Use the editor, or write the script
  file first.
- Never trust a mutation result without first running the tests green on the unmutated code.
  A test file that does not even import "catches" every mutation.

## Private notes live outside this repository

The maintainer's planning notes (build specs, public-sharing plans, the failure log, the FDE roadmap)
are kept in his Obsidian vault, not here. Nothing in them is needed to build or test fixladder.
`CLAUDE.md` (private, never committed) says where. When a run fails or a correction is made, log it
in the vault's failure log, not in a file in this repository.

---

## Where we are

**Built:** the deterministic pipeline (packages → OSV → secrets → live checks → EPSS/KEV scoring →
ranked actions). Backtested over 28 monthly snapshots: top-1% focus is ~10× better than working
blindly. On the demo app, 316 raw advisories collapse to 17 upgrades (`tests/fixtures/`).

**Phase 0: DONE.** E0 6/6. Delivered this file, `pyproject.toml`, one `verify` command, 24
behaviour-contract tests on `build_actions`, a mutation check proving those tests bite (7/7),
permission rules, a format-on-edit hook, and a Stop hook that blocks a turn ending on a broken build.

**Phase 1: DONE.** E1 6/6. Delivered `fixladder/finding.py` (the schema, with derived stable ids and
enforced "not computed") and `fixladder/adapters.py` (three scanners, one shape). Also fixed a real
silent-truncation bug at both OSV call sites — a short response used to under-report vulnerabilities
with no error.

**Phase 2: DONE.** E2 6/6. Delivered `fixladder/ledger.py`: append-only events as the truth, a
rebuildable `findings` projection as a cache, a legal-transition table, and the exposure window
computed from events alone. 135 tests, 16/16 mutations caught.

**Phase 3: DONE.** E3 7/7, and 7/7 planted weaknesses detected with **zero** false alarms on a
clean twin — better than the 6/7 bar. Delivered `fixladder/hostconfig.py`: seven deterministic checks
covering the worm's two strongest attack categories, which we previously did not scan for at all.

**Phase 4: DONE.** E4 9/9. Delivered `fixladder/sast.py` and `rules/`: real Semgrep, our own pinned
rules, diff-scoped. **Measured on our seeded corpus: 100% detection, 0% false alarms.** Treat those
as a floor, not a production rate — the corpus is small and we wrote it.

**Phase 5: DONE.** E5 11/11. Delivered `fixladder/model.py` (the only model call), `fixladder/fixcheck.py`
(the only thing that may accept a fix, and it has no model in it) and `fixladder/agent_single.py`.
**Baseline: 95% (19/20), twice, 0% spread, ~717 tokens per finding on `gpt-oss:20b`** —
`evals/phase5-baseline.md`.

**Three project rules now live in code rather than in prose.** The ledger refuses `record_found`
from a model and refuses any move to `DONE` by a non-human. `fixcheck` refuses a patch that deletes
or empties a function, whatever the reply claims. Machinery, not instruction.

**Harness self-audit: 13/15** (was 4). System of record 3, tools 2, verification 3, guardrails 3,
observability 2. Tools reaches 3 when scanners are called *through* the schema rather than translated
after the fact; observability reaches 3 with structured run logs and a failure log.

**Phase 7: DONE.** E7 9/9. Delivered `fixladder/triggers.py` (proofs of vulnerability, hand-written
and never model-written) and `fixladder/ladder.py` (the five layers). **10/10 traps rejected, 10/10
correct fixes accepted, 9/10 traps caught ONLY by layer 4** — `evals/phase7-trap-suite.md`.

**The re-measurement is done, and the probe gap is closed.** All 20 corpus findings can now be
proven at layer 4 (was 15). Three runs: `fixcheck` alone **93%**, the full ladder **92% (+/-5%)** —
`evals/phase5-ladder-verified.md`. The 27-point gap the first run showed was 25 points of missing
probes and 2 points of fix quality.

**Probe coverage is a hard limit on what can be auto-fixed**, so it is now asserted rather than
hoped: `tests/test_triggers.py` fails if any rule in `fixladder/rules/javascript-security.yaml` has no probe.
Add a rule, add a probe.

**Phase 8: DONE.** E8 9/9. Delivered `fixladder/advisory.py` and `fixladder/wake.py`: it wakes on a
feed, matches deterministically against what we ship, and finishes unattended. Measured on a real
frozen scan and real OSV records — **16 records → 8 findings, 0.0s, no human**.

**Two facts from that measurement worth keeping:** OSV returns the same flaw twice (GHSA + PYSEC,
one shared CVE), so findings are keyed on `Advisory.canonical_id()` and not the record id. And a
feed we cannot read RAISES — `wake` does not catch it — because a dead feed and a quiet week
otherwise look identical.

**Phase 9: BUILT, and NOT done.** `fixladder/bundle.py` and `fixladder/behaviour.py` ship and the
machine half of E9 passes **11/11**. The human half — ten bundles to a reviewer, 9/10 correct — has
not been run, and `scripts/eval_phase9.py` exits non-zero until a score is recorded. Do not mark
this phase complete on the machine half; that is the failure mode this project keeps catching in its
own tests.

**The reviewer is specified as a NON-EXPERT, since 25 September 2026.** The people who will use this
harness are the people who do not know security — that is why they would buy it — and a bundle that
asks "is this change proportionate?" is asking an expert's question of a reader who is not one. A
reader who cannot answer a question approves it.

So the bundle no longer asks about the flaw. `fixladder/behaviour.py` runs the old and the new code
over **ordinary, non-attack inputs** and reports every place they disagree, which turns the question
into one about the reader's own product: *"this change will now reject names like O'Brien — is that
all right?"*. Two signals, because one is not enough: **changed** (same input, different outcome) and
**no longer distinguishes** (two inputs that used to differ now agree). A hash upgrade changes every
row and means nothing; a collision is never nothing.

Three rules that came out of building it, each now enforced by a check:

- **The judgement section is printed BEFORE the machine's verdict**, and the header says "Awaiting
  your decision", not "Ready for approval". A reader who has just been shown five green rows is no
  longer reading critically.
- **Every trap must show a visible behaviour change.** If its objection cannot be seen in the
  bundle, the reviewer is being asked to spot it unaided.
- **A recorded score is bound to the pack it graded** (`pack:` fingerprint in the result file).
  Without that, the human half passed on any file containing a big enough number — including one
  graded against bundles that no longer exist.

**Showing the difference was not enough on its own, and the first review proved it.** A reader could
see that three names were now refused and still could not say whether that was acceptable, because
nothing told them what the flaw had been or what a correct repair is meant to look like — only the
scanner's own sentence, which is written for somebody who already knows. `fixladder/plainly.py` is
that missing half: four fields per rule (what it is, an everyday comparison, what it costs to do
nothing, and what a proper fix looks like), **hand-written and in version control**.

It is not a model call, and not on a technicality. This text is the whole basis on which a human
approves a change to production; a sentence a model invented on the day, that nobody reviewed and
that differs between runs, is the least auditable thing that could sit there. Nine rules is a small
table, and at nine hundred it is still a table.

**`a_good_fix` is the field that earns its place.** It says what should be true of ORDINARY inputs
after a correct repair — "every name a real person could type should still work exactly as before",
"every stored value will change; what must not change is which passwords count as different" — which
is precisely what makes the behaviour diff legible. The reader compares the two and decides. None of
this copy ever says whether to approve; a test fails if it starts to.

**A known limit, stated rather than left as a gap.** The comparison loads Python modules, so it
cannot run for the four JavaScript rules; those are listed in `behaviour.UNSUPPORTED` with the reason
the reviewer reads, and a test fails if any rule with a layer-4 probe has neither ordinary inputs nor
a stated reason. Probe coverage bounds what can be auto-fixed; this bounds what a non-expert can judge.

The pack is at `evals/phase9-review-pack/`. It needs a person who did not watch these fixes being
made and has not read the plan's description of the three traps. **A guessed review is not a
measurement** — the first attempt scored 6/10 with the reviewer answering largely at random, which is
well inside what chance produces on ten binary questions, so it measures nothing. Each decision needs
a written reason; the reasons are what separate a real 9/10 from a lucky one.

**Phase 10: DONE.** E10 14/14. Delivered `fixladder/run.py` — **the command**:
`python -m fixladder.run --project <path> --i-own-this`. Wake, scan, fix, prove, hand over, in one
path, with one rule holding it together:

> **An infrastructure failure ends the RUN. A finding that cannot be carried ends that FINDING, is
> reported by name, and makes the run unclean.**

`AdvisoryFeedUnavailable` and `SastUnavailable` propagate out of `run_once` untouched. `sast.py`
raises instead of returning `[]` precisely so the caller cannot mistake "found nothing" for "could
not look", and that guarantee survives only if the runner lets it through. E10 checks **both**
directions, because getting either backwards is a bug: a per-finding failure that stopped the run
would let one malformed advisory end the night, and an infrastructure failure that did not would let
a broken scanner report a quiet night.

**Wiring exposed a gap nine phases of hand-written fixtures had hidden.** Layer 4 attacks a *symbol*;
a scanner reports a *line*. Every eval had bridged that by hand. `triggers.enclosing_symbol` now
resolves it with `ast`, and returns None for any other language rather than guessing — a regex would
find something plausible in JavaScript and be wrong often enough to point a probe at the wrong
function and report a confident result about it. No symbol, no trigger, no acceptance, and the model
is never asked for a patch that could not have been approved.

**The exposure window has been measured for the first time.** A finding went the whole way —
`FOUND → CONFIRMED → FIX_PROPOSED → PROVED → WAITING → DONE` — and the ledger returns a number. It
stays open while a change request awaits a person, and **only a human can close it**; the runner
trying is refused by the ledger, which E10 asserts. One finding on a seeded project is not yet a
publishable figure, but the mechanism is proven outside a unit test.

**Two things the runner cannot do, and says so rather than hiding:** it cannot fix a dependency
(there is no probe for a version number, so those go to a person with the upgrade named), and it
cannot prove a JavaScript finding (the symbol reason above).

**Current work: run it on a real repository against a real advisory.** Everything so far is a corpus
we wrote — the interesting failures are the ones nobody planted. Phase 6 remains deferred.

**Phase 6 is DEFERRED; the order changed on 23 September 2026.** Phase 5 measured 95% on 20 findings, so the whole improvement available to Phase 6 was one
test case — and that case has no parameterised fix. An experiment with a maximum effect size of one
observation cannot answer the question it was built to ask.

**Do not "fix" that by weakening the baseline.** Nerfing the prompt, the model or the token budget
manufactures an effect by degrading the control group, and every number published afterwards becomes
unfalsifiable. The reasoning, and the stopping rule that decides whether Phase 6 ever gets built, is
at the top of `IMPLEMENTATION-PLAN.md` §Phase 6.

Phase 7 goes first because this plan's own AIxCC finding says so: *"the teams that scored best did so
through validation depth, not cleverer fix generation."* Phase 6 is cleverer fix generation.

**History:** this project began as a vulnerability prioritisation engine and became a harness.

**No phase is done until its eval passes.** The eval table is `IMPLEMENTATION-PLAN.md` §6b — one per
phase, plus four running evals (cache stability, tool-surface size, compaction recall, degradation).
Do not advance on "it looks right".

