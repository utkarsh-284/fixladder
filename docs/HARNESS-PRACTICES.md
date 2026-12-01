# Harness Practices — What to Copy, and Why

**What this is:** the engineering lessons we are building Harness One on. Taken from a real,
shipping agent harness (Hermes, by Nous Research), from the team behind Manus, and from published
measurements.

**Why it exists:** we are building our first harness. These are the things that are expensive to
learn by making the mistake yourself.

**Read alongside:** `../IMPLEMENTATION-PLAN.md` (what we build) and `../AGENTS.md` (the rules).

---

## 1. Where this comes from

| Source | What it gives us |
|---|---|
| **Hermes Agent** (Nous Research) — read locally | A production harness whose selling point is persistent memory. Its memory contract, compaction design, storage-recovery rules, and its own two design invariants |
| **Hermes tool-deferral eval** — 288 live runs, 3 model sizes | Hard numbers on what shrinking the tool surface actually costs and saves |
| **Manus** (context-engineering write-up) | Cache economics, mask-don't-remove, filesystem as memory, recitation, keeping errors |
| Published 2026 work on caching and tool counts | Where models start to degrade, and what breaks a cache |

Hermes is a huge general-purpose agent — CLI, desktop, ~20 chat platforms, subagents, cron. **We
are building something far narrower.** Take the patterns, not the size.

---

## 2. The two rules everything else follows from

Hermes states these at the top of its own developer guide. They are the lens for every decision
below.

> **1. Per-conversation prompt caching is sacred.**
> A long-lived conversation reuses a cached prefix every turn. Anything that mutates past context,
> swaps toolsets, reloads memories, or rebuilds the system prompt mid-conversation invalidates that
> cache and multiplies cost. The one allowed exception is context compression.

> **2. The core is a narrow waist; capability lives at the edges.**
> Every tool is sent on every API call, so the bar for a new core tool is high. New capability
> should arrive as a script, a skill, or a plugin — not as core surface.

**Why rule 1 matters to us more than to most.** We run small open-weight models. Cached input is
roughly **10× cheaper** than uncached, and agent contexts are input-heavy — Manus reports a 100:1
input-to-output ratio. Breaking the cache is the single easiest way to make a cheap harness
expensive and slow.

---

## 3. Persistent memory — the pattern to copy

This is Hermes's headline feature, and the design is clean enough to lift almost directly.

### 3.1 The lifecycle

```
initialize                     once, at startup
   │
   ├── system_prompt_block()   STATIC text only. Goes in the cached prefix
   │
   ├── prefetch(query)         recalled context for THIS turn. Must be instant
   ├── ... the turn runs ...
   ├── sync_turn(...)          persist what happened. Non-blocking
   └── queue_prefetch(query)   start the NEXT recall in the background
   │
   ├── on_pre_compress(msgs)   ← the important one, see 3.3
   ├── on_session_end(msgs)    real session boundaries only, never per turn
   │
shutdown                       flush queues, close connections
```

### 3.2 Recall must never block the turn

The rule from their own contract, in their words: prefetch *"must be fast — recall in the
background and return cached results."*

The trick is `queue_prefetch`. After a turn finishes, the harness queues the next recall. It runs
while the user is reading or typing. Next turn, `prefetch` returns an already-computed answer.

**The user never waits for memory.** Copy this exactly. Recall on the critical path is the most
common way a memory system makes an agent feel slow.

### 3.3 Write memory *before* compression destroys it — `on_pre_compress`

This is the single best idea in the whole design.

Compaction summarises old messages away. Anything worth remembering that lived only in those
messages is gone. So the harness calls the memory system **first**, with the messages that are
about to be compressed, and lets it extract what matters.

Their contract even versions this: v1 was best-effort, v2 is a **fail-closed checkpoint** — the
compression does not proceed unless the memory write is durable.

**For us:** our agent runs unattended overnight. Whatever it learned about an asset during a run
must be written to the ledger before compaction, or it is lost. This hook is where that happens.

### 3.4 Do not recall on trivial prompts

Hermes has a hard-coded list: `yes`, `no`, `ok`, `thanks`, `hi`, `continue`, `go ahead`, `done`,
`lgtm`, and similar. On those, recall is skipped entirely.

Two reasons, and the second is the interesting one:

- it saves a round-trip
- it *"keeps stale context from derailing one-word replies"*

Injecting recalled context into "ok, do it" can genuinely change what the agent does next. Skipping
is safer, not just cheaper.

### 3.5 Static and dynamic memory go in different places

- `system_prompt_block()` → **static** text, part of the cached prefix
- `prefetch()` → **dynamic** recall, injected per turn, outside the cached prefix

Mixing them is how you break the cache every turn without noticing. Keep the split.

### 3.6 Only the primary agent writes

`initialize` receives an `agent_context`: `primary`, `subagent`, `cron`, or `flush`. Their guidance
is to **skip writes for non-primary contexts.**

Otherwise a subagent's scratch reasoning gets promoted to durable memory, and the memory fills with
noise nobody chose to save.

### 3.7 One memory backend at a time

Hermes allows exactly one external memory provider, and says why: *"tool-schema bloat, conflicting
backends."*

Two memory systems means two sets of tools in every request and two answers to "what do we know."
Pick one.

---

## 4. Forgetting well — compaction

Hermes has two modes, and the reasoning behind them is worth understanding before we build ours.

| | **Batch** (their default) | **Micro-compaction** (opt-in) |
|---|---|---|
| When | Once, when the transcript crosses a threshold | A little after every turn |
| Stalls | One long pause mid-session | Spread out |
| Context size | Sawtooths up to the limit and back | Stays low and flat |
| Prompt cache | Intact between compactions | **Broken every turn** |

Micro-compaction is **off by default**, and the honest framing in their own docs is *"a trade of
one cost for another, not a saving."*

### 4.1 Never compact the user's own words

The best rule in the design, and it generalises far beyond Hermes.

Compaction starts at the *assistant* message and walks past user messages. **What the user typed
stays verbatim for the whole session.**

Their reasoning: what the assistant produces is mostly an account of what it did — "read this file,
ran that command" — which survives summarising with little loss. Instructions are different. They
are the intent everything else derives from, and they cannot be reconstructed from the work that
followed.

> Paraphrasing "use the existing retry helper, don't add a new one" into a summary is exactly how an
> agent ends up confidently doing the thing you told it not to, six turns later.

**Compact the derived material. Keep the source of truth.**

### 4.2 Protect the head and the tail

- **Head** — the system prompt and opening messages. Founding instructions are never paraphrased.
- **Tail** — a token-budgeted window of recent messages, kept in full.

Compaction only ever works in the middle.

A consequence worth knowing in advance: early in a session almost everything is protected tail, so
the first passes reclaim nearly nothing. That is correct behaviour, not a bug.

### 4.3 One rolling summary, and defrag it

Keep **one** running summary that each new chunk merges into — not a pile of per-chunk summaries.
Old summary markers are dropped as they are superseded, because the current summary already contains
them. Leaving them stacks near-duplicates and the transcript grows every turn instead of shrinking.

When the running summary itself gets baggy (theirs: 2000 tokens), **defrag** — re-summarise the
summary. It touches no messages and moves no cursor.

The summariser is also told to replace any credentials it meets with `[REDACTED]`.

### 4.4 The transcript is the source of truth

The compaction cursor lives in memory, but if it is missing or wrong — fresh process, resumed
session — it is recovered by scanning the transcript for the last summary marker.

So resuming a session never re-summarises work already done. **State that can be derived from the
durable record should be derived from it, not trusted from memory.**

### 4.5 Three strikes, then skip

If the same chunk fails to summarise three times in a row, the cursor advances past it anyway.

Without that, one bad chunk is retried on every turn forever. The skipped messages get picked up by
the next batch pass. **Any retry loop in an unattended agent needs a give-up rule.**

### 4.6 Use a small, fast, non-reasoning model to summarise

Their guidance is blunt and matches our own model plan:

- **Latency dominates**, because a pass runs every turn.
- **Reasoning models are a poor fit.** Merging text into a summary is mechanical. A thinking model
  spends reasoning tokens on it and is much slower for no benefit.

A measured example from their docs: a 7B 4-bit instruct model, running locally, took ~31 seconds per
pass. That is the shape of the cost — real, not a rounding error.

### 4.7 Measure occupancy, not tokens saved

Judging compaction on tokens saved undersells it. The number that matters is **occupancy** — how
full the window is being kept, as a share of the compaction threshold.

A worked example from a real 3.5-hour session in their docs:

| pass | tokens | delta | occupancy |
|---|---|---|---|
| 1 | 27,479 → 27,778 | **+299** | 8.7% |
| 3 | 58,309 → 55,915 | −2,394 | 17.5% |
| 5 | 74,659 → 70,264 | −4,395 | 22.0% |

Three things to read off it, all of which we should expect in our own build:

- **The first pass costs tokens.** Inserting the summary marker carries ~400 tokens of fixed
  scaffolding. Break-even is normally the second or third pass.
- **Occupancy flattened** at ~22% and stopped climbing. That is equilibrium.
- **No batch compaction fired all session.** The long stall never happened.

### 4.8 Never rely on compaction for critical rules

Anything that must always hold belongs in the **system prompt**, where it survives every
compression. Our never-detect rule, the never-edit-a-test rule, the deny list — all of those live in
`AGENTS.md`, not in conversation.

---

## 5. Keeping it light — the tool surface

### 5.1 The measured numbers

Published 2026 work found tool-calling accuracy **declines beyond about 30 tools** and is close to
guaranteed failure beyond 100 for a mid-size model. The failure mode is **attention fragmentation**:
choosing from 107 options consumes so much of the model's budget that less is left for the task.

We plan to run small models. This limit binds us harder than it binds anyone using a frontier model.

### 5.2 What deferral actually bought — 288 live runs

Hermes A/B-tested moving tools out of the always-visible set and behind a search bridge. 14 tasks,
3 reps, three model sizes.

**Setup:** 27 direct tools (47.4KB of schema) → 12 direct + 19 deferred (21.0KB, **−56% schema**).

| model | tokens | accuracy | wall time |
|---|---|---|---|
| large | **−23%** | −0.06 | flat |
| medium | **−11%** | **+0.05** | flat |
| small (27B) | **−7%** | −0.01 | **+48%** |

Grand accuracy 0.923 → 0.916 — flat within noise. **Tokens down on every model.**

Four things to take from this:

1. **A control task using only always-visible tools came in 49% cheaper at identical accuracy.** That
   is a pure schema-shrink win with no behaviour change. Shrinking the eager surface is free money.
2. **Weaker models sometimes got *better*.** Their note: *"the focused catalog line beats 27
   competing schemas for weaker models."* Encouraging for our small-model plan.
3. **The small model paid +48% wall time.** Deferral costs extra discovery round-trips, and a small
   model pays real latency for each. If we defer, we should expect this and measure it.
4. **The one real regression is the lesson.** Their `clarify` tool — ask the user a structured
   question — was used 18/18 times when visible and 7/18 when deferred. Models still asked, but as
   plain text, which broke the flow.

> **Rule:** a tool that must fire reliably at a specific moment stays eager. Deferral is for the
> long tail.

For us: the tools that write the ledger and record provenance are not optional and must not be
deferred.

### 5.3 Mask tools, do not remove them

From Manus, and it follows straight from the cache rule.

Removing a tool from the list mid-conversation changes the prefix and invalidates the cache. Worse,
the model gets confused about tools it can see referenced in earlier messages but can no longer
call.

**Keep the tool list stable and constant. Constrain what is *allowed* instead.** Consistent name
prefixes (`scan_*`, `fix_*`, `ledger_*`) make whole groups easy to allow or block per phase.

This fits our phase design well: each phase exposes a different tool family, and if we implement
that by rebuilding the list we will break the cache at every phase boundary.

### 5.4 The footprint ladder

Hermes's order of preference for adding capability, hardest-to-justify last:

```
extend existing code
  → a script or skill
    → a tool that only appears when its service is configured
      → a plugin
        → a new core tool           ← last resort
```

Our version: before adding a tool to the always-visible set, ask whether it could be a script the
`terminal` tool runs instead.

---

## 6. Keeping it light — what breaks the cache

A checklist. Every item is a real, documented cause.

| Breaks the cache | Instead |
|---|---|
| A timestamp near the top of the system prompt | Put volatile values at the end, or leave them out |
| Tool list order changing between requests | Fixed order, always |
| Adding or removing tools mid-conversation | Keep the list stable, mask what is not allowed |
| Reloading memories into the system prompt mid-session | Static block at start; dynamic recall per turn |
| Rewriting past messages | Append-only, except compaction |
| Non-deterministic JSON serialisation | Sort keys. Pin the serialiser |

**Deferred invalidation.** When a setting really must change, Hermes defaults to applying it *next
session*, with an opt-in flag to apply now. Copy this: a config change should not silently cost the
user their cache mid-run.

---

## 7. Use files as memory

From Manus, and it suits us unusually well.

Treat the filesystem as *"unlimited in size, persistent by nature, and directly operable by the agent
itself."*

The valuable property is **restorable compression**. Drop a large file's contents from context but
keep its path. Drop a scan's raw output but keep the path to the saved JSON. Nothing is irreversibly
lost, because the agent can read it back.

Our pipeline already writes `--json-out`. So the rule is: **the agent passes paths around, not
contents.** A finding in context should be a `finding_id` and a path, not an inlined scanner dump.

## 8. Recitation — keep the goal in recent context

Manus writes and rewrites a `todo.md` as it works, which pushes the objective back into recent
context. It is a deliberate fix for the model losing the plot in a long loop — theirs average ~50
tool calls.

Cheap to implement and it needs no architecture change. Our Progress worker should rewrite a short
"what we are doing and what is left" block each pass.

## 9. Leave failures in context

Both sources say this, and it is counter-intuitive enough to state plainly.

Do not scrub failed attempts before the next attempt. The failed action and its error message are
the only evidence the model has for updating its approach. Erasing them removes the learning signal
and the agent repeats the mistake.

Manus calls error recovery *"one of the clearest indicators of true agentic behavior."*

This is also exactly what made the worm's rotation system work — it dropped strategies it had
watched fail.

## 10. Vary the format slightly

A subtle one from Manus. If every step in context looks identical, the model starts imitating the
*pattern* rather than reasoning, and drifts.

The fix is small amounts of structured variation — alternate phrasing, minor differences in ordering
or formatting. Worth knowing about if we see our agent doing the same wrong thing rhythmically.

---

## 11. Reliability — storing state

Hermes's memory sits in SQLite, and its recovery rules are hard-won. This section is short but it is
the difference between a bad day and a lost database.

### 11.1 Separate canonical data from derived indexes

Two classes of data:

- **Canonical** — the sessions and messages themselves. The truth.
- **Derived** — search indexes built from them. Rebuildable.

When a derived index goes bad, the harness records a `stale` marker, **drops the index triggers**,
retries the write without them, and serves searches from a slower fallback path.

> A damaged search index must never turn a single write into an unbounded rebuild on the live path.

For us: the ledger is canonical. Any index over it is derived and disposable.

### 11.2 On real corruption, stop writing immediately

If the database file itself is corrupt, Hermes **quarantines the handle**: the failing write raises,
later writes fail immediately without touching the file, the connection never reopens, and the
shutdown checkpoint is skipped.

Their field note is the reason, and it is worth reading twice:

> a handle that kept writing for ~50 minutes after the first structural error checkpointed 15 pages
> under the wrong page numbers on shutdown, and turned a damaged-but-readable file into one that no
> longer opened at all.

**Stopping the writes is the protection.** Meanwhile pending work spills to plain files so nothing
is dropped.

### 11.3 Never delete canonical rows to make an index error go away

Their words. When repair fails, preserve both the live database and the backup.

Our equivalent: never delete ledger rows to fix a reporting bug. The ledger is our exposure-window
evidence.

---

## 12. Reliability — degrade, do not die

Every optional part of Hermes is best-effort. Micro-compaction *"is wrapped so that any exception is
logged and swallowed — a failure returns the conversation unchanged and the turn completes
normally."*

This matches the posture already in our plan, and the split is what matters:

| Part | If it fails |
|---|---|
| Detection (scanners) | **Fail closed.** Block and say so. We cannot claim safety we did not check |
| Model judgement | **Fail open.** Ship raw deterministic findings, marked un-triaged |
| Memory / recall | Fail open. Continue without it |
| Compaction | Fail open. Leave the transcript alone, count the failure |
| Telemetry | No-op. Instrumentation must never break what it measures |

One more of theirs, easy to get wrong: telemetry reads only cached values. It never issues a network
call to enrich a log line, *"because telemetry must never be what blocks a turn."*

---

## 13. What this changes in our plan

Concrete decisions, so this document is not just reading.

| Practice | What we do in Harness One |
|---|---|
| Recall off the critical path | Ledger lookups run in the background between phases, never inside a worker call |
| `on_pre_compress` | Add a checkpoint before any compaction: flush findings to the ledger first |
| Never compact the user's words | Our equivalent: **never summarise a finding's `provenance`**. It is the source of truth |
| Static / dynamic split | Asset facts and rules go in the system prompt. Per-finding recall is injected per turn |
| Stable tool list | Phases mask which tools are *allowed*. They never rebuild the list |
| Eager vs deferred | Ledger-write and provenance tools stay eager. Long-tail scanners can be deferred |
| Files as memory | Workers pass `finding_id` and paths. Never inline raw scanner output |
| Keep failures | Failed fix attempts stay in context for the retry, as a structured dead-end list |
| Three strikes | Any per-finding retry gives up after 3 attempts and records why |
| Compression model | Small, fast, **non-reasoning** instruct model. Not our Action-tier model |
| Canonical vs derived | Ledger is canonical. Indexes are rebuildable. Corruption stops writes at once |
| Critical rules | Live in `AGENTS.md`, never only in conversation |

**One number to hold on to:** the eager-surface control in the deferral eval came in **49% cheaper at
identical accuracy**, purely by sending fewer tool schemas. Before optimising anything clever, count
our tools.

---

## 14. What not to copy

Hermes is a mature, general-purpose product. Some of its machinery would be dead weight for us.

| Do not copy | Why |
|---|---|
| The plugin and provider abstraction | Built for many backends by many contributors. We have one, and abstractions with no second implementation are speculative |
| Micro-compaction, at first | Off by default even in Hermes. Batch compaction is simpler and the cache cost is real. Add it only if occupancy proves we need it |
| The full state module family | ~15k lines across 20+ modules, serving sessions, search, telegram, gateways. We need a findings table and an append-only events table |
| Multi-platform gateways | We have one entry point: a scheduled trigger |
| Their tool count | 27 eager tools is already past where small models degrade. Our target is well under that |

**The general rule:** copy the *reasoning* behind each pattern. Copy the code shape only where we
have the same problem.

---

## 15. Sources

- **Hermes Agent**, Nous Research — read locally at `%LOCALAPPDATA%\hermes\hermes-agent`.
  Specifically: `agent/memory_provider.py` (the memory contract), `docs/micro-compaction.md`,
  `docs/state-db-recovery.md`, `AGENTS.md` (the two invariants and the footprint ladder),
  `evals/core_tool_deferral/results/SUMMARY.md` (the 288-run A/B), `evals/compaction/README.md`.
- **Manus**, *Context Engineering for AI Agents: Lessons from Building Manus* — cache economics,
  mask-don't-remove, filesystem as context, recitation, keeping errors, few-shot ruts.
- Published 2026 work on prompt caching as a harness constraint and on tool-count degradation
  (accuracy declining past ~30 tools; attention fragmentation).
- Srinivasan, *Harness Engineering Build Guide* — the five-part model this project uses.

**If you read one thing:** `docs/micro-compaction.md` in the Hermes install. It is the clearest
worked example of a harness feature documented with its costs stated honestly, including the
argument against turning it on.
