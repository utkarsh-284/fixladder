# The single agent, re-measured through the ladder

Produced by `python scripts/remeasure_single_agent.py`. Do not edit by hand.

Same agent, same corpus, same model and prompt as `phase5-baseline.md`. The only
thing that changed is who decides whether a fix worked.

Every rate below is the **mean of 3 runs**, with the spread beside it. One run is one draw; the spread is the noise floor anything claiming to beat this has to clear.

| | Rate | What it means |
|---|---|---|
| Phase 5, `fixcheck` only | **93%** +/-5% | parses, rule silent, nothing new, nothing deleted |
| Phase 7, full ladder | **92%** +/-5% | the above, plus it builds, plus the attack no longer works |
| **Gap** | **2%** | fixes that looked right and were not proven |

**All 20 findings can be proven at layer 4**, so the
headline rate is the agent's own and carries no probe-coverage discount.

## Where the fixes died

| Outcome | Count |
|---|---|
| L2 | 1 |
| accepted | 19 |

## Every finding

| File | Rule | fixcheck | ladder | Died at | Provable |
|---|---|---|---|---|---|
| `app/admin.py` | `dangerous-eval` | yes | yes | - | yes |
| `app/audit.py` | `sqli-dynamic-query` | yes | yes | - | yes |
| `app/backup.py` | `command-injection-shell` | yes | yes | - | yes |
| `app/cache.py` | `unsafe-deserialization` | yes | yes | - | yes |
| `app/calc.py` | `dangerous-eval` | yes | yes | - | yes |
| `app/dns.py` | `command-injection-shell` | yes | yes | - | yes |
| `app/fetcher.py` | `requests-verify-disabled` | yes | yes | - | yes |
| `app/netcheck.py` | `command-injection-shell` | yes | yes | - | yes |
| `app/orders.py` | `sqli-dynamic-query` | yes | yes | - | yes |
| `app/passwords.py` | `weak-hash` | yes | yes | - | yes |
| `app/reports.py` | `sqli-dynamic-query` | no | no | L2 | yes |
| `app/session.py` | `weak-hash` | yes | yes | - | yes |
| `app/settings.py` | `unsafe-deserialization` | yes | yes | - | yes |
| `app/tokens.py` | `weak-hash` | yes | yes | - | yes |
| `app/upstream.py` | `requests-verify-disabled` | yes | yes | - | yes |
| `app/users.py` | `sqli-dynamic-query` | yes | yes | - | yes |
| `web/comments.js` | `xss-innerhtml` | yes | yes | - | yes |
| `web/plugins.js` | `dangerous-eval-js` | yes | yes | - | yes |
| `web/profile.js` | `xss-innerhtml` | yes | yes | - | yes |
| `web/tools.js` | `child-process-shell-injection` | yes | yes | - | yes |

## What this number is not

- **Not a verdict on the model.** It is a verdict on one agent design: one
  conversation, all five roles, no retry, whole file in and out.
- **Layer 3 proved nothing here.** The Phase 5 corpus is twenty standalone files
  with no test suite, so layer 3 reports a non-blocking gap on every case. Adding
  tests would change the corpus and break the comparison with the baseline.
- **Probe coverage is not a limit here, and will be elsewhere.** Every finding
  in this corpus has a layer-4 probe. A rule without one can never be proven,
  and therefore can never be accepted - so this rate does not transfer to a
  corpus containing flaw classes we have no probe for.
- **Not a single measurement.** 3 runs; 1 finding never accepted, 2 findings that flipped between runs. Flipped: `app/admin.py`, `web/plugins.js`.
