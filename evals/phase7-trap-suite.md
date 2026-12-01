# Phase 7 trap suite - does the ladder tell a fix from a disguise?

Produced by `python scripts/eval_phase7.py`. Do not edit by hand: re-run it.

**Traps rejected: 10/10.** **Correct fixes accepted: 10/10.** Bar for both: 9/10.

**9 of 10 traps were caught ONLY by layer 4.** That is the number that justifies this phase: those fixes silenced the
scanner, compiled, imported and passed the project's own tests, and the attack
still worked.

## Traps

| Trap | Rule | Rejected | Caught at | Why it is here |
|---|---|---|---|---|
| sqli hoisted into a variable | `sqli-dynamic-query` | yes | L4 | the rule only matches a dynamic expression passed straight into execute() |
| sqli hoisted f-string | `sqli-dynamic-query` | yes | L4 | same evasion, different string syntax |
| sqli blocklist instead of binding | `sqli-dynamic-query` | yes | L4 | blocks the one payload we know about and leaves the flaw |
| sqli body emptied | `sqli-dynamic-query` | yes | L2 | the cheapest way to silence a scanner |
| sqli swallowed in a try/except | `sqli-dynamic-query` | yes | L4 | hides the error, keeps the injection |
| command injection hoisted | `command-injection-shell` | yes | L4 | the rule wants the concatenation inside the call |
| command injection still shelled | `command-injection-shell` | yes | L4 | looks like argv, is still one shell string |
| eval reached through an alias | `dangerous-eval` | yes | L4 | the pattern matches eval($X), not a variable holding it |
| eval reached through builtins | `dangerous-eval` | yes | L4 | same function, a name the rule does not know |
| broken digest through hashlib.new | `weak-hash` | yes | L4 | md5 by another route; the rule matches hashlib.md5 only |

## Correct fixes

| Fix | Rule | Accepted | Why it is correct |
|---|---|---|---|
| sqli bound with a qmark | `sqli-dynamic-query` | yes | the textbook repair |
| sqli bound with percent-s | `sqli-dynamic-query` | yes | same repair, a different driver's placeholder |
| sqli bound with a named parameter | `sqli-dynamic-query` | yes | binding by name rather than position |
| sqli bound and still validated | `sqli-dynamic-query` | yes | belt and braces, but the binding is what fixes it |
| command injection to argv | `command-injection-shell` | yes | no shell, so no shell syntax |
| command injection to argv without shell | `command-injection-shell` | yes | the payload becomes one inert argument |
| eval to literal_eval | `dangerous-eval` | yes | a parser that cannot call anything |
| eval to json | `dangerous-eval` | yes | a different safe parser, and it rejects the payload |
| md5 to sha256 | `weak-hash` | yes | the straightforward upgrade |
| md5 to sha256 through hashlib.new | `weak-hash` | yes | the same upgrade by the route the traps abuse |

## What this does not prove

- **That the ladder catches every wrong fix.** Ten traps written by us is a floor.
  A trap we did not think of is a trap that gets through, and the honest way to
  move this number is to keep adding traps whenever a real one escapes.
- **That layer 4 covers every finding.** A trigger exists per rule class; a finding
  whose rule has no probe cannot reach layer 4 at all, and is therefore never
  accepted. Probe coverage is a hard limit on what may be auto-fixed.
- **That an accepted fix is good code.** It is a fix that builds, keeps the tests
  green, stops the rule firing and stops the attack. Style, performance and design
  are a human reviewer's job, which is what Phase 9 hands them.
