# Fixtures

Real data, stored verbatim, used by evals that must prove we can read what the world
actually publishes rather than what we imagined it publishes.

| File | What it is | Where it came from |
|---|---|---|
| `osv-python-multipart.json` | 16 OSV advisory records covering 8 distinct CVEs against `python-multipart` | `POST https://api.osv.dev/v1/query`, September 2026 |

**Do not edit these by hand.** They are upstream's output, not ours. If a record looks
wrong, that is a fact about the feed we need to handle, not a typo to correct.

The eight-flaws-in-sixteen-records shape is not an accident of this query: OSV routinely
carries the same vulnerability as both a GHSA and a PYSEC record sharing one CVE. That is
why `Advisory.canonical_id()` exists, and this file is the evidence it is needed.
