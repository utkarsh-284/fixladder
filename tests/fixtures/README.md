# Fixtures

Real data, stored verbatim, used by evals that must prove we can read what the world
actually publishes rather than what we imagined it publishes.

| File | What it is | Where it came from |
|---|---|---|
| `osv-python-multipart.json` | 16 OSV advisory records covering 8 distinct CVEs against `python-multipart` | `POST https://api.osv.dev/v1/query`, September 2026 |
| `pipeline_sample.json` | The scanner's output for `examples/vulnerable-app`: 18 packages, 316 advisories, 17 ranked actions | `fixladder pipeline --project examples/vulnerable-app --json-out ...`, 2 December 2026, EPSS scores of 30 November 2026 |

`pipeline_sample.json` is real scanner output, but of a project we made up, with old versions
pinned on purpose. It ships `python-multipart` 0.0.9 so the advisories above have something to
match. To refresh it, re-run the command and replace the file whole; expect the counts to move,
because OSV keeps publishing.

**Do not edit these by hand.** They are upstream's output, not ours. If a record looks
wrong, that is a fact about the feed we need to handle, not a typo to correct.

The eight-flaws-in-sixteen-records shape is not an accident of this query: OSV routinely
carries the same vulnerability as both a GHSA and a PYSEC record sharing one CVE. That is
why `Advisory.canonical_id()` exists, and this file is the evidence it is needed.
