# Changelog

## 0.1.0 (2026-12-07)

The first public release: scan and rank. No AI model is involved in anything this version reports.

### Added

- `fixladder scan PATH`: dependencies (OSV.dev), secrets, source code (Semgrep) and opt-in live
  checks in one command, ranked by EPSS and CISA KEV. Writes `report.md`, `scan.json` and
  `scan.sarif`.
- Exit codes: 0 when every requested check ran, 1 with `--fail-on` when a finding at or above that
  severity exists, 2 when a check could not run. 2 always wins over 1.
- `fixladder fetch`: downloads EPSS and CISA KEV into a per-user cache. Ranking refuses to run
  without them, and warns when they are more than 7 days old.
- SARIF 2.1.0 output, validated against the official schema, with repository-relative paths and a
  stable fingerprint per finding.
- A GitHub Action that scans and uploads the results to the Security tab.
- A Docker image: `docker run --rm -v "$PWD:/src" fixladder scan /src`.
- `examples/vulnerable-app/`, a deliberately insecure demo app with one planted flaw per source
  rule, a planted secret and old dependencies.

### Fixed

- Two JavaScript rules missed string-built SQL and shell commands when text followed the variable
  (`"... '" + x + "'"`), and fired on two literals joined together.
- The secrets check read nothing, and reported nothing, when the scanned folder was a subfolder of
  a git repository or not a repository at all.
