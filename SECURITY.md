# Security policy

## Reporting a flaw in fixladder

Please report security flaws in fixladder itself by email to **utkarsh@utniv.com**, not in a
public issue. Include what you found, how to reproduce it, and which version or commit you used.

You should get a reply within a week. Once a fix is ready, the report is credited in the changelog
unless you would rather it was not.

## What counts

In scope: anything in this repository that could harm a person running fixladder. For example:

- a crafted project, advisory feed or risk-data file that makes fixladder run code, write outside
  its output folder, or leak a secret value it found;
- a scan that reports clean when a check did not run;
- the GitHub Action or the Docker image doing more than they say they do.

Out of scope:

- `examples/vulnerable-app/`. It is insecure on purpose.
- Flaws fixladder fails to find in your code. Those are welcome as ordinary issues: a missed flaw
  is a rule to add.

## Supported versions

| Version | Supported |
|---|---|
| 0.1.x | Yes |
