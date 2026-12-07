# Contributing

Thank you for helping. Issues and pull requests are welcome, especially a flaw fixladder missed:
that is a rule to add.

## Set up

```bash
git clone https://github.com/utkarsh-284/fixladder && cd fixladder
python -m venv .venv && . .venv/bin/activate     # Windows: .venv\Scripts\activate
pip install -e ".[dev,sast]"
python scripts/verify.py                         # lint, format and every test
```

`verify.py` must pass before a pull request. CI runs the same command.

## The rule every change keeps

> A model may propose and may reject. It may never report a flaw or approve a change.

Detection is deterministic code. A pull request that lets a model decide something *is* a
vulnerability will not be merged, however well it works.

## Adding a source rule

1. Add it to `fixladder/rules/python-security.yaml` or `javascript-security.yaml`. Rule ids must
   not contain a dot.
2. Add a test that it fires on unsafe code **and stays quiet on safe code** (`tests/test_sast.py`).
3. Add its plain-English explanation to `fixladder/plainly.py`. Written by a person, never
   generated: a reader approves changes on the strength of it.
4. Plant one example in `examples/vulnerable-app/` and list it in that folder's README.

## Tests

- Never edit or delete a test to make a run pass.
- When you change tests, run `python scripts/mutation_check.py` (slow) or
  `--only <module>` for the file you touched. It checks the tests fail when the code is broken.
- Tests run offline. Anything that needs the network is injected, the way `riskdata.fetch` takes a
  `download` function.

## Reporting a security flaw

Not in an issue. See `SECURITY.md`.
