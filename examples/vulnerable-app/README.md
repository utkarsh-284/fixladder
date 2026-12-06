# vulnerable-app: deliberately insecure. Never deploy it.

> **WARNING.** Every file in this folder is insecure on purpose. It exists so you can try fixladder
> without pointing it at your own code first. Do not run it on a network, do not install its
> dependencies, and do not copy code from it.

It is a made-up "notes" service, written from scratch for this repository. It is not based on any
real project.

## Try it

```
fixladder fetch
fixladder scan examples/vulnerable-app
```

## What is planted

One flaw for each of fixladder's eleven pinned source rules:

| File | Rule | The flaw |
|---|---|---|
| `app/notes.py` | `sqli-dynamic-query` | A search query built by joining strings |
| `app/notes.py` | `weak-hash` | Share links signed with MD5 |
| `app/notes.py` | `unsafe-deserialization` | Imported notes read with `yaml.load` |
| `app/admin.py` | `command-injection-shell` | A health check that pastes a host name into a shell command |
| `app/admin.py` | `dangerous-eval` | A "calculator" that runs `eval` on what the user typed |
| `app/sync.py` | `requests-verify-disabled` | Backups uploaded with certificate checking switched off |
| `app/server.py` | `hardcoded-bind-all-interfaces` | The service listens on every network, not just this machine |
| `server.js` | `sqli-dynamic-query-js` | The same search, in the Node server |
| `server.js` | `child-process-shell-injection` | A thumbnail command built from a file name |
| `web/notes.js` | `xss-innerhtml` | A note's text inserted as HTML |
| `web/notes.js` | `dangerous-eval-js` | Note templates run with `eval` |

And old dependencies with published advisories:

- **Python** (`requirements.txt`): `python-multipart`, `requests`, `pyyaml`, `jinja2`, `flask`,
  `werkzeug`, `urllib3`, `pillow`, `cryptography` and `lxml`, all pinned to old versions.
  `click` is current, so not everything is flagged.
- **npm** (`package-lock.json`): `lodash`, `axios`, `jsonwebtoken`, `marked`, `node-fetch` and
  `express`, plus `minimist` as a development-only dependency.

`package-lock.json` is written by hand. It lists versions for the scanner to read, and has never
been produced by `npm install`. Do not install from it.

And one hardcoded credential, found by the secrets check rather than by Semgrep:

| File | Check | The flaw |
|---|---|---|
| `app/settings.py` | secrets | A cloud access key written into the code. It is AWS's published documentation example, which has never been a real key |
