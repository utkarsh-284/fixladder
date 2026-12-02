#!/usr/bin/env python
"""
security_pipeline.py — end-to-end security analysis for one project.

    fixladder pipeline --project PATH
    fixladder pipeline --project PATH --url https://app.example.com --i-own-this
    python -m fixladder.security_pipeline --project PATH     (same thing)

Stages
    1  dependency scan      manifests -> OSV.dev -> CVEs
    2  secrets & config     git hygiene, hardcoded credentials in tracked files
    3  live surface         TLS, security headers, cookies, exposure  (opt-in)
    4  risk scoring         EPSS probability + CISA KEV confirmation
    5  context rules        what this code actually does in THIS app
    6  exploitability       do compensating controls exist?
    7  report               one prioritised, explained action list

SAFETY
    Live checks are OFF unless BOTH --url and --i-own-this are given.
    Even then this only issues a handful of ordinary GET requests and reads the
    response headers. It never sends payloads, never tries credentials, never
    enumerates. Scanning infrastructure you do not own requires written
    authorisation — this tool will not help you do that.

PRIVACY
    Only package names and versions are sent to OSV.dev. No source code is
    uploaded. Detected secrets are reported by location and type only, never
    by value.
"""
from __future__ import annotations

import argparse, json, re, ssl, subprocess, sys, time
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse

import requests

OSV_BATCH = "https://api.osv.dev/v1/querybatch"
OSV_VULN  = "https://api.osv.dev/v1/vulns/"
SKIP_DIRS = {"node_modules", ".git", "archive", "venv", ".venv", "dist", "build", "__pycache__"}


# ════════════════════════════════════════════════════════════════════
# STAGE 1 — dependencies
# ════════════════════════════════════════════════════════════════════
def parse_requirements(path: Path):
    out = []
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = line.split("#")[0].strip()
        if not line or "==" not in line:
            continue
        name, version = line.split("==", 1)
        out.append((re.sub(r"\[.*?\]", "", name).strip(), version.strip(), "PyPI"))
    return out


def parse_package_lock(path: Path):
    data = json.loads(path.read_text(encoding="utf-8", errors="replace"))
    out, dev = [], {}
    for key, meta in (data.get("packages") or {}).items():
        if not key or not isinstance(meta, dict):
            continue
        name, version = key.split("node_modules/")[-1], meta.get("version")
        if name and version:
            out.append((name, version, "npm"))
            dev[(name, version)] = dev.get((name, version), True) and bool(meta.get("dev"))
    return out, dev


def osv_scan(packages, chunk=100, verbose=True, incomplete=None):
    ids_by_pkg, unique = {}, set()
    for i in range(0, len(packages), chunk):
        batch = packages[i:i + chunk]
        q = {"queries": [{"package": {"name": n, "ecosystem": e}, "version": v}
                         for n, v, e in batch]}
        try:
            r = requests.post(OSV_BATCH, json=q, timeout=90); r.raise_for_status()
        except Exception as ex:
            print(f"   ! OSV batch failed: {ex}"); continue
        results = r.json().get("results", [])
        if len(results) != len(batch):
            # OSV documents results as 1:1 with queries. A short response would make
            # zip() silently drop the tail, reporting "no vulnerabilities" for packages
            # we never got an answer about -- the worst failure direction for a scanner.
            # Record it so the caller can fail closed rather than trust a partial scan.
            msg = (f"OSV returned {len(results)} results for {len(batch)} queries; "
                   f"{len(batch) - len(results)} package(s) unanswered")
            print(f"   ! {msg}")
            if incomplete is not None:
                incomplete.append({"queries": len(batch), "results": len(results)})
        for (n, v, e), res in zip(batch, results):
            vs = [x["id"] for x in (res.get("vulns") or [])]
            if vs:
                ids_by_pkg[(n, v, e)] = vs; unique.update(vs)
        time.sleep(0.4)

    if verbose:
        print(f"   fetching detail for {len(unique)} advisories ...")
    details = {}
    for j, vid in enumerate(sorted(unique), 1):
        try:
            d = requests.get(OSV_VULN + vid, timeout=30).json()
            details[vid] = {
                "cves":  [a for a in d.get("aliases", []) if a.startswith("CVE-")],
                "summary": (d.get("summary") or "").strip(),
                "fixed_in": sorted({e["fixed"] for aff in d.get("affected", [])
                                    for rng in aff.get("ranges", [])
                                    for e in rng.get("events", []) if "fixed" in e}),
                "withdrawn": bool(d.get("withdrawn")),
            }
        except Exception:
            details[vid] = {"cves": [], "summary": "(lookup failed)",
                            "fixed_in": [], "withdrawn": False}
        time.sleep(0.12)

    findings = []
    for (n, v, e), vids in ids_by_pkg.items():
        for vid in vids:
            d = details.get(vid, {})
            if d.get("withdrawn"):
                continue
            findings.append({"package": n, "version": v, "ecosystem": e, "advisory": vid,
                             "cves": d.get("cves", []), "summary": d.get("summary", ""),
                             "fixed_in": d.get("fixed_in", [])})
    return findings


def stage_dependencies(root: Path):
    pkgs, sources, dev_map = [], [], {}
    for req in root.rglob("requirements*.txt"):
        if SKIP_DIRS & set(req.parts): continue
        got = parse_requirements(req); pkgs += got
        sources.append({"file": str(req.relative_to(root)), "packages": len(got)})
    for lock in root.rglob("package-lock.json"):
        if SKIP_DIRS & set(lock.parts): continue
        got, dev = parse_package_lock(lock); pkgs += got; dev_map.update(dev)
        sources.append({"file": str(lock.relative_to(root)), "packages": len(got)})

    pkgs = sorted(set(pkgs))
    print(f"   manifests: {len(sources)}   unique packages: {len(pkgs)}")
    incomplete = []
    findings = osv_scan(pkgs, incomplete=incomplete) if pkgs else []
    if incomplete:
        print(f"   ! WARNING: {len(incomplete)} OSV batch(es) came back short -- "
              f"this scan is INCOMPLETE and may under-report")
    for f in findings:
        f["dev_only"] = dev_map.get((f["package"], f["version"]), False)
    print(f"   findings: {len(findings)}")
    return {"sources": sources, "package_count": len(pkgs), "findings": findings,
            "incomplete_batches": incomplete}


# ════════════════════════════════════════════════════════════════════
# STAGE 2 — secrets & config hygiene
# ════════════════════════════════════════════════════════════════════
SECRET_PATTERNS = [
    ("AWS access key",      re.compile(r"AKIA[0-9A-Z]{16}")),
    ("OpenAI API key",      re.compile(r"sk-[A-Za-z0-9_\-]{20,}")),
    ("Google API key",      re.compile(r"AIza[0-9A-Za-z_\-]{35}")),
    ("Slack token",         re.compile(r"xox[baprs]-[0-9A-Za-z\-]{10,}")),
    ("Private key block",   re.compile(r"-----BEGIN (RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----")),
    ("JWT secret assign",   re.compile(r"(?i)(jwt_secret|secret_key|signing_key)\s*[:=]\s*['\"][^'\"]{12,}")),
    ("Generic long secret", re.compile(r"(?i)(api[_-]?key|password|passwd|token)\s*[:=]\s*['\"][A-Za-z0-9/+_\-]{24,}['\"]")),
]
TEXT_EXT = {".py", ".js", ".jsx", ".ts", ".tsx", ".json", ".yaml", ".yml", ".env",
            ".sh", ".toml", ".ini", ".cfg", ".md", ".tf", ".conf"}


def stage_secrets(root: Path):
    out = {"git_repo": False, "env_tracked": None, "env_gitignored": None,
           "secret_hits": [], "files_scanned": 0, "notes": []}

    def git(*a):
        return subprocess.run(["git", "-C", str(root), *a],
                              capture_output=True, text=True, timeout=60)

    # Which files to read. This used to require root/.git, so scanning a SUBFOLDER of a
    # repository (or any folder that is not a repository) skipped the secrets check
    # entirely and reported zero hits - an empty result that looked like a clean one.
    # Now: inside a work tree, read what git tracks under root (paths come back relative
    # to root); anywhere else, read every file on disk, and say so.
    try:
        inside = git("rev-parse", "--is-inside-work-tree").stdout.strip() == "true"
    except (OSError, subprocess.SubprocessError):
        inside = False  # git missing or hung: fall back to the files on disk

    if inside:
        out["git_repo"] = True
        tracked = [l for l in git("ls-files").stdout.splitlines() if l.strip()]
        env_like = [t for t in tracked if Path(t).name == ".env" or t.endswith("/.env")]
        out["env_tracked"] = env_like or False
        # Ask git itself, so every .gitignore that applies is counted, not only one at root.
        out["env_gitignored"] = git("check-ignore", "-q", ".env").returncode == 0
    else:
        out["notes"].append("Not inside a git repository: checked every file on disk instead "
                            "of tracked files; git hygiene checks skipped.")
        tracked = []
        for p in sorted(root.rglob("*")):
            rel_parts = p.relative_to(root).parts
            if p.is_file() and not (SKIP_DIRS & set(rel_parts)):
                tracked.append(p.relative_to(root).as_posix())

    for rel in tracked:
        p = root / rel
        if p.suffix.lower() not in TEXT_EXT or not p.exists():
            continue
        if p.name in (".env.example", ".env.sample"):
            continue
        try:
            if p.stat().st_size > 1_500_000:
                continue
            text = p.read_text(encoding="utf-8", errors="replace")
        except Exception:
            continue
        out["files_scanned"] += 1
        for line_no, line in enumerate(text.splitlines(), 1):
            if len(line) > 800:
                continue
            for label, rx in SECRET_PATTERNS:
                if rx.search(line):
                    # location + type only. Never the value.
                    out["secret_hits"].append({"file": rel, "line": line_no, "type": label})
                    break
    return out


# ════════════════════════════════════════════════════════════════════
# STAGE 3 — live surface (opt-in)
# ════════════════════════════════════════════════════════════════════
SEC_HEADERS = {
    "strict-transport-security": ("HSTS", "Forces HTTPS; without it a downgrade/MITM is possible"),
    "content-security-policy":   ("CSP", "The main defence that limits the impact of XSS"),
    "x-frame-options":           ("Frame protection", "Prevents clickjacking (CSP frame-ancestors also counts)"),
    "x-content-type-options":    ("MIME sniffing guard", "Stops the browser guessing content types"),
    "referrer-policy":           ("Referrer policy", "Prevents URL leakage to third parties"),
    "permissions-policy":        ("Permissions policy", "Restricts camera/mic/geolocation APIs"),
}
DISCLOSURE_HEADERS = ["server", "x-powered-by", "x-aspnet-version", "x-generator"]
EXPOSURE_PATHS = ["/.env", "/.git/config", "/robots.txt"]


def stage_live(url: str):
    res = {"url": url, "reachable": False, "final_url": None, "status": None,
           "tls": {}, "headers_present": {}, "headers_missing": [], "disclosure": {},
           "cookies": [], "http_redirects_to_https": None, "exposures": [], "errors": []}
    parsed = urlparse(url)
    host = parsed.hostname

    # --- TLS certificate (connect, read cert, disconnect) ---
    if parsed.scheme == "https" and host:
        try:
            import socket
            ctx = ssl.create_default_context()
            with socket.create_connection((host, parsed.port or 443), timeout=15) as sock:
                with ctx.wrap_socket(sock, server_hostname=host) as ss:
                    cert = ss.getpeercert()
                    res["tls"] = {"protocol": ss.version(), "cipher": ss.cipher()[0],
                                  "issuer": dict(x[0] for x in cert.get("issuer", ()))
                                            .get("organizationName", "?"),
                                  "expires": cert.get("notAfter")}
        except Exception as ex:
            res["errors"].append(f"TLS check failed: {ex}")

    # --- one ordinary GET, read headers ---
    try:
        r = requests.get(url, timeout=25, allow_redirects=True,
                         headers={"User-Agent": "security-pipeline/1.0 (self-audit)"})
        res["reachable"] = True
        res["status"] = r.status_code
        res["final_url"] = r.url
        h = {k.lower(): v for k, v in r.headers.items()}

        for key, (label, why) in SEC_HEADERS.items():
            if key in h:
                res["headers_present"][label] = h[key][:120]
            elif key == "x-frame-options" and "frame-ancestors" in h.get("content-security-policy", ""):
                res["headers_present"][label] = "via CSP frame-ancestors"
            else:
                res["headers_missing"].append({"header": key, "label": label, "why": why})

        for d in DISCLOSURE_HEADERS:
            if d in h:
                res["disclosure"][d] = h[d]

        for c in r.cookies:
            res["cookies"].append({
                "name": c.name, "secure": bool(c.secure),
                "httponly": bool(c._rest.get("HttpOnly") or c._rest.get("httponly")),
                "samesite": c._rest.get("SameSite") or c._rest.get("samesite") or "not set"})
    except Exception as ex:
        res["errors"].append(f"GET failed: {ex}")

    # --- does plain HTTP redirect to HTTPS? ---
    if parsed.scheme == "https":
        try:
            r2 = requests.get("http://" + parsed.netloc, timeout=20, allow_redirects=False)
            loc = r2.headers.get("Location", "")
            res["http_redirects_to_https"] = r2.status_code in (301, 302, 307, 308) and loc.startswith("https")
        except Exception:
            res["http_redirects_to_https"] = None

    # --- a few well-known files that should NOT be public ---
    #
    # Single-page apps serve index.html for EVERY unknown path, so a bare 200 proves
    # nothing. First learn what the app returns for a path that certainly does not
    # exist, then only flag a file whose response genuinely DIFFERS from that baseline
    # and whose content actually looks like the file we asked for.
    base = f"{parsed.scheme}://{parsed.netloc}"
    baseline = None
    try:
        b = requests.get(base + "/zz-nonexistent-baseline-probe-9f3a", timeout=15,
                         allow_redirects=False)
        baseline = {"status": b.status_code,
                    "ctype": b.headers.get("Content-Type", "").split(";")[0].strip().lower(),
                    "length": len(b.content or b"")}
        res["catch_all_baseline"] = baseline
    except Exception as ex:
        res["errors"].append(f"baseline probe failed: {ex}")

    SIGNATURES = {
        "/.env":         lambda t: bool(re.search(r"(?m)^[A-Z0-9_]{3,}\s*=", t)),
        "/.git/config":  lambda t: "[core]" in t,
        "/robots.txt":   lambda t: bool(re.search(r"(?i)^(user-agent|disallow|allow|sitemap)\s*:", t or "", re.M)),
    }

    for path in EXPOSURE_PATHS:
        try:
            rr = requests.get(base + path, timeout=15, allow_redirects=False)
            ctype = rr.headers.get("Content-Type", "").split(";")[0].strip().lower()
            text = rr.text or ""

            same_as_catch_all = bool(
                baseline and rr.status_code == baseline["status"]
                and ctype == baseline["ctype"]
                and abs(len(rr.content or b"") - baseline["length"]) < 64)

            content_matches = SIGNATURES.get(path, lambda t: False)(text)
            is_html = ctype.startswith("text/html")

            exposed = (rr.status_code == 200 and content_matches
                       and not same_as_catch_all and not is_html
                       and path != "/robots.txt")

            if same_as_catch_all:
                note = "served by the app's catch-all route — file is NOT exposed"
            elif rr.status_code != 200:
                note = "not served"
            elif exposed:
                note = "EXPOSED — content matches the real file"
            else:
                note = "200 but content does not match the file; treated as not exposed"

            res["exposures"].append({"path": path, "status": rr.status_code,
                                     "content_type": ctype, "exposed": exposed, "note": note})
        except Exception:
            pass
        time.sleep(0.3)
    return res


# ════════════════════════════════════════════════════════════════════
# STAGE 4/5/6 — scoring, context, exploitability
# ════════════════════════════════════════════════════════════════════
ATTACKER_INPUT = {"pypdf", "pdfplumber", "python-docx", "python-multipart", "pillow",
                  "lxml", "beautifulsoup4", "markdown", "pyyaml", "axios", "requests"}
AUTH_CRITICAL  = {"python-jose", "passlib", "bcrypt", "pyjwt", "jsonwebtoken",
                  "cryptography", "oauthlib"}
XSS_RELATED    = {"react-router", "@remix-run/router", "axios", "dompurify", "marked"}


def load_scoring(data_dir: Path):
    import pandas as pd
    epss = pd.read_csv(data_dir / "epss.csv.gz", comment="#")
    epss["cve"] = epss.cve.str.strip().str.upper()
    kev_raw = json.loads((data_dir / "kev.json").read_text(encoding="utf-8"))
    kev = {v["cveID"].strip().upper(): v for v in kev_raw["vulnerabilities"]}
    return dict(zip(epss.cve, epss.epss)), kev


def build_actions(findings, epss_map, kev_map, live):
    from packaging.version import Version, InvalidVersion

    def sv(s):
        try: return Version(str(s))
        except InvalidVersion: return None

    def upgrade_target(installed, per_advisory_fixes):
        cur = sv(installed); best = []
        for lst in per_advisory_fixes:
            cands = sorted(v for v in (sv(x) for x in lst) if v and cur and v > cur)
            if cands: best.append(cands[0])
        return str(max(best)) if best else "no fix published"

    # compensating controls from the live check
    missing = {m["header"] for m in (live or {}).get("headers_missing", [])}
    no_csp  = "content-security-policy" in missing
    no_hsts = "strict-transport-security" in missing

    grouped = {}
    for f in findings:
        k = (f["package"], f["version"], f["ecosystem"], f["dev_only"])
        grouped.setdefault(k, []).append(f)

    actions = []
    for (pkg, ver, eco, dev_only), items in grouped.items():
        cves = sorted({c for it in items for c in it["cves"]})
        scores = [epss_map.get(c) for c in cves if c in epss_map]
        in_kev = [c for c in cves if c in kev_map]

        ctx, reasons = "", []
        if pkg in ATTACKER_INPUT: ctx = "attacker-controlled input"
        if pkg in AUTH_CRITICAL:  ctx = "authentication / crypto"

        if in_kev:
            rank, why = 0, f"CONFIRMED exploited in the wild ({', '.join(in_kev[:2])})"
        elif dev_only:
            rank, why = 4, "build tooling only — never reaches production"
        elif ctx == "authentication / crypto":
            rank, why = 1, "guards authentication; compromise here defeats every other control"
        elif ctx == "attacker-controlled input":
            rank, why = 1, "processes input supplied by anonymous users"
        elif scores and max(scores) >= 0.5:
            rank, why = 1, f"high exploit probability (EPSS {max(scores):.2f})"
        elif len(cves) >= 10:
            rank, why = 2, f"{len(cves)} open advisories against one component"
        else:
            rank, why = 3, "routine dependency hygiene"

        # exploitability adjustment: are compensating controls absent?
        if not dev_only and pkg in XSS_RELATED and no_csp:
            reasons.append("no Content-Security-Policy on the live site, so an XSS bug here is less contained")
            rank = min(rank, 1)
        if not dev_only and ctx == "authentication / crypto" and no_hsts:
            reasons.append("no HSTS, so credentials could be exposed on a downgraded connection")

        actions.append({
            "package": pkg, "version": ver, "ecosystem": eco, "dev_only": dev_only,
            "advisories": len(items), "cves": cves, "n_cves": len(cves),
            "upgrade_to": upgrade_target(ver, [it["fixed_in"] for it in items]),
            "max_epss": max(scores) if scores else None,
            "in_kev": in_kev, "context": ctx, "rank": rank, "why": why,
            "amplifiers": reasons,
        })
    actions.sort(key=lambda a: (a["rank"], -(a["max_epss"] or 0), -a["n_cves"]))
    return actions


# ════════════════════════════════════════════════════════════════════
# STAGE 7 — report
# ════════════════════════════════════════════════════════════════════
def write_report(path, project, url, deps, secrets, live, actions):
    L = []
    A = L.append
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    band = {0: "CONFIRMED EXPLOITED", 1: "DO FIRST", 2: "THEN", 3: "ROUTINE", 4: "BUILD TOOLING"}

    A(f"# Security Analysis — {Path(project).name}\n")
    A(f"*Generated {now}*\n")
    A("## 1. Summary\n")
    kev_n = sum(1 for a in actions if a["in_kev"])
    A(f"| Measure | Result |")
    A(f"|---|---|")
    A(f"| Packages checked | {deps['package_count']} |")
    A(f"| Raw findings | {len(deps['findings'])} |")
    A(f"| Upgrade actions | {len(actions)} |")
    A(f"| Confirmed exploited (CISA KEV) | {kev_n} |")
    A(f"| Secrets in tracked files | {len(secrets['secret_hits'])} |")
    if live:
        A(f"| Live site reachable | {'yes' if live['reachable'] else 'no'} |")
        A(f"| Security headers missing | {len(live['headers_missing'])} of {len(SEC_HEADERS)} |")
    A("")
    verdict = ("IMMEDIATE ACTION — confirmed exploited components in use" if kev_n
               else "No emergency. Prioritised maintenance.")
    A(f"**Verdict:** {verdict}\n")

    A("## 2. Prioritised actions\n")
    for r in sorted({a["rank"] for a in actions}):
        rows = [a for a in actions if a["rank"] == r]
        if not rows: continue
        A(f"### {band[r]}  ({len(rows)})\n")
        A("| Component | Installed | Upgrade to | CVEs | Max EPSS | Why |")
        A("|---|---|---|---|---|---|")
        for a in rows[:25]:
            e = f"{a['max_epss']:.3f}" if a["max_epss"] is not None else "—"
            A(f"| {a['package']} | {a['version']} | {a['upgrade_to']} | {a['n_cves']} | {e} | {a['why']} |")
        A("")
        for a in rows:
            for amp in a["amplifiers"]:
                A(f"- **{a['package']}** — {amp}")
        A("")

    A("## 3. Secrets and configuration\n")
    if not secrets["git_repo"]:
        A("Not a git repository; hygiene checks skipped.\n")
    else:
        A(f"- `.env` tracked in git: **{'YES — remove and rotate' if secrets['env_tracked'] else 'no'}**")
        A(f"- `.env` covered by .gitignore: **{'yes' if secrets['env_gitignored'] else 'NO'}**")
        A(f"- Tracked text files scanned: {secrets['files_scanned']}")
        if secrets["secret_hits"]:
            A(f"- **Possible hardcoded secrets: {len(secrets['secret_hits'])}** (location and type only)\n")
            A("| File | Line | Type |")
            A("|---|---|---|")
            for h in secrets["secret_hits"][:25]:
                A(f"| {h['file']} | {h['line']} | {h['type']} |")
        else:
            A("- No hardcoded secret patterns found in tracked files")
    A("")

    if live:
        A("## 4. Live surface\n")
        A(f"URL checked: `{live['url']}` → `{live.get('final_url')}` (HTTP {live.get('status')})\n")
        if live["tls"]:
            t = live["tls"]
            A(f"**TLS:** {t.get('protocol')} · {t.get('cipher')} · issued by {t.get('issuer')} · expires {t.get('expires')}\n")
        A(f"**HTTP → HTTPS redirect:** {live.get('http_redirects_to_https')}\n")

        A("### Security headers\n")
        A("| Header | Status | Why it matters |")
        A("|---|---|---|")
        for label, val in live["headers_present"].items():
            A(f"| {label} | present | — |")
        for m in live["headers_missing"]:
            A(f"| {m['label']} | **MISSING** | {m['why']} |")
        A("")
        if live["disclosure"]:
            A("### Version disclosure\n")
            for k, v in live["disclosure"].items():
                A(f"- `{k}: {v}` — tells an attacker what to target; remove if not needed")
            A("")
        if live["cookies"]:
            A("### Cookies\n")
            A("| Name | Secure | HttpOnly | SameSite |")
            A("|---|---|---|---|")
            for c in live["cookies"]:
                A(f"| {c['name']} | {c['secure']} | {c['httponly']} | {c['samesite']} |")
            A("")
        risky = [e for e in live["exposures"] if e["exposed"]]
        A("### Sensitive file exposure\n")
        if live.get("catch_all_baseline"):
            b = live["catch_all_baseline"]
            A(f"*Baseline: a path that does not exist returns HTTP {b['status']} `{b['ctype']}`. "
              f"Any response matching that is the application's catch-all route, not a real file. "
              f"Without this check a single-page app looks like it is leaking every file asked for.*\n")
        A("| Path | Status | Verdict |")
        A("|---|---|---|")
        for e in live["exposures"]:
            A(f"| `{e['path']}` | {e['status']} | {e['note']} |")
        A("")
        A("**" + ("PROBLEM — genuinely exposed: " + ", ".join(e["path"] for e in risky) if risky
                  else "No sensitive file is genuinely exposed.") + "**\n")

    A("## 5. What this analysis does not cover\n")
    A("- **Our own code.** Dependency scanning finds known flaws in libraries, not bugs we wrote.")
    A("- **Reachability.** A vulnerable function may never be called. Findings are potential, not proven.")
    A("- **Runtime behaviour.** No payloads were sent and no authentication was attempted.")
    A("- **Infrastructure.** Servers, containers and cloud configuration are out of scope here.\n")

    Path(path).write_text("\n".join(L), encoding="utf-8")
    return "\n".join(L)


# ════════════════════════════════════════════════════════════════════
def main(argv=None):
    ap = argparse.ArgumentParser(description="End-to-end security analysis for one project.")
    ap.add_argument("--project", required=True)
    ap.add_argument("--url", help="live URL (requires --i-own-this)")
    ap.add_argument("--i-own-this", action="store_true",
                    help="assert you own/are authorised to test the URL")
    ap.add_argument("--data", default=None,
                    help="folder holding epss.csv.gz and kev.json (default: the cache `fixladder fetch` fills)")
    ap.add_argument("--out", default="security_report.md")
    ap.add_argument("--json-out", default=None)
    a = ap.parse_args(argv)

    root = Path(a.project)
    if not root.exists():
        sys.exit(f"project not found: {root}")

    print(f"\n=== SECURITY PIPELINE — {root.name} ===\n")

    # Checked BEFORE any scanning. Ranking without EPSS and KEV would rank a flaw being
    # exploited today as routine, so a missing cache stops the run (exit 2: "could not
    # run"), and it is cheaper to say so now than after minutes of OSV queries.
    from fixladder.riskdata import STALE_AFTER_DAYS, RiskDataMissing, require
    try:
        risk = require(a.data)
    except RiskDataMissing as exc:
        print(f"CANNOT RANK: {exc}", file=sys.stderr)
        return 2
    print(f"risk data: {risk.describe()}")
    if risk.stale:
        print(f"WARNING: risk data is older than {STALE_AFTER_DAYS} days, so rankings may be "
              f"out of date. Run `fixladder fetch` to refresh.")
    print()

    print("[1/7] dependency scan")
    deps = stage_dependencies(root)

    print("[2/7] secrets & config hygiene")
    secrets = stage_secrets(root)
    print(f"   scanned {secrets['files_scanned']} tracked files, "
          f"{len(secrets['secret_hits'])} possible secrets")

    live = None
    if a.url:
        if not a.i_own_this:
            print("[3/7] live checks SKIPPED — pass --i-own-this to confirm authorisation")
        else:
            print(f"[3/7] live surface: {a.url}")
            live = stage_live(a.url)
            print(f"   reachable={live['reachable']} status={live['status']} "
                  f"missing headers={len(live['headers_missing'])}")
    else:
        print("[3/7] live checks skipped (no --url)")

    print("[4/7] loading EPSS + KEV")
    epss_map, kev_map = load_scoring(risk.cache_dir)
    print(f"   {len(epss_map):,} scored CVEs, {len(kev_map):,} confirmed exploited")

    print("[5/7] context rules")
    print("[6/7] exploitability correlation")
    actions = build_actions(deps["findings"], epss_map, kev_map, live)

    print("[7/7] report")
    write_report(a.out, a.project, a.url, deps, secrets, live, actions)
    print(f"   written: {a.out}")

    if a.json_out:
        Path(a.json_out).write_text(json.dumps(
            {"deps": deps, "secrets": secrets, "live": live, "actions": actions,
             "risk_data": {"downloaded_at": risk.downloaded_at, "stale": risk.stale,
                           "epss": risk.meta.get("epss"), "kev": risk.meta.get("kev")}},
            indent=2, default=str), encoding="utf-8")
        print(f"   written: {a.json_out}")

    band = {0: "CONFIRMED EXPLOITED", 1: "DO FIRST", 2: "THEN", 3: "ROUTINE", 4: "BUILD TOOLING"}
    print("\n--- summary ---")
    for r in sorted({x["rank"] for x in actions}):
        print(f"   {band[r]:22} {sum(1 for x in actions if x['rank']==r)}")
    print()
    return 0


if __name__ == "__main__":
    sys.exit(main())
