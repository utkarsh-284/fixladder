"""
Dependency -> CVE scanner. Reads manifests, queries OSV.dev, writes findings.

Privacy note: only package NAMES and VERSIONS leave this machine.
No source code is uploaded anywhere.
"""
import json, re, sys, time
from pathlib import Path
import requests

OSV_BATCH = "https://api.osv.dev/v1/querybatch"
OSV_VULN = "https://api.osv.dev/v1/vulns/"


# ── manifest parsers ───────────────────────────────────────────────
def parse_requirements(path: Path):
    """requirements.txt -> [(name, version, 'PyPI')] for pinned (==) lines only."""
    out = []
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.split("#")[0].strip()
        if not line or "==" not in line:
            continue
        name, version = line.split("==", 1)
        name = re.sub(r"\[.*?\]", "", name).strip()      # drop extras: uvicorn[standard]
        out.append((name, version.strip(), "PyPI"))
    return out


def parse_package_lock(path: Path):
    """package-lock.json (v2/v3) -> [(name, version, 'npm')], direct+transitive.

    Also records which packages are dev-only (build tooling). Those never ship to
    production, so a vulnerability in them is a very different risk.
    """
    data = json.loads(path.read_text(encoding="utf-8"))
    out, dev_only = [], {}
    for key, meta in (data.get("packages") or {}).items():
        if not key or not isinstance(meta, dict):
            continue
        name = key.split("node_modules/")[-1]
        version = meta.get("version")
        if name and version:
            out.append((name, version, "npm"))
            # a package is runtime if ANY path to it is non-dev
            dev_only[(name, version)] = dev_only.get((name, version), True) and bool(meta.get("dev"))
    if not out:                                           # lockfile v1 fallback
        def walk(deps, is_dev=False):
            for n, m in (deps or {}).items():
                if m.get("version"):
                    out.append((n, m["version"], "npm"))
                    dev_only[(n, m["version"])] = bool(m.get("dev", is_dev))
                walk(m.get("dependencies"), is_dev)
        walk(data.get("dependencies"))
    return out, dev_only


# ── OSV ────────────────────────────────────────────────────────────
def osv_scan(packages, chunk=100, incomplete=None):
    """Batch-query OSV, then fetch details. Returns list of finding dicts."""
    ids_by_pkg, unique_ids = {}, set()

    for i in range(0, len(packages), chunk):
        batch = packages[i:i + chunk]
        payload = {"queries": [
            {"package": {"name": n, "ecosystem": e}, "version": v} for n, v, e in batch
        ]}
        r = requests.post(OSV_BATCH, json=payload, timeout=90)
        r.raise_for_status()
        results = r.json().get("results", [])
        if len(results) != len(batch):
            # Same guard as security_pipeline.osv_scan: OSV documents results as 1:1 with
            # queries, so a short response would make zip() silently drop the tail and
            # report "no vulnerabilities" for packages we never got an answer about.
            print(f"   ! OSV returned {len(results)} results for {len(batch)} queries; "
                  f"{len(batch) - len(results)} package(s) unanswered")
            if incomplete is not None:
                incomplete.append({"queries": len(batch), "results": len(results)})
        for (n, v, e), res in zip(batch, results):
            vulns = [x["id"] for x in (res.get("vulns") or [])]
            if vulns:
                ids_by_pkg[(n, v, e)] = vulns
                unique_ids.update(vulns)
        time.sleep(0.5)

    details = {}
    for vid in sorted(unique_ids):
        try:
            d = requests.get(OSV_VULN + vid, timeout=30).json()
            cves = [a for a in d.get("aliases", []) if a.startswith("CVE-")]
            fixed = sorted({e["fixed"]
                            for aff in d.get("affected", [])
                            for rng in aff.get("ranges", [])
                            for e in rng.get("events", []) if "fixed" in e})
            sev = ""
            for s in d.get("severity", []) or []:
                if s.get("type", "").startswith("CVSS"):
                    sev = s.get("score", "")
            details[vid] = {"cves": cves, "summary": (d.get("summary") or "").strip(),
                            "fixed_in": fixed, "cvss_vector": sev,
                            "withdrawn": bool(d.get("withdrawn"))}
        except Exception as ex:
            details[vid] = {"cves": [], "summary": f"(lookup failed: {ex})",
                            "fixed_in": [], "cvss_vector": "", "withdrawn": False}
        time.sleep(0.15)

    findings = []
    for (n, v, e), vids in ids_by_pkg.items():
        for vid in vids:
            d = details.get(vid, {})
            if d.get("withdrawn"):
                continue
            findings.append({"package": n, "version": v, "ecosystem": e,
                             "advisory": vid, "cves": d.get("cves", []),
                             "summary": d.get("summary", ""),
                             "fixed_in": d.get("fixed_in", []),
                             "cvss_vector": d.get("cvss_vector", "")})
    return findings


def main(project_root: str, out_path: str):
    root = Path(project_root)
    pkgs, sources = [], []

    for req in root.rglob("requirements*.txt"):
        if any(p in req.parts for p in ("node_modules", ".git", "archive")):
            continue
        found = parse_requirements(req)
        pkgs += found
        sources.append({"file": str(req.relative_to(root)), "packages": len(found)})

    dev_map = {}
    for lock in root.rglob("package-lock.json"):
        if any(p in lock.parts for p in ("node_modules", ".git", "archive")):
            continue
        found, devs = parse_package_lock(lock)
        pkgs += found
        dev_map.update(devs)
        sources.append({"file": str(lock.relative_to(root)), "packages": len(found)})

    pkgs = sorted(set(pkgs))
    print(f"manifests scanned : {len(sources)}")
    for s in sources:
        print(f"   {s['file']}  ->  {s['packages']} packages")
    print(f"unique packages   : {len(pkgs)}")
    print("querying OSV.dev (names + versions only; no source code leaves this machine) ...")

    findings = osv_scan(pkgs)
    for f in findings:
        f["dev_only"] = dev_map.get((f["package"], f["version"]), False)
    print(f"findings          : {len(findings)}")
    print(f"   runtime         : {sum(1 for f in findings if not f['dev_only'])}")
    print(f"   build-time only : {sum(1 for f in findings if f['dev_only'])}")

    Path(out_path).write_text(json.dumps(
        {"scanned_packages": len(pkgs), "sources": sources, "findings": findings},
        indent=2), encoding="utf-8")
    print(f"written           : {out_path}")


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2] if len(sys.argv) > 2 else "scan_results.json")
