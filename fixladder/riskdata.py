"""Risk data: EPSS and CISA KEV, downloaded once into a per-user cache.

Ranking a dependency finding needs two public data sets:

  - **EPSS**: for each CVE, the probability it is exploited in the next 30 days.
  - **CISA KEV**: the CVEs known to be exploited in the wild right now.

`fixladder fetch` downloads both into a cache folder and records when. `fixladder pipeline`
reads them from there.

## Missing data stops the ranking. It never ranks quietly without it.

A finding that is missing EPSS or KEV data looks exactly like one with a low EPSS score
that is not on KEV, and that confusion runs the expensive way: a flaw being exploited
today would be ranked as routine. So `require()` raises `RiskDataMissing` instead of
returning empty tables, the same rule `sast.py` follows when Semgrep cannot run.

Data that is merely old is still real data, so it is used, with a warning. EPSS is
republished daily and KEV gains entries most weeks; after `STALE_AFTER_DAYS` the ranking
is out of date in a way the reader should be told about.

## A failed download never damages the cache

Both files are downloaded and checked before either one replaces what is there. A
half-finished download, an error page or an empty file raises `RiskDataUnavailable` and
leaves the previous pair untouched and consistent.
"""

from __future__ import annotations

import gzip
import io
import json
import os
import sys
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

EPSS_URL = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"

EPSS_FILE = "epss.csv.gz"
KEV_FILE = "kev.json"
META_FILE = "fetched.json"

STALE_AFTER_DAYS = 7
DOWNLOAD_TIMEOUT_S = 120

Downloader = Callable[[str], bytes]


class RiskDataMissing(RuntimeError):
    """The cache does not hold EPSS and KEV. Ranking must not go ahead without them."""


class RiskDataUnavailable(RuntimeError):
    """A download failed or returned something that is not the data set. Cache untouched."""


# ── where the cache lives ────────────────────────────────────────────────────


def default_cache_dir() -> Path:
    """The per-user cache folder. `FIXLADDER_CACHE_DIR` overrides it.

    Follows each platform's convention without adding a dependency for it.
    """
    override = os.environ.get("FIXLADDER_CACHE_DIR")
    if override:
        return Path(override)
    if sys.platform == "win32":
        base = os.environ.get("LOCALAPPDATA") or str(Path.home() / "AppData" / "Local")
        return Path(base) / "fixladder" / "cache"
    if sys.platform == "darwin":
        return Path.home() / "Library" / "Caches" / "fixladder"
    base = os.environ.get("XDG_CACHE_HOME") or str(Path.home() / ".cache")
    return Path(base) / "fixladder"


# ── downloading ──────────────────────────────────────────────────────────────


def _real_download(url: str) -> bytes:
    import requests

    # A generic client name: nothing about the user or their project leaves this machine.
    resp = requests.get(url, timeout=DOWNLOAD_TIMEOUT_S, headers={"User-Agent": "fixladder"})
    resp.raise_for_status()
    return resp.content


def _check_epss(raw: bytes) -> dict[str, Any]:
    """Prove the bytes are an EPSS score file. Returns what it says about itself."""
    try:
        text = gzip.decompress(raw).decode("utf-8")
    except (OSError, EOFError, UnicodeDecodeError) as exc:
        raise RiskDataUnavailable(f"EPSS download is not a readable .csv.gz file ({exc})") from exc

    lines = io.StringIO(text)
    first = lines.readline().strip()
    info: dict[str, Any] = {}
    header = first
    if first.startswith("#"):
        # e.g. "#model_version:v2025.03.14,score_date:2026-12-01T12:55:00Z"
        for part in first.lstrip("#").split(","):
            key, _, value = part.partition(":")
            if key.strip():
                info[key.strip()] = value.strip()
        header = lines.readline().strip()
    if not header.lower().startswith("cve,epss"):
        raise RiskDataUnavailable(f"EPSS file has an unexpected header: {header[:80]!r}")

    rows = sum(1 for line in lines if line.strip())
    if rows == 0:
        raise RiskDataUnavailable("EPSS file has a header but no scores")
    info["rows"] = rows
    return info


def _check_kev(raw: bytes) -> dict[str, Any]:
    """Prove the bytes are the KEV catalogue. Returns what it says about itself."""
    try:
        doc = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise RiskDataUnavailable(f"KEV download is not valid JSON ({exc})") from exc

    vulns = doc.get("vulnerabilities") if isinstance(doc, dict) else None
    if not isinstance(vulns, list) or not vulns:
        raise RiskDataUnavailable("KEV file has no 'vulnerabilities' list")
    if not all(isinstance(v, dict) and v.get("cveID") for v in vulns):
        raise RiskDataUnavailable("KEV file has entries without a cveID")
    return {
        "catalog_version": doc.get("catalogVersion"),
        "date_released": doc.get("dateReleased"),
        "rows": len(vulns),
    }


def _write_atomic(path: Path, data: bytes) -> None:
    tmp = path.with_name(path.name + ".part")
    tmp.write_bytes(data)
    os.replace(tmp, path)


def fetch(
    cache_dir: Path | str | None = None,
    *,
    download: Downloader = _real_download,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Download EPSS and KEV into the cache. Returns the record written to fetched.json.

    Raises RiskDataUnavailable if either download fails or does not check out. Nothing in
    the cache changes unless BOTH files are good.
    """
    cache = Path(cache_dir) if cache_dir else default_cache_dir()
    when = (now or datetime.now(UTC)).isoformat(timespec="seconds")

    try:
        epss_raw = download(EPSS_URL)
    except Exception as exc:  # any transport error is the same answer: no data
        raise RiskDataUnavailable(f"could not download EPSS from {EPSS_URL}: {exc}") from exc
    try:
        kev_raw = download(KEV_URL)
    except Exception as exc:
        raise RiskDataUnavailable(f"could not download KEV from {KEV_URL}: {exc}") from exc

    epss_info = _check_epss(epss_raw)
    kev_info = _check_kev(kev_raw)

    meta = {
        "downloaded_at": when,
        "epss": {"url": EPSS_URL, **epss_info},
        "kev": {"url": KEV_URL, **kev_info},
    }
    cache.mkdir(parents=True, exist_ok=True)
    _write_atomic(cache / EPSS_FILE, epss_raw)
    _write_atomic(cache / KEV_FILE, kev_raw)
    _write_atomic(cache / META_FILE, json.dumps(meta, indent=2).encode("utf-8"))
    return meta


# ── checking what the cache holds ────────────────────────────────────────────


@dataclass(frozen=True)
class RiskDataStatus:
    """What the cache holds, and how old it is."""

    cache_dir: Path
    missing: list[str] = field(default_factory=list)
    downloaded_at: datetime | None = None
    age_days: float | None = None
    meta: dict[str, Any] = field(default_factory=dict)

    @property
    def present(self) -> bool:
        return not self.missing

    @property
    def stale(self) -> bool:
        """True when older than STALE_AFTER_DAYS, or when its age cannot be told."""
        return self.age_days is None or self.age_days > STALE_AFTER_DAYS

    def describe(self) -> str:
        if self.missing:
            return f"missing {', '.join(self.missing)} in {self.cache_dir}"
        if self.age_days is None:
            return f"present in {self.cache_dir}, download date unknown"
        epss_date = (self.meta.get("epss") or {}).get("score_date", "unknown")
        return (
            f"downloaded {self.downloaded_at:%Y-%m-%d} ({self.age_days:.1f} days ago), "
            f"EPSS scores dated {epss_date}, in {self.cache_dir}"
        )


def _parse_time(value: str) -> datetime | None:
    try:
        parsed = datetime.fromisoformat(value)
    except (TypeError, ValueError):
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)


def status(cache_dir: Path | str | None = None, *, now: datetime | None = None) -> RiskDataStatus:
    """Inspect the cache. Never downloads, never raises for missing data."""
    cache = Path(cache_dir) if cache_dir else default_cache_dir()
    missing = [name for name in (EPSS_FILE, KEV_FILE) if not (cache / name).is_file()]
    if missing:
        return RiskDataStatus(cache_dir=cache, missing=missing)

    meta: dict[str, Any] = {}
    downloaded: datetime | None = None
    meta_path = cache / META_FILE
    if meta_path.is_file():
        try:
            meta = json.loads(meta_path.read_text(encoding="utf-8"))
            downloaded = _parse_time(meta.get("downloaded_at"))
        except (json.JSONDecodeError, AttributeError):
            meta = {}
    if downloaded is None:
        # A folder filled by hand has no record of when. Its oldest file is the honest
        # upper bound on freshness.
        oldest = min((cache / n).stat().st_mtime for n in (EPSS_FILE, KEV_FILE))
        downloaded = datetime.fromtimestamp(oldest, tz=UTC)

    current = now or datetime.now(UTC)
    age = (current - downloaded).total_seconds() / 86400
    return RiskDataStatus(cache_dir=cache, downloaded_at=downloaded, age_days=age, meta=meta)


def require(cache_dir: Path | str | None = None, *, now: datetime | None = None) -> RiskDataStatus:
    """The gate in front of ranking. Raises RiskDataMissing; old data passes, flagged stale."""
    st = status(cache_dir, now=now)
    if not st.present:
        raise RiskDataMissing(
            f"EPSS and KEV data are needed to rank findings, and the cache is {st.describe()}. "
            "Run `fixladder fetch` first. Refusing to rank without them."
        )
    return st


# ── command line ─────────────────────────────────────────────────────────────


def main(argv: list[str] | None = None) -> int:
    """`fixladder fetch`: download both data sets, or report what the cache holds."""
    import argparse

    ap = argparse.ArgumentParser(description="Download EPSS and CISA KEV into the local cache.")
    ap.add_argument("--cache-dir", default=None, help="default: the per-user cache folder")
    ap.add_argument(
        "--status", action="store_true", help="only report what the cache holds; download nothing"
    )
    args = ap.parse_args(argv)

    if args.status:
        st = status(args.cache_dir)
        print(st.describe())
        if st.present and st.stale:
            print(f"Older than {STALE_AFTER_DAYS} days. Run `fixladder fetch` to refresh.")
        return 0 if st.present else 1

    cache = Path(args.cache_dir) if args.cache_dir else default_cache_dir()
    print(f"downloading EPSS and KEV into {cache} ...")
    try:
        meta = fetch(cache)
    except RiskDataUnavailable as exc:
        print(f"FETCH FAILED: {exc}", file=sys.stderr)
        print("The cache was left as it was.", file=sys.stderr)
        return 2
    print(
        f"EPSS: {meta['epss']['rows']:,} scores, dated {meta['epss'].get('score_date', 'unknown')}"
    )
    print(
        f"KEV:  {meta['kev']['rows']:,} known-exploited CVEs, "
        f"catalogue {meta['kev'].get('catalog_version') or 'unknown'}"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
