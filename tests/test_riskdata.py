"""EPSS and KEV risk data: missing stops ranking, stale warns, fresh passes.

Every test is offline. Downloads go through an injected function, the same way Semgrep is
injected in test_sast.py, so nothing here touches the network.
"""

from __future__ import annotations

import gzip
import json
import os
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from fixladder import riskdata, security_pipeline
from fixladder.riskdata import (
    EPSS_FILE,
    EPSS_URL,
    KEV_FILE,
    KEV_URL,
    META_FILE,
    STALE_AFTER_DAYS,
    RiskDataMissing,
    RiskDataUnavailable,
)

T0 = datetime(2026, 12, 1, 9, 0, tzinfo=UTC)

EPSS_BYTES = gzip.compress(
    b"#model_version:v2025.03.14,score_date:2026-12-01T00:00:00Z\n"
    b"cve,epss,percentile\n"
    b"CVE-2021-44228,0.97,1.0\n"
    b"CVE-2020-0001,0.01,0.2\n"
)
# A second, equally valid EPSS file. The bad-download tests pair it with a bad KEV file, so
# that writing EPSS before KEV has been checked would visibly change the cache.
NEWER_EPSS_BYTES = gzip.compress(
    b"#model_version:v2025.03.14,score_date:2026-12-02T00:00:00Z\n"
    b"cve,epss,percentile\n"
    b"CVE-2021-44228,0.96,1.0\n"
)
KEV_BYTES = json.dumps(
    {
        "catalogVersion": "2026.12.01",
        "dateReleased": "2026-12-01T15:00:00.000Z",
        "vulnerabilities": [{"cveID": "CVE-2021-44228"}],
    }
).encode("utf-8")


def downloader(epss: bytes = EPSS_BYTES, kev: bytes = KEV_BYTES):
    def download(url: str) -> bytes:
        return {EPSS_URL: epss, KEV_URL: kev}[url]

    return download


def fetched(cache: Path, when: datetime = T0) -> Path:
    riskdata.fetch(cache, download=downloader(), now=when)
    return cache


# ── missing ──────────────────────────────────────────────────────────────────


def test_missing_cache_refuses_to_rank(tmp_path: Path) -> None:
    with pytest.raises(RiskDataMissing, match="fixladder fetch"):
        riskdata.require(tmp_path / "nothing-here", now=T0)


def test_one_file_missing_still_refuses(tmp_path: Path) -> None:
    cache = fetched(tmp_path)
    (cache / KEV_FILE).unlink()
    st = riskdata.status(cache, now=T0)
    assert st.missing == [KEV_FILE]
    with pytest.raises(RiskDataMissing):
        riskdata.require(cache, now=T0)


def test_pipeline_refuses_before_scanning_when_data_is_missing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Exit 2, the 'could not run' code, and no OSV query is ever made."""

    def must_not_run(*_a, **_k):
        raise AssertionError("the dependency scan ran without risk data")

    monkeypatch.setattr(security_pipeline, "stage_dependencies", must_not_run)
    code = security_pipeline.main(
        ["--project", str(tmp_path), "--data", str(tmp_path / "empty-cache")]
    )
    assert code == 2
    assert "CANNOT RANK" in capsys.readouterr().err


# ── stale and fresh ──────────────────────────────────────────────────────────


def test_fresh_data_passes_without_warning(tmp_path: Path) -> None:
    st = riskdata.require(fetched(tmp_path), now=T0 + timedelta(days=1))
    assert st.present and not st.stale
    assert round(st.age_days, 3) == 1.0


def test_data_exactly_at_the_limit_is_still_fresh(tmp_path: Path) -> None:
    st = riskdata.require(fetched(tmp_path), now=T0 + timedelta(days=STALE_AFTER_DAYS))
    assert not st.stale


def test_stale_data_is_used_but_flagged(tmp_path: Path) -> None:
    """Old data is still real data: require() returns it, marked stale, and does not raise."""
    st = riskdata.require(fetched(tmp_path), now=T0 + timedelta(days=STALE_AFTER_DAYS + 1))
    assert st.present and st.stale


def test_hand_filled_folder_is_aged_by_its_oldest_file(tmp_path: Path) -> None:
    """No fetched.json means no download record. The oldest file bounds freshness."""
    (tmp_path / EPSS_FILE).write_bytes(EPSS_BYTES)
    (tmp_path / KEV_FILE).write_bytes(KEV_BYTES)
    old = (T0 - timedelta(days=30)).timestamp()
    os.utime(tmp_path / KEV_FILE, (old, old))
    st = riskdata.status(tmp_path, now=T0)
    assert st.stale
    assert 29.9 < st.age_days < 30.1


def test_unreadable_download_record_falls_back_to_file_age(tmp_path: Path) -> None:
    cache = fetched(tmp_path)
    (cache / META_FILE).write_text("{not json", encoding="utf-8")
    st = riskdata.status(cache, now=T0)
    assert st.present and st.age_days is not None


# ── fetch ────────────────────────────────────────────────────────────────────


def test_fetch_records_what_it_downloaded(tmp_path: Path) -> None:
    meta = riskdata.fetch(tmp_path, download=downloader(), now=T0)
    assert meta["downloaded_at"] == "2026-12-01T09:00:00+00:00"
    assert meta["epss"]["score_date"] == "2026-12-01T00:00:00Z"
    assert meta["epss"]["rows"] == 2
    assert meta["kev"]["rows"] == 1
    assert meta["kev"]["catalog_version"] == "2026.12.01"
    on_disk = json.loads((tmp_path / META_FILE).read_text(encoding="utf-8"))
    assert on_disk == meta


def test_fetched_files_load_into_the_ranking(tmp_path: Path) -> None:
    """What fetch writes is exactly what the backtested scorer reads."""
    epss_map, kev_map = security_pipeline.load_scoring(fetched(tmp_path))
    assert epss_map["CVE-2021-44228"] == pytest.approx(0.97)
    assert set(kev_map) == {"CVE-2021-44228"}


@pytest.mark.parametrize(
    "epss, kev, problem",
    [
        (b"<html>Service Unavailable</html>", KEV_BYTES, "not a readable"),
        (gzip.compress(b"cve,epss,percentile\n"), KEV_BYTES, "no scores"),
        (gzip.compress(b"name,score\nx,1\n"), KEV_BYTES, "unexpected header"),
        (NEWER_EPSS_BYTES, b"<html>error</html>", "not valid JSON"),
        (NEWER_EPSS_BYTES, b'{"vulnerabilities": []}', "no 'vulnerabilities'"),
        (NEWER_EPSS_BYTES, b'{"vulnerabilities": [{"x": 1}]}', "without a cveID"),
    ],
)
def test_a_bad_download_leaves_the_cache_untouched(
    tmp_path: Path, epss: bytes, kev: bytes, problem: str
) -> None:
    cache = fetched(tmp_path)
    before = {n: (cache / n).read_bytes() for n in (EPSS_FILE, KEV_FILE, META_FILE)}

    with pytest.raises(RiskDataUnavailable, match=problem):
        riskdata.fetch(cache, download=downloader(epss, kev), now=T0 + timedelta(days=1))

    after = {n: (cache / n).read_bytes() for n in (EPSS_FILE, KEV_FILE, META_FILE)}
    assert after == before


def test_a_network_failure_is_reported_not_swallowed(tmp_path: Path) -> None:
    def offline(url: str) -> bytes:
        raise ConnectionError("no route to host")

    with pytest.raises(RiskDataUnavailable, match="could not download EPSS"):
        riskdata.fetch(tmp_path, download=offline, now=T0)
    assert not (tmp_path / EPSS_FILE).exists()


# ── where the cache lives ────────────────────────────────────────────────────


def test_cache_dir_can_be_overridden(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setenv("FIXLADDER_CACHE_DIR", str(tmp_path / "c"))
    assert riskdata.default_cache_dir() == tmp_path / "c"


def test_default_cache_is_not_the_current_folder(monkeypatch: pytest.MonkeyPatch) -> None:
    """The old default was ./data, which silently depended on where you ran the command."""
    monkeypatch.delenv("FIXLADDER_CACHE_DIR", raising=False)
    cache = riskdata.default_cache_dir()
    assert cache.is_absolute()
    assert "fixladder" in cache.parts
