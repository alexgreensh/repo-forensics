"""Adversarial cache-reader tests for vuln_feed.py (split from test_vuln_feed.py)."""

import json
import os
import sys
import time

import pytest

SCRIPTS_DIR = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "scripts"
)
sys.path.insert(0, SCRIPTS_DIR)

import vuln_feed  # noqa: E402


def _valid_kev_payload(cached_at=None, count=120):
    return {
        "_cached_at": time.time() if cached_at is None else cached_at,
        "catalogVersion": "2026.12.01",
        "cve_ids": [f"CVE-2026-{10000 + i:05d}" for i in range(count)],
    }


def _deep_nested_json(depth=5000):
    return ('{"a":' * depth) + "1" + ("}" * depth)


class TestKevCacheAdversarial:
    def test_deeply_nested_json_does_not_crash(self, tmp_path, monkeypatch):
        path = tmp_path / vuln_feed.KEV_CACHE_FILENAME
        path.write_text(_deep_nested_json(), encoding="utf-8")
        assert vuln_feed.get_kev_cves(cache_dir=str(tmp_path), offline=True) == set()
        assert vuln_feed.cache_freshness(str(path), 24)["status"] == "RECHECK_REQUIRED"

        # Verify explicit RecursionError from json.loads (Python <3.14) is caught
        def _boom(*_a, **_kw):
            raise RecursionError("maximum recursion depth exceeded")

        monkeypatch.setattr(vuln_feed.json, "loads", _boom)
        assert vuln_feed.get_kev_cves(cache_dir=str(tmp_path), offline=True) == set()
        assert vuln_feed.cache_freshness(str(path), 24)["status"] == "RECHECK_REQUIRED"

    @pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="mkfifo requires POSIX")
    def test_fifo_at_cache_path_never_hangs(self, tmp_path):
        path = tmp_path / vuln_feed.KEV_CACHE_FILENAME
        os.mkfifo(str(path))
        start = time.monotonic()
        assert vuln_feed.get_kev_cves(cache_dir=str(tmp_path), offline=True) == set()
        assert vuln_feed.cache_freshness(str(path), 24)["status"] == "RECHECK_REQUIRED"
        assert time.monotonic() - start < 2.0

    def test_directory_at_cache_path_rejected(self, tmp_path):
        path = tmp_path / vuln_feed.KEV_CACHE_FILENAME
        path.mkdir()
        assert vuln_feed.get_kev_cves(cache_dir=str(tmp_path), offline=True) == set()
        assert vuln_feed.cache_freshness(str(path), 24)["status"] == "RECHECK_REQUIRED"

    def test_symlink_at_cache_path_rejected(self, tmp_path):
        target = tmp_path / "real-kev.json"
        target.write_text(json.dumps(_valid_kev_payload()), encoding="utf-8")
        link = tmp_path / vuln_feed.KEV_CACHE_FILENAME
        try:
            os.symlink(str(target), str(link))
        except OSError:
            pytest.skip("symlinks unavailable in this environment")
        assert vuln_feed.get_kev_cves(cache_dir=str(tmp_path), offline=True) == set()
        assert vuln_feed.cache_freshness(str(link), 24)["status"] == "RECHECK_REQUIRED"

    def test_non_utf8_bytes_rejected(self, tmp_path):
        path = tmp_path / vuln_feed.KEV_CACHE_FILENAME
        path.write_bytes(b"\xff\xfe\xfd\x80not-utf8")
        assert vuln_feed.get_kev_cves(cache_dir=str(tmp_path), offline=True) == set()
        assert vuln_feed.cache_freshness(str(path), 24)["status"] == "RECHECK_REQUIRED"

    def test_huge_int_exceeding_digit_limit_rejected(self, tmp_path):
        # 5000-digit int exceeds Python's default 4300-digit int conversion cap
        path = tmp_path / vuln_feed.KEV_CACHE_FILENAME
        huge = "9" * 5000
        body = '{"_cached_at": %s, "cve_ids": [%s]}' % (
            huge, ",".join('"CVE-2026-%05d"' % i for i in range(120))
        )
        path.write_text(body, encoding="utf-8")
        assert vuln_feed.get_kev_cves(cache_dir=str(tmp_path), offline=True) == set()
        assert vuln_feed.cache_freshness(str(path), 24)["status"] == "RECHECK_REQUIRED"

    def test_huge_negative_int_cached_at_does_not_overflow(self, tmp_path):
        path = tmp_path / vuln_feed.KEV_CACHE_FILENAME
        body = '{"_cached_at": -%s, "cve_ids": [%s]}' % (
            "9" * 400, ",".join('"CVE-2026-%05d"' % i for i in range(120))
        )
        path.write_text(body, encoding="utf-8")
        assert vuln_feed.get_kev_cves(cache_dir=str(tmp_path), offline=True) == set()
        assert vuln_feed.cache_freshness(str(path), 24)["status"] == "RECHECK_REQUIRED"

    def test_cve_ids_with_non_string_items_rejected(self, tmp_path):
        path = tmp_path / vuln_feed.KEV_CACHE_FILENAME
        # Pure non-strings meeting len >= 100
        path.write_text(json.dumps({
            "_cached_at": time.time(),
            "cve_ids": list(range(150)),
        }), encoding="utf-8")
        assert vuln_feed.get_kev_cves(cache_dir=str(tmp_path), offline=True) == set()

        # 120 valid CVEs poisoned with a non-string item
        for bad_item in (None, 123, {"id": "CVE-2026-00001"}, ["CVE-2026-00002"]):
            payload = _valid_kev_payload()
            payload["cve_ids"].append(bad_item)
            path.write_text(json.dumps(payload), encoding="utf-8")
            assert vuln_feed.get_kev_cves(cache_dir=str(tmp_path), offline=True) == set(), bad_item

    def test_duplicate_fake_cves_do_not_bypass_floor(self, tmp_path):
        path = tmp_path / vuln_feed.KEV_CACHE_FILENAME
        # 100 identical copies of one fake CVE
        path.write_text(json.dumps({
            "_cached_at": time.time(),
            "cve_ids": ["CVE-2026-99999"] * 100,
        }), encoding="utf-8")
        assert vuln_feed.get_kev_cves(cache_dir=str(tmp_path), offline=True) == set()

        # Mixed-case duplicates still count as 1 distinct CVE
        path.write_text(json.dumps({
            "_cached_at": time.time(),
            "cve_ids": ["CVE-2026-99999", "cve-2026-99999"] * 60,
        }), encoding="utf-8")
        assert vuln_feed.get_kev_cves(cache_dir=str(tmp_path), offline=True) == set()

        # 150 distinct malformed strings count as 0 well-formed CVEs
        path.write_text(json.dumps({
            "_cached_at": time.time(),
            "cve_ids": [f"FAKE-ID-{i}" for i in range(150)],
        }), encoding="utf-8")
        assert vuln_feed.get_kev_cves(cache_dir=str(tmp_path), offline=True) == set()

        # 99 distinct valid CVEs plus duplicates stays below floor
        cves_99 = [f"CVE-2026-{i:05d}" for i in range(99)] + ["CVE-2026-00000"] * 50
        path.write_text(json.dumps({
            "_cached_at": time.time(),
            "cve_ids": cves_99,
        }), encoding="utf-8")
        assert vuln_feed.get_kev_cves(cache_dir=str(tmp_path), offline=True) == set()

    def test_stale_but_sane_cache_stays_offline_fallback(self, tmp_path):
        path = tmp_path / vuln_feed.KEV_CACHE_FILENAME
        payload = _valid_kev_payload(cached_at=time.time() - 72 * 3600, count=100)
        path.write_text(json.dumps(payload), encoding="utf-8")
        result = vuln_feed.get_kev_cves(cache_dir=str(tmp_path), offline=True)
        assert len(result) == 100
        assert "CVE-2026-10000" in result


class TestOsvAndFreshnessCacheAdversarial:
    def test_osv_deeply_nested_json_rejected(self, tmp_path):
        path = tmp_path / vuln_feed.OSV_CACHE_FILENAME
        path.write_text(_deep_nested_json(), encoding="utf-8")
        assert vuln_feed._load_osv_cache(str(tmp_path)) == {}
        res = vuln_feed.query_osv(
            "npm", "lodash", "4.17.20", cache_dir=str(tmp_path), offline=True
        )
        assert res == []

    @pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="mkfifo requires POSIX")
    def test_osv_fifo_never_hangs(self, tmp_path):
        path = tmp_path / vuln_feed.OSV_CACHE_FILENAME
        os.mkfifo(str(path))
        start = time.monotonic()
        assert vuln_feed._load_osv_cache(str(tmp_path)) == {}
        res = vuln_feed.query_osv(
            "npm", "lodash", "4.17.20", cache_dir=str(tmp_path), offline=True
        )
        assert res == []
        assert time.monotonic() - start < 2.0

    def test_osv_directory_rejected(self, tmp_path):
        path = tmp_path / vuln_feed.OSV_CACHE_FILENAME
        path.mkdir()
        assert vuln_feed._load_osv_cache(str(tmp_path)) == {}

    def test_osv_symlink_rejected(self, tmp_path):
        target = tmp_path / "real-osv.json"
        key = vuln_feed._osv_cache_key("npm", "lodash", "4.17.20")
        target.write_text(json.dumps({
            key: {"_cached_at": time.time(), "vulns": [{"id": "GHSA-1", "aliases": []}]}
        }), encoding="utf-8")
        link = tmp_path / vuln_feed.OSV_CACHE_FILENAME
        try:
            os.symlink(str(target), str(link))
        except OSError:
            pytest.skip("symlinks unavailable in this environment")
        assert vuln_feed._load_osv_cache(str(tmp_path)) == {}
        res = vuln_feed.query_osv(
            "npm", "lodash", "4.17.20", cache_dir=str(tmp_path), offline=True
        )
        assert res == []

    def test_osv_non_utf8_rejected(self, tmp_path):
        path = tmp_path / vuln_feed.OSV_CACHE_FILENAME
        path.write_bytes(b"\xff\xfe\xfd")
        assert vuln_feed._load_osv_cache(str(tmp_path)) == {}

    def test_osv_huge_int_rejected(self, tmp_path):
        path = tmp_path / vuln_feed.OSV_CACHE_FILENAME
        key = vuln_feed._osv_cache_key("npm", "lodash", "4.17.20")
        body = '{"%s": {"_cached_at": %s, "vulns": []}}' % (key, "1" * 5000)
        path.write_text(body, encoding="utf-8")
        assert vuln_feed._load_osv_cache(str(tmp_path)) == {}

    def test_osv_bad_cached_at_and_bad_vulns_not_trusted(self, tmp_path):
        path = tmp_path / vuln_feed.OSV_CACHE_FILENAME
        key = vuln_feed._osv_cache_key("npm", "lodash", "4.17.20")
        # Future-dated, NaN, Infinity, bool, huge negative int must not be trusted
        literals = (
            "NaN", "Infinity", "-Infinity", "true",
            str(time.time() + 86400), "-" + "9" * 400,
        )
        for literal in literals:
            body = '{"%s": {"_cached_at": %s, "vulns": [{"id": "GHSA-1", "aliases": []}]}}' % (
                key, literal
            )
            path.write_text(body, encoding="utf-8")
            res = vuln_feed.query_osv(
                "npm", "lodash", "4.17.20", cache_dir=str(tmp_path), offline=True
            )
            assert res == [], literal

        # Non-list or non-dict vulns must not be returned or crash callers
        for bad_vulns in ("not-a-list", 42, [1, 2, 3], [{"id": "GHSA-1"}, "bad"]):
            path.write_text(json.dumps({
                key: {"_cached_at": time.time(), "vulns": bad_vulns}
            }), encoding="utf-8")
            assert vuln_feed.check_package_vulnerabilities(
                "npm", "lodash", "4.17.20", cache_dir=str(tmp_path), offline=True
            ) == []

    def test_freshness_cache_rejects_symlink_and_deep_json(self, tmp_path):
        cpath = vuln_feed._freshness_cache_path(str(tmp_path), "npm", "mylib", "1.0.0")
        os.makedirs(os.path.dirname(cpath), exist_ok=True)
        with open(cpath, "w", encoding="utf-8") as f:
            f.write(_deep_nested_json())
        res = vuln_feed.fetch_npm_freshness(
            "mylib", "1.0.0", cache_dir=str(tmp_path), offline=True
        )
        assert res is None

        os.unlink(cpath)
        target = tmp_path / "real-fresh.json"
        payload = {"_cached_at": time.time(), "published": "2026-01-01"}
        target.write_text(json.dumps(payload), encoding="utf-8")
        try:
            os.symlink(str(target), cpath)
        except OSError:
            pytest.skip("symlinks unavailable in this environment")
        res = vuln_feed.fetch_npm_freshness(
            "mylib", "1.0.0", cache_dir=str(tmp_path), offline=True
        )
        assert res is None
