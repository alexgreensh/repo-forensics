"""Adversarial cache-reader tests for ioc_manager.py (split from test_ioc_manager.py)."""

import json
import os
import time

import pytest

import ioc_manager


@pytest.fixture(autouse=True)
def _isolate_fetch_diagnostics(monkeypatch):
    monkeypatch.setattr(ioc_manager, "_last_fetch_absent", False)
    monkeypatch.setattr(ioc_manager, "_last_fetch_rejected", False)


class TestIocCacheAdversarial:
    def test_deeply_nested_json_does_not_crash(self, tmp_path, monkeypatch):
        deep = ('{"a":' * 5000) + "1" + ("}" * 5000)
        (tmp_path / ioc_manager.CACHE_FILENAME).write_text(deep, encoding="utf-8")
        assert ioc_manager._load_cache(cache_dir=str(tmp_path)) is None
        iocs = ioc_manager.get_iocs(cache_dir=str(tmp_path))
        assert iocs["_ioc_degraded"] is True
        assert iocs["_ioc_cache_served"] is False

        # Verify explicit RecursionError from json.loads (Python <3.14) is caught
        def _boom(*_a, **_kw):
            raise RecursionError("maximum recursion depth exceeded")

        monkeypatch.setattr(ioc_manager.json, "loads", _boom)
        assert ioc_manager._load_cache(cache_dir=str(tmp_path)) is None
        assert ioc_manager.get_iocs(cache_dir=str(tmp_path))["_ioc_cache_served"] is False

    @pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="mkfifo requires POSIX")
    def test_fifo_at_cache_and_sig_never_hangs(self, tmp_path):
        cache_path = tmp_path / ioc_manager.CACHE_FILENAME
        os.mkfifo(str(cache_path))
        start = time.monotonic()
        assert ioc_manager._load_cache(cache_dir=str(tmp_path)) is None
        assert ioc_manager.cache_status(cache_dir=str(tmp_path))["present"] is False
        iocs = ioc_manager.get_iocs(cache_dir=str(tmp_path))
        assert iocs["_ioc_degraded"] is True
        assert time.monotonic() - start < 2.0

        # Also test a FIFO at the .sig path next to a regular cache file
        os.unlink(str(cache_path))
        payload = {"_cached_at": time.time(), "c2_ips": ["9.9.9.9"]}
        cache_path.write_text(json.dumps(payload), encoding="utf-8")
        os.mkfifo(str(tmp_path / ioc_manager.SIG_CACHE_FILENAME))
        start = time.monotonic()
        iocs = ioc_manager.get_iocs(cache_dir=str(tmp_path))
        assert iocs["_ioc_signature_invalid"] is True
        assert "9.9.9.9" not in iocs["c2_ips"]
        assert time.monotonic() - start < 2.0

    def test_directory_at_cache_path_rejected(self, tmp_path):
        (tmp_path / ioc_manager.CACHE_FILENAME).mkdir()
        assert ioc_manager._load_cache(cache_dir=str(tmp_path)) is None
        assert ioc_manager.cache_status(cache_dir=str(tmp_path))["present"] is False
        iocs = ioc_manager.get_iocs(cache_dir=str(tmp_path))
        assert iocs["_ioc_degraded"] is True

    def test_symlink_at_cache_path_rejected(self, tmp_path):
        target = tmp_path / "real-iocs.json"
        target.write_text(json.dumps({
            "_cached_at": time.time(),
            "c2_ips": ["198.51.100.77"],
        }), encoding="utf-8")
        link = tmp_path / ioc_manager.CACHE_FILENAME
        try:
            os.symlink(str(target), str(link))
        except OSError:
            pytest.skip("symlinks unavailable in this environment")
        assert ioc_manager._load_cache(cache_dir=str(tmp_path)) is None
        assert ioc_manager.cache_status(cache_dir=str(tmp_path))["present"] is False
        iocs = ioc_manager.get_iocs(cache_dir=str(tmp_path))
        assert iocs["_ioc_cache_served"] is False
        assert "198.51.100.77" not in iocs["c2_ips"]

    def test_non_utf8_bytes_rejected(self, tmp_path):
        (tmp_path / ioc_manager.CACHE_FILENAME).write_bytes(b"\xff\xfe\xfd\x80")
        assert ioc_manager._load_cache(cache_dir=str(tmp_path)) is None
        iocs = ioc_manager.get_iocs(cache_dir=str(tmp_path))
        assert iocs["_ioc_degraded"] is True

    def test_huge_int_exceeding_digit_limit_rejected(self, tmp_path):
        body = '{"_cached_at": %s, "c2_ips": ["198.51.100.1"]}' % ("9" * 5000)
        (tmp_path / ioc_manager.CACHE_FILENAME).write_text(body, encoding="utf-8")
        assert ioc_manager._load_cache(cache_dir=str(tmp_path)) is None
        iocs = ioc_manager.get_iocs(cache_dir=str(tmp_path))
        assert iocs["_ioc_cache_served"] is False

    def test_non_finite_and_huge_negative_cached_at_fall_back_to_mtime(self, tmp_path):
        cache_path = tmp_path / ioc_manager.CACHE_FILENAME
        old_mtime = time.time() - 72 * 3600
        for literal in ("NaN", "Infinity", "-Infinity", "true", "-" + "9" * 400):
            cache_path.write_text(
                '{"_cached_at": %s, "c2_ips": ["198.51.100.88"]}' % literal,
                encoding="utf-8",
            )
            os.utime(str(cache_path), (old_mtime, old_mtime))
            assert ioc_manager._load_cache(cache_dir=str(tmp_path)) is None, literal
            iocs = ioc_manager.get_iocs(cache_dir=str(tmp_path))
            assert iocs["_ioc_cache_served"] is False, literal

    def test_oversized_cache_rejected(self, tmp_path, monkeypatch):
        monkeypatch.setattr(ioc_manager, "_IOC_CACHE_MAX_BYTES", 128)
        payload = {"_cached_at": time.time(), "c2_ips": ["198.51.100.9"], "pad": "x" * 512}
        (tmp_path / ioc_manager.CACHE_FILENAME).write_text(
            json.dumps(payload),
            encoding="utf-8",
        )
        assert ioc_manager._load_cache(cache_dir=str(tmp_path)) is None
        iocs = ioc_manager.get_iocs(cache_dir=str(tmp_path))
        assert iocs["_ioc_cache_served"] is False

    def test_non_string_or_unhashable_items_in_cache_do_not_crash(self, tmp_path):
        (tmp_path / ioc_manager.CACHE_FILENAME).write_text(json.dumps({
            "_cached_at": time.time(),
            "c2_ips": ["198.51.100.5", {"bad": 1}, 123, None],
            "malicious_domains": "not-a-list",
            "malicious_npm_packages": [{"bad": 1}],
            "malicious_pypi_packages": None,
        }), encoding="utf-8")
        iocs = ioc_manager.get_iocs(cache_dir=str(tmp_path))
        assert "198.51.100.5" in iocs["c2_ips"]

    def test_compromised_versions_loader_handles_adversarial_files(self, tmp_path):
        deep_path = tmp_path / "deep.json"
        deep_path.write_text(('{"a":' * 5000) + "1" + ("}" * 5000), encoding="utf-8")
        assert ioc_manager._load_compromised_versions_file(str(deep_path)) == ({}, set(), None)

        bad_utf8 = tmp_path / "bad.json"
        bad_utf8.write_bytes(b"\xff\xfe\xfd")
        assert ioc_manager._load_compromised_versions_file(str(bad_utf8)) == ({}, set(), None)

        huge_int = tmp_path / "huge.json"
        huge_int.write_text('{"schema_version": "1.0", "n": %s}' % ("9" * 5000), encoding="utf-8")
        assert ioc_manager._load_compromised_versions_file(str(huge_int)) == ({}, set(), None)

        if hasattr(os, "mkfifo"):
            fifo = tmp_path / "fifo.json"
            os.mkfifo(str(fifo))
            start = time.monotonic()
            assert ioc_manager._load_compromised_versions_file(str(fifo)) == ({}, set(), None)
            assert time.monotonic() - start < 2.0
