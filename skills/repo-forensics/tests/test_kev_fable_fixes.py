"""Attack tests for kev-fable.md findings 1-11 and mutation-row guards."""

import json
import os
import stat
import sys
import time

import pytest

_SCRIPTS_DIR = os.path.normpath(
    os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "scripts")
)
if _SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, _SCRIPTS_DIR)

import ioc_manager
import safe_cache
import scan_dependencies
import vuln_feed


def _valid_kev_payload(cached_at=None, count=150):
    return {
        "_cached_at": time.time() if cached_at is None else cached_at,
        "catalogVersion": "2026.12.01",
        "count": count,
        "cve_ids": [f"CVE-2026-{10000 + i:05d}" for i in range(count)],
    }


def _write_private_json(path, obj):
    path.write_text(json.dumps(obj), encoding="utf-8")
    if hasattr(os, "chmod"):
        os.chmod(str(path), 0o600)


class TestKevFableFindings:
    """Attack tests corresponding to findings 1-11 in kev-fable.md."""

    def test_finding_1_healthy_pair_freshness_returns_empty(self, tmp_path, monkeypatch):
        now = time.time()
        _write_private_json(tmp_path / vuln_feed.KEV_CACHE_FILENAME, _valid_kev_payload(cached_at=now))
        key = vuln_feed._osv_cache_key("npm", "lodash", "4.17.20")
        _write_private_json(
            tmp_path / vuln_feed.OSV_CACHE_FILENAME,
            {key: {"_cached_at": now, "vulns": []}},
        )
        monkeypatch.setattr(vuln_feed, "_cache_dir", lambda cache_dir=None: str(tmp_path))
        assert scan_dependencies._vuln_cache_freshness_status() == ""

    def test_finding_2_rejected_kev_cache_reports_recheck_required(self, tmp_path, monkeypatch):
        now = time.time()
        kev_path = tmp_path / vuln_feed.KEV_CACHE_FILENAME
        key = vuln_feed._osv_cache_key("npm", "lodash", "4.17.20")
        _write_private_json(
            tmp_path / vuln_feed.OSV_CACHE_FILENAME,
            {key: {"_cached_at": now, "vulns": []}},
        )
        monkeypatch.setattr(vuln_feed, "_cache_dir", lambda cache_dir=None: str(tmp_path))

        bad_cases = [
            [f"CVE-2026-{10000 + i:05d}" for i in range(150)] + [7],
            [f"CVE-2026-{10000 + i:05d}" for i in range(99)],
            ["CVE-2026-10000"] * 150,
            {"CVE-2026-10000": True},
        ]
        for bad_ids in bad_cases:
            _write_private_json(kev_path, {"_cached_at": now, "cve_ids": bad_ids})
            assert vuln_feed.get_kev_cves(cache_dir=str(tmp_path), offline=True) == set()
            assert vuln_feed.cache_freshness(str(kev_path), 24)["status"] == "RECHECK_REQUIRED"
            assert scan_dependencies._vuln_cache_freshness_status() == "RECHECK_REQUIRED"

    @pytest.mark.skipif(not hasattr(os, "geteuid"), reason="POSIX owner/mode check")
    def test_finding_3_owner_and_mode_enforced_and_shipped_loads(self, tmp_path, monkeypatch, capsys):
        kev_path = tmp_path / vuln_feed.KEV_CACHE_FILENAME
        kev_path.write_text(json.dumps(_valid_kev_payload()), encoding="utf-8")
        os.chmod(str(kev_path), 0o666)
        capsys.readouterr()
        assert vuln_feed.get_kev_cves(cache_dir=str(tmp_path), offline=True) == set()
        err_lines = [ln for ln in capsys.readouterr().err.splitlines() if ln.strip()]
        assert len(err_lines) >= 1
        assert "mode" in err_lines[0].lower() or "writable" in err_lines[0].lower()

        # Owner mismatch check via patched geteuid
        os.chmod(str(kev_path), 0o600)
        real_euid = os.geteuid()
        monkeypatch.setattr(os, "geteuid", lambda: real_euid + 1)
        capsys.readouterr()
        assert safe_cache.read_regular_file_bytes(str(kev_path), 1024 * 1024) is None
        err_lines = [ln for ln in capsys.readouterr().err.splitlines() if ln.strip()]
        assert len(err_lines) == 1
        assert "owner" in err_lines[0].lower() or "uid" in err_lines[0].lower()

        # Shipped signed files must keep loading even when owner != euid
        vmap, _all_bad, raw = ioc_manager._load_compromised_versions_file()
        assert raw is not None and len(vmap) > 0
        iocs_dir = os.path.normpath(
            os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "..", "iocs")
        )
        if os.path.isdir(iocs_dir):
            ok, _results = ioc_manager.verify_published_feed(iocs_dir)
            assert ok is True

    def test_finding_4_poisoned_osv_entry_does_not_crash_scanner(self, tmp_path, monkeypatch):
        now = time.time()
        key = vuln_feed._osv_cache_key("npm", "lodash", "4.17.20")
        osv_path = tmp_path / vuln_feed.OSV_CACHE_FILENAME
        monkeypatch.setattr(vuln_feed, "_cache_dir", lambda cache_dir=None: str(tmp_path))

        poisoned_vulns = [
            {"id": "GHSA-1", "aliases": [1], "summary": "x", "severity": None, "fixed_in": []},
            {"id": "GHSA-2", "aliases": [], "summary": "x", "severity": [1], "fixed_in": []},
            {"id": "GHSA-3", "aliases": [], "summary": "x", "severity": None, "fixed_in": [1]},
        ]
        for bad_vuln in poisoned_vulns:
            vuln_feed._OSV_DEGRADED.clear()
            _write_private_json(osv_path, {key: {"_cached_at": now, "vulns": [bad_vuln]}})
            monkeypatch.setitem(scan_dependencies._VULN_STATE, "enabled", True)
            monkeypatch.setitem(scan_dependencies._VULN_STATE, "offline", True)
            monkeypatch.setitem(scan_dependencies._VULN_STATE, "kev", set())
            monkeypatch.setitem(scan_dependencies._VULN_STATE, "queried", set())
            findings = scan_dependencies._check_vulns("npm", {"lodash": "4.17.20"}, "package.json")
            assert findings == [], bad_vuln

    def test_finding_5_windows_race_samestat_protection(self, tmp_path, monkeypatch):
        real_file = tmp_path / "real.json"
        planted_file = tmp_path / "planted.json"
        _write_private_json(real_file, {"real": 1})
        _write_private_json(planted_file, {"planted": 1})

        # Simulate Windows where O_NOFOLLOW and O_NONBLOCK do not exist
        monkeypatch.delattr(os, "O_NOFOLLOW", raising=False)
        monkeypatch.delattr(os, "O_NONBLOCK", raising=False)

        real_lstat = os.lstat
        real_stat = real_lstat(str(real_file))

        def _swapped_lstat(p):
            if p == str(planted_file):
                return real_stat
            return real_lstat(p)

        monkeypatch.setattr(safe_cache.os, "lstat", _swapped_lstat)
        assert safe_cache.read_regular_file_bytes(str(planted_file), 1024) is None

    def test_finding_6_keyboard_interrupt_not_swallowed(self, tmp_path, monkeypatch):
        f = tmp_path / "kev.json"
        _write_private_json(f, _valid_kev_payload())

        closed_fds = []
        real_close = os.close

        def _track_close(fd):
            closed_fds.append(fd)
            return real_close(fd)

        def _raise_kbd(_fd):
            raise KeyboardInterrupt("ctrl-c")

        monkeypatch.setattr(safe_cache.os, "close", _track_close)
        monkeypatch.setattr(safe_cache.os, "fstat", _raise_kbd)

        with pytest.raises(KeyboardInterrupt):
            safe_cache.read_regular_file_with_mtime(str(f), 1024 * 1024)
        assert len(closed_fds) == 1

    def test_finding_7_missing_cached_at_rejected_by_last_resort(self, tmp_path):
        kev_path = tmp_path / vuln_feed.KEV_CACHE_FILENAME
        _write_private_json(
            kev_path,
            {"cve_ids": [f"CVE-2026-{10000 + i:05d}" for i in range(150)]},
        )
        assert vuln_feed.get_kev_cves(cache_dir=str(tmp_path), offline=True) == set()

    def test_finding_8_junk_cve_ids_rejected_from_floor(self, tmp_path):
        kev_path = tmp_path / vuln_feed.KEV_CACHE_FILENAME
        now = time.time()

        # Trailing newline on each ID
        newline_ids = [f"CVE-2026-{10000 + i:05d}\n" for i in range(150)]
        _write_private_json(kev_path, {"_cached_at": now, "cve_ids": newline_ids})
        assert vuln_feed.get_kev_cves(cache_dir=str(tmp_path), offline=True) == set()
        assert vuln_feed.cache_freshness(str(kev_path), 24)["status"] == "RECHECK_REQUIRED"

        # Arabic-Indic digits
        arabic_digits = str.maketrans("0123456789", "\u0660\u0661\u0662\u0663\u0664\u0665\u0666\u0667\u0668\u0669")
        arabic_ids = [f"CVE-2026-{10000 + i:05d}".translate(arabic_digits) for i in range(150)]
        _write_private_json(kev_path, {"_cached_at": now, "cve_ids": arabic_ids})
        assert vuln_feed.get_kev_cves(cache_dir=str(tmp_path), offline=True) == set()
        assert vuln_feed.cache_freshness(str(kev_path), 24)["status"] == "RECHECK_REQUIRED"

    def test_finding_9_clock_set_back_last_resort_falls_back_to_mtime(self, tmp_path):
        kev_path = tmp_path / vuln_feed.KEV_CACHE_FILENAME
        now = time.time()
        _write_private_json(kev_path, _valid_kev_payload(cached_at=now + 600, count=150))
        res = vuln_feed.get_kev_cves(cache_dir=str(tmp_path), offline=True)
        assert len(res) == 150
        assert vuln_feed.cache_freshness(str(kev_path), 24)["status"] == "RECHECK_REQUIRED"

    def test_finding_10_rejected_osv_entry_warns_stderr_and_marks_degraded(self, tmp_path, capsys):
        osv_path = tmp_path / vuln_feed.OSV_CACHE_FILENAME
        key = vuln_feed._osv_cache_key("npm", "lodash", "4.17.20")
        valid_vuln = {"id": "GHSA-1", "aliases": [], "summary": "ok", "severity": None, "fixed_in": []}

        cases = [
            {"_cached_at": time.time(), "vulns": [valid_vuln, 5]},
            {"_cached_at": time.time() + 86400, "vulns": [valid_vuln]},
        ]
        for bad_entry in cases:
            vuln_feed._OSV_DEGRADED.clear()
            _write_private_json(osv_path, {key: bad_entry})
            capsys.readouterr()
            res = vuln_feed.query_osv("npm", "lodash", "4.17.20", cache_dir=str(tmp_path), offline=True)
            captured = capsys.readouterr()
            assert res == []
            assert captured.out == ""
            err_lines = [ln for ln in captured.err.splitlines() if ln.strip()]
            assert len(err_lines) == 1
            assert vuln_feed._osv_is_degraded("npm") is True
        vuln_feed._OSV_DEGRADED.clear()

    def test_finding_11_symlinked_cache_dir_rejected(self, tmp_path):
        real_dir = tmp_path / "real_cache"
        real_dir.mkdir()
        _write_private_json(real_dir / vuln_feed.KEV_CACHE_FILENAME, _valid_kev_payload())
        link_dir = tmp_path / "link_cache"
        try:
            os.symlink(str(real_dir), str(link_dir))
        except OSError:
            pytest.skip("symlinks unavailable in this environment")
        assert vuln_feed.get_kev_cves(cache_dir=str(link_dir), offline=True) == set()


class TestMutationRowGuards:
    """Tests pinning mutation rows 1, 3, 4, 6-15 from kev-fable.md."""

    @pytest.mark.skipif(not hasattr(os, "O_NOFOLLOW"), reason="O_NOFOLLOW requires POSIX")
    def test_mutation_row_01_o_nofollow_blocks_symlink_race(self, tmp_path, monkeypatch):
        target = tmp_path / "target.json"
        _write_private_json(target, {"secret": 1})
        link = tmp_path / "link.json"
        try:
            os.symlink(str(target), str(link))
        except OSError:
            pytest.skip("symlinks unavailable in this environment")

        # Simulate a post-lstat swap where lstat saw the target itself (so samestat
        # would also match if O_NOFOLLOW were missing).
        target_stat = os.stat(str(target))
        real_lstat = os.lstat

        def _raced_lstat(p):
            if p == str(link):
                return target_stat
            return real_lstat(p)

        monkeypatch.setattr(safe_cache.os, "lstat", _raced_lstat)
        assert safe_cache.read_regular_file_bytes(str(link), 1024) is None

    def test_mutation_row_03_post_open_fstat_check(self, tmp_path, monkeypatch):
        f = tmp_path / "small.json"
        _write_private_json(f, {"a": 1})
        real_st = os.lstat(str(f))

        class _OversizeStat:
            def __init__(self, base):
                self.st_mode = base.st_mode
                self.st_ino = base.st_ino
                self.st_dev = base.st_dev
                self.st_uid = base.st_uid
                self.st_mtime = base.st_mtime
                self.st_size = 500  # > max_bytes=50, while real file is <20 bytes

        # lstat sees the real small file; fstat sees oversize (TOCTOU growth).
        monkeypatch.setattr(safe_cache.os, "fstat", lambda _fd: _OversizeStat(real_st))
        assert safe_cache.read_regular_file_bytes(str(f), 50) is None

    @pytest.mark.skipif(not hasattr(os, "O_NONBLOCK"), reason="O_NONBLOCK requires POSIX")
    def test_mutation_row_04_o_nonblock_passed_to_open(self, tmp_path, monkeypatch):
        f = tmp_path / "regular.json"
        _write_private_json(f, {"ok": 1})
        seen_flags = []
        real_open = os.open

        def _spy_open(path, flags, *args, **kwargs):
            seen_flags.append(flags)
            return real_open(path, flags, *args, **kwargs)

        monkeypatch.setattr(safe_cache.os, "open", _spy_open)
        assert safe_cache.read_regular_file_bytes(str(f), 1024) is not None
        assert len(seen_flags) == 1
        assert bool(seen_flags[0] & os.O_NONBLOCK) is True

    def test_mutation_row_06_bool_rejected_as_timestamp(self):
        now = time.time()
        assert safe_cache.is_valid_cached_at(True, now) is False
        assert safe_cache.is_valid_cached_at(False, now) is False

    def test_mutation_row_07_kev_floor_recheck_after_refresh(self, tmp_path, monkeypatch):
        # Simulate refresh claiming ok while writing a truncated cache, and a
        # last-resort fallback available if the post-refresh floor recheck runs.
        kev_path = tmp_path / vuln_feed.KEV_CACHE_FILENAME
        poisoned = {"_cached_at": time.time(), "cve_ids": ["CVE-2026-10000"] * 5}
        stale_good = _valid_kev_payload(cached_at=time.time() - 72 * 3600, count=120)

        def _fake_update(cache_dir=None):
            _write_private_json(kev_path, poisoned)
            return True, "ok"

        real_load = vuln_feed._load_cache
        calls = []

        def _spy_load(path, max_age_hours):
            calls.append(max_age_hours)
            if max_age_hours is None:
                return stale_good
            return real_load(path, max_age_hours)

        monkeypatch.setattr(vuln_feed, "update_kev_cache", _fake_update)
        monkeypatch.setattr(vuln_feed, "_load_cache", _spy_load)

        res = vuln_feed.get_kev_cves(cache_dir=str(tmp_path), offline=False)
        assert None in calls
        assert len(res) == 120

    def test_mutation_row_08_non_dict_vuln_skipped(self, monkeypatch):
        monkeypatch.setattr(
            vuln_feed,
            "query_osv",
            lambda *a, **k: [
                "not-a-dict",
                {"id": "GHSA-1", "aliases": [], "summary": "ok", "severity": None, "fixed_in": []},
            ],
        )
        res = vuln_feed.check_package_vulnerabilities("npm", "lodash", "4.17.20")
        assert len(res) == 1
        assert res[0]["id"] == "GHSA-1"

    def test_mutation_row_09_alias_type_guards(self, monkeypatch):
        monkeypatch.setattr(
            vuln_feed,
            "query_osv",
            lambda *a, **k: [
                {"id": "GHSA-1", "aliases": 123, "summary": "ok", "severity": None, "fixed_in": []},
                {
                    "id": "GHSA-2",
                    "aliases": [456, "CVE-2026-10000"],
                    "summary": "ok",
                    "severity": None,
                    "fixed_in": [],
                },
            ],
        )
        res = vuln_feed.check_package_vulnerabilities(
            "npm", "lodash", "4.17.20", kev_set={"CVE-2026-10000"}
        )
        assert len(res) == 2
        assert res[0]["in_kev"] is False
        assert res[1]["in_kev"] is True

    def test_mutation_row_10_osv_eviction_sort_key_validity(self, tmp_path, monkeypatch):
        vuln_feed._OSV_DEGRADED.clear()
        now = time.time()
        cache = {
            f"npm::pkg{i}::1.0.0": {"_cached_at": now - i, "vulns": []}
            for i in range(5001)
        }
        cache["npm::poisoned::1.0.0"] = {"_cached_at": "not-a-timestamp", "vulns": []}
        _write_private_json(tmp_path / vuln_feed.OSV_CACHE_FILENAME, cache)
        monkeypatch.setattr(vuln_feed, "_https_fetch", lambda *a, **k: b'{"vulns": []}')

        res = vuln_feed.query_osv("npm", "freshpkg", "1.0.0", cache_dir=str(tmp_path), offline=False)
        assert res == []
        saved = json.loads((tmp_path / vuln_feed.OSV_CACHE_FILENAME).read_text(encoding="utf-8"))
        assert len(saved) == 4000

    def test_mutation_row_11_recursion_error_on_kev_fetch(self, monkeypatch):
        monkeypatch.setattr(vuln_feed, "_https_fetch", lambda *a, **k: b"{}")

        def _boom(*_a, **_kw):
            raise RecursionError("deep")

        monkeypatch.setattr(vuln_feed.json, "loads", _boom)
        assert vuln_feed.fetch_kev() is None

    def test_mutation_row_12_lexists_in_pair_signature_state(self, tmp_path):
        cache_path = tmp_path / "iocs.json"
        sig_path = tmp_path / "iocs.json.sig"
        _write_private_json(cache_path, {"_cached_at": time.time(), "c2_ips": []})
        try:
            os.symlink(str(tmp_path / "does-not-exist.sig"), str(sig_path))
        except OSError:
            pytest.skip("symlinks unavailable in this environment")
        # Dangling symlink at .sig must be treated as invalid signature (False), not missing (None).
        assert ioc_manager._pair_signature_state(str(cache_path), str(sig_path)) is False

    def test_mutation_row_13_size_cap_on_shipped_versions_file(self, tmp_path, monkeypatch):
        p = tmp_path / "compromised_versions.json"
        p.write_text(
            json.dumps({
                "schema_version": "1.0",
                "campaigns": {"c1": {"packages": {"evil": ["1.0.0"]}, "pad": "x" * 200}},
            }),
            encoding="utf-8",
        )
        # Verify the file loads normally under the default cap, then fails under a small cap.
        vmap, _all_bad, raw = ioc_manager._load_compromised_versions_file(str(p))
        assert raw is not None and "evil" in vmap
        monkeypatch.setattr(ioc_manager, "_IOC_CACHE_MAX_BYTES", 100)
        assert ioc_manager._load_compromised_versions_file(str(p)) == ({}, set(), None)

    def test_mutation_row_14_signature_size_cap_in_verify_published_feed(self, tmp_path, monkeypatch):
        for name in ioc_manager._PUBLISHED_FEED_FILES:
            (tmp_path / name).write_text("{}", encoding="utf-8")
            (tmp_path / (name + ".sig")).write_bytes(b"A" * 256)
        monkeypatch.setattr(ioc_manager, "_SIG_MAX_BYTES", 128)
        ok, results = ioc_manager.verify_published_feed(str(tmp_path))
        assert ok is False
        assert any("unreadable or oversized signature" in reason for _n, _ok, reason in results)

    def test_mutation_row_15_show_timestamp_validity(self, tmp_path, monkeypatch, capsys):
        kev_path = tmp_path / vuln_feed.KEV_CACHE_FILENAME
        _write_private_json(kev_path, {"_cached_at": True, "count": 150, "cve_ids": []})
        monkeypatch.setattr(
            sys, "argv", ["vuln_feed.py", "--show", "--cache-dir", str(tmp_path)]
        )
        with pytest.raises(SystemExit) as exc:
            vuln_feed.main()
        assert exc.value.code == 0
        out = capsys.readouterr().out
        assert "KEV cache: unreadable" in out
