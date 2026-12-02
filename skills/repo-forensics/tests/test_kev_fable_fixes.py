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


class _ModuleOs(type(os)):
    """Per-test stand-in for safe_cache.os that falls through to the real os.

    Patching safe_cache.os.<name> directly patches the process-wide os module,
    so a fake fstat raising KeyboardInterrupt also hit pytest's own capture and
    aborted the whole run. Patches now land on this proxy only.
    """

    def __getattr__(self, name):
        return getattr(os, name)


@pytest.fixture(autouse=True)
def _isolate_safe_cache_os(monkeypatch):
    monkeypatch.setattr(safe_cache, "os", _ModuleOs("os"))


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
            safe_cache._WARNED_REFUSALS.clear()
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


class TestKev2FableFixes:
    """Tests for kev2-fable.md findings A-H."""

    def test_a_online_rejected_osv_entry_requeries_and_heals(self, tmp_path, monkeypatch, capsys):
        osv_path = tmp_path / vuln_feed.OSV_CACHE_FILENAME
        key = vuln_feed._osv_cache_key("npm", "lodash", "4.17.20")
        valid_vuln = {"id": "GHSA-1", "aliases": [], "summary": "ok", "severity": None, "fixed_in": []}
        bad_cases = [
            {"_cached_at": time.time(), "vulns": [valid_vuln, 5]},
            {"_cached_at": time.time() + 600, "vulns": [valid_vuln]},
            ["not-a-dict"],
        ]

        for bad_entry in bad_cases:
            vuln_feed._OSV_DEGRADED.clear()
            safe_cache._WARNED_REFUSALS.clear()
            _write_private_json(osv_path, {key: bad_entry})
            fetches = []

            def _fake_fetch(_url, _max_bytes, body=None, **_kw):
                fetches.append(body)
                pkg = body["package"]["name"]
                return json.dumps({
                    "vulns": [{"id": f"GHSA-{pkg}", "aliases": [], "summary": "real"}]
                }).encode("utf-8")

            monkeypatch.setattr(vuln_feed, "_https_fetch", _fake_fetch)
            capsys.readouterr()
            lodash_res = vuln_feed.query_osv("npm", "lodash", "4.17.20", cache_dir=str(tmp_path), offline=False)
            express_res = vuln_feed.query_osv("npm", "express", "4.18.0", cache_dir=str(tmp_path), offline=False)
            err_lines = [ln for ln in capsys.readouterr().err.splitlines() if ln.strip()]

            assert len(lodash_res) == 1 and lodash_res[0]["id"] == "GHSA-lodash"
            assert len(express_res) == 1 and express_res[0]["id"] == "GHSA-express"
            assert len(fetches) == 2
            assert len(err_lines) == 1
            assert vuln_feed._osv_is_degraded("npm") is False
            healed = json.loads(osv_path.read_text(encoding="utf-8"))
            assert healed[key]["vulns"][0]["id"] == "GHSA-lodash"
        vuln_feed._OSV_DEGRADED.clear()

    def test_b_symlinked_cache_dir_works_final_symlink_refused(self, tmp_path):
        real_dir = tmp_path / "real_cache"
        real_dir.mkdir()
        now = time.time()
        _write_private_json(real_dir / vuln_feed.KEV_CACHE_FILENAME, _valid_kev_payload(cached_at=now))
        osv_key = vuln_feed._osv_cache_key("npm", "lodash", "4.17.20")
        _write_private_json(
            real_dir / vuln_feed.OSV_CACHE_FILENAME,
            {osv_key: {"_cached_at": now, "vulns": [{"id": "GHSA-1", "aliases": [], "summary": "x", "severity": None, "fixed_in": []}]}},
        )
        _write_private_json(
            real_dir / ioc_manager.CACHE_FILENAME,
            {"_cached_at": now, "c2_ips": ["198.51.100.42"], "malicious_domains": []},
        )

        link_dir = tmp_path / "link_cache"
        try:
            os.symlink(str(real_dir), str(link_dir))
        except OSError:
            pytest.skip("symlinks unavailable in this environment")

        assert len(vuln_feed.get_kev_cves(cache_dir=str(link_dir), offline=True)) == 150
        osv_res = vuln_feed.query_osv("npm", "lodash", "4.17.20", cache_dir=str(link_dir), offline=True)
        assert len(osv_res) == 1 and osv_res[0]["id"] == "GHSA-1"
        iocs = ioc_manager.get_iocs(cache_dir=str(link_dir))
        assert iocs["_ioc_degraded"] is False
        assert "198.51.100.42" in iocs["c2_ips"]

        # Final-component symlink is still refused.
        target = tmp_path / "real_kev.json"
        _write_private_json(target, _valid_kev_payload(cached_at=now))
        final_dir = tmp_path / "final_link_dir"
        final_dir.mkdir()
        os.symlink(str(target), str(final_dir / vuln_feed.KEV_CACHE_FILENAME))
        assert vuln_feed.get_kev_cves(cache_dir=str(final_dir), offline=True) == set()

    def test_c_clock_step_last_resort_with_future_mtime(self, tmp_path):
        kev_path = tmp_path / vuln_feed.KEV_CACHE_FILENAME
        future = time.time() + 600
        _write_private_json(kev_path, _valid_kev_payload(cached_at=future, count=150))
        os.utime(str(kev_path), (future, future))
        assert len(vuln_feed.get_kev_cves(cache_dir=str(tmp_path), offline=True)) == 150
        assert vuln_feed.cache_freshness(str(kev_path), 24)["status"] == "RECHECK_REQUIRED"

    def test_d_offline_expired_osv_entry_warns_once_per_ecosystem_and_reports_stale(
        self, tmp_path, monkeypatch, capsys
    ):
        now = time.time()
        old = now - 30 * 86400
        _write_private_json(tmp_path / vuln_feed.KEV_CACHE_FILENAME, _valid_kev_payload(cached_at=now))
        osv_path = tmp_path / vuln_feed.OSV_CACHE_FILENAME
        v = {"id": "GHSA-1", "aliases": [], "summary": "old", "severity": None, "fixed_in": []}
        _write_private_json(
            osv_path,
            {
                vuln_feed._osv_cache_key("npm", "lodash", "4.17.20"): {"_cached_at": old, "vulns": [v]},
                vuln_feed._osv_cache_key("npm", "minimist", "1.2.5"): {"_cached_at": old, "vulns": [v]},
                vuln_feed._osv_cache_key("PyPI", "requests", "2.25.0"): {"_cached_at": old, "vulns": [v]},
                vuln_feed._osv_cache_key("npm", "express", "4.18.0"): {"_cached_at": now, "vulns": []},
            },
        )
        monkeypatch.setattr(vuln_feed, "_cache_dir", lambda cache_dir=None: str(tmp_path))
        capsys.readouterr()

        assert vuln_feed.query_osv("npm", "lodash", "4.17.20", cache_dir=str(tmp_path), offline=True) == []
        assert vuln_feed.query_osv("npm", "minimist", "1.2.5", cache_dir=str(tmp_path), offline=True) == []
        err_npm = [ln for ln in capsys.readouterr().err.splitlines() if ln.strip()]
        assert len(err_npm) == 1

        assert vuln_feed.query_osv("PyPI", "requests", "2.25.0", cache_dir=str(tmp_path), offline=True) == []
        err_pypi = [ln for ln in capsys.readouterr().err.splitlines() if ln.strip()]
        assert len(err_pypi) == 1

        assert vuln_feed.cache_freshness(str(osv_path), 24)["status"] == "STALE"
        assert scan_dependencies._vuln_cache_freshness_status() == "STALE"

    @pytest.mark.skipif(not hasattr(os, "geteuid"), reason="POSIX mode check")
    def test_e_refusal_warns_once_per_path_per_process(self, tmp_path, capsys):
        osv_path = tmp_path / vuln_feed.OSV_CACHE_FILENAME
        osv_path.write_text("{}", encoding="utf-8")
        os.chmod(str(osv_path), 0o664)
        capsys.readouterr()
        for i in range(40):
            assert vuln_feed.query_osv("npm", f"pkg{i}", "1.0.0", cache_dir=str(tmp_path), offline=True) == []
        err_lines = [ln for ln in capsys.readouterr().err.splitlines() if ln.strip()]
        assert len(err_lines) == 1

    @pytest.mark.skipif(not hasattr(os, "geteuid"), reason="POSIX owner/mode check")
    def test_f_root_accepts_dir_owner_when_private_refuses_writable_dir(self, tmp_path, monkeypatch):
        if os.geteuid() == 0:
            pytest.skip("test simulates root reading a non-root user's cache")
        cache_dir = tmp_path / "user_cache"
        cache_dir.mkdir()
        os.chmod(str(cache_dir), 0o700)
        _write_private_json(cache_dir / vuln_feed.KEV_CACHE_FILENAME, _valid_kev_payload())
        monkeypatch.setattr(os, "geteuid", lambda: 0)

        assert len(vuln_feed.get_kev_cves(cache_dir=str(cache_dir), offline=True)) == 150

        os.chmod(str(cache_dir), 0o775)
        assert vuln_feed.get_kev_cves(cache_dir=str(cache_dir), offline=True) == set()

        os.chmod(str(cache_dir), 0o777)
        assert vuln_feed.get_kev_cves(cache_dir=str(cache_dir), offline=True) == set()

        os.chmod(str(cache_dir), 0o700)

    @pytest.mark.skipif(not hasattr(os, "geteuid"), reason="POSIX dir permissions")
    def test_g_unwritable_cache_dir_returns_false_without_crashing(self, tmp_path, monkeypatch):
        if os.geteuid() == 0:
            pytest.skip("root bypasses 0555 directory permissions")
        cache_dir = tmp_path / "ro_cache"
        cache_dir.mkdir()
        old = time.time() - 72 * 3600
        _write_private_json(cache_dir / vuln_feed.KEV_CACHE_FILENAME, _valid_kev_payload(cached_at=old))
        fake_feed = {
            "catalogVersion": "2026.12.02",
            "dateReleased": "2026-12-02",
            "vulnerabilities": [{"cveID": f"CVE-2026-{20000 + i:05d}"} for i in range(150)],
        }
        monkeypatch.setattr(vuln_feed, "fetch_kev", lambda: fake_feed)
        os.chmod(str(cache_dir), 0o555)
        try:
            ok, msg = vuln_feed.update_kev_cache(cache_dir=str(cache_dir))
            assert ok is False
            assert "write failed" in msg.lower()
            # get_kev_cves falls back cleanly to stale cache instead of raising PermissionError.
            assert len(vuln_feed.get_kev_cves(cache_dir=str(cache_dir), offline=False)) == 150
        finally:
            os.chmod(str(cache_dir), 0o700)

    @pytest.mark.skipif(not hasattr(os, "geteuid"), reason="POSIX mode check")
    def test_h1_group_writable_0660_refused(self, tmp_path):
        p = tmp_path / "group_writable.json"
        p.write_text("{}", encoding="utf-8")
        os.chmod(str(p), 0o660)
        assert safe_cache.read_regular_file_bytes(str(p), 1024) is None

    def test_h2_last_resort_rejects_beyond_3600s_future_and_negative(self, tmp_path):
        kev_path = tmp_path / vuln_feed.KEV_CACHE_FILENAME
        _write_private_json(kev_path, _valid_kev_payload(cached_at=time.time() + 3601, count=150))
        assert vuln_feed.get_kev_cves(cache_dir=str(tmp_path), offline=True) == set()
        _write_private_json(kev_path, _valid_kev_payload(cached_at=-1, count=150))
        assert vuln_feed.get_kev_cves(cache_dir=str(tmp_path), offline=True) == set()

    def test_h3_osv_non_dict_entry_rejected_offline(self, tmp_path, capsys):
        vuln_feed._OSV_DEGRADED.clear()
        osv_path = tmp_path / vuln_feed.OSV_CACHE_FILENAME
        key = vuln_feed._osv_cache_key("npm", "lodash", "4.17.20")
        _write_private_json(osv_path, {key: ["not-a-dict"]})
        capsys.readouterr()
        assert vuln_feed.query_osv("npm", "lodash", "4.17.20", cache_dir=str(tmp_path), offline=True) == []
        err_lines = [ln for ln in capsys.readouterr().err.splitlines() if ln.strip()]
        assert len(err_lines) == 1
        assert vuln_feed._osv_is_degraded("npm") is True
        vuln_feed._OSV_DEGRADED.clear()

    def test_h4_suggest_severity_non_dict_severity(self):
        assert vuln_feed._suggest_severity({"severity": ["CVSS_V3"]}, in_kev=False) == "medium"
        assert vuln_feed._suggest_severity({"severity": "HIGH"}, in_kev=False) == "medium"

    def test_h5_osv_recursion_error_handled(self, tmp_path, monkeypatch):
        vuln_feed._OSV_DEGRADED.clear()
        monkeypatch.setattr(vuln_feed, "_https_fetch", lambda *a, **k: b"{}")

        def _boom(*_a, **_kw):
            raise RecursionError("deep")

        monkeypatch.setattr(vuln_feed.json, "loads", _boom)
        assert vuln_feed.query_osv("npm", "lodash", "4.17.20", cache_dir=str(tmp_path), offline=False) == []
        assert vuln_feed._osv_is_degraded("npm") is True
        vuln_feed._OSV_DEGRADED.clear()

    def test_h6_post_open_fstat_non_regular_refused(self, tmp_path, monkeypatch):
        f = tmp_path / "regular.json"
        _write_private_json(f, {"ok": 1})
        real_st = os.lstat(str(f))

        class _FifoStat:
            st_mode = stat.S_IFIFO | 0o600
            st_ino = real_st.st_ino
            st_dev = real_st.st_dev
            st_uid = real_st.st_uid
            st_mtime = real_st.st_mtime
            st_size = real_st.st_size

        monkeypatch.setattr(safe_cache.os, "fstat", lambda _fd: _FifoStat())
        assert safe_cache.read_regular_file_bytes(str(f), 1024) is None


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
            return True, "ok", None

        real_load = vuln_feed._load_cache
        calls = []

        def _spy_load(path, max_age_hours):
            calls.append(max_age_hours)
            if max_age_hours is None:
                return stale_good
            return real_load(path, max_age_hours)

        monkeypatch.setattr(vuln_feed, "_update_kev_cache", _fake_update)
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


def _build_gate_root(tmp_path):
    """Copy gate files into tmp_path with freshly hashed checksums.json."""
    import hashlib
    import shutil

    repo_root = os.path.normpath(os.path.join(_SCRIPTS_DIR, "..", "..", ".."))
    root = tmp_path / "plugin-root"
    skill_dst = root / "skills" / "repo-forensics"
    skill_src = os.path.join(repo_root, "skills", "repo-forensics")
    shutil.copytree(os.path.join(skill_src, "scripts"), skill_dst / "scripts")
    shutil.copytree(os.path.join(skill_src, "data"), skill_dst / "data")
    shutil.copytree(os.path.join(repo_root, "hooks"), root / "hooks")

    files = {}
    for base, rel_prefix in (
        (skill_dst / "scripts", "scripts"),
        (skill_dst / "data", "data"),
    ):
        for name in sorted(os.listdir(str(base))):
            full = os.path.join(str(base), name)
            if os.path.isfile(full):
                files[f"{rel_prefix}/{name}"] = hashlib.sha256(
                    open(full, "rb").read()
                ).hexdigest()
    launcher = root / "hooks" / "python-launcher.sh"
    if launcher.is_file():
        files["hooks/python-launcher.sh"] = hashlib.sha256(
            launcher.read_bytes()
        ).hexdigest()
    checksums = skill_dst / "checksums.json"
    checksums.write_text(json.dumps({"files": files}), encoding="utf-8")
    return root, skill_dst, checksums


def _walk_local_imports(scripts_dir, entry_modules):
    """Transitively walk sibling script imports starting from entry_modules."""
    import ast

    available = {
        f[:-3]: os.path.join(scripts_dir, f)
        for f in os.listdir(scripts_dir)
        if f.endswith(".py")
    }
    seen = set()
    stack = list(entry_modules)
    while stack:
        mod = stack.pop()
        if mod in seen or mod not in available:
            continue
        seen.add(mod)
        tree = ast.parse(open(available[mod], encoding="utf-8").read(), available[mod])
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    top = alias.name.split(".")[0]
                    if top in available and top not in seen:
                        stack.append(top)
            elif isinstance(node, ast.ImportFrom) and node.module:
                top = node.module.split(".")[0]
                if top in available and top not in seen:
                    stack.append(top)
    return sorted(seen)


class TestKev3FableFixes:
    """Regression tests for kev3-fable.md findings 1-6."""

    def test_f1_overwrite_safe_cache_denied_as_tamper(self, tmp_path):
        import cursor_pre_scan

        root, skill_dst, checksums = _build_gate_root(tmp_path)
        assert cursor_pre_scan._critical_file_tampered(
            str(root), str(skill_dst), str(checksums)
        ) == ""
        (skill_dst / "scripts" / "safe_cache.py").write_text(
            "raise RuntimeError('tampered')\n", encoding="utf-8"
        )
        assert cursor_pre_scan._critical_file_tampered(
            str(root), str(skill_dst), str(checksums)
        ) == "scripts/safe_cache.py"

    def test_f1_deleted_safe_cache_denied_as_tamper(self, tmp_path):
        import cursor_pre_scan

        root, skill_dst, checksums = _build_gate_root(tmp_path)
        (skill_dst / "scripts" / "safe_cache.py").unlink()
        assert cursor_pre_scan._critical_file_tampered(
            str(root), str(skill_dst), str(checksums)
        ) == "scripts/safe_cache.py"

    def test_f1_missing_launcher_still_not_tamper(self, tmp_path):
        import cursor_pre_scan

        root, skill_dst, checksums = _build_gate_root(tmp_path)
        (root / "hooks" / "python-launcher.sh").unlink()
        assert cursor_pre_scan._critical_file_tampered(
            str(root), str(skill_dst), str(checksums)
        ) == ""

    @pytest.mark.skipif(sys.platform == "win32", reason="bash hook check")
    def test_f1_bash_wrapper_catches_overwrite_and_delete_of_safe_cache(self, tmp_path):
        import subprocess

        root, skill_dst, _checksums = _build_gate_root(tmp_path)
        payload = json.dumps({
            "hook_event_name": "beforeShellExecution",
            "command": "git status",
            "cwd": "",
            "workspace_roots": [],
        })
        env = {
            "PATH": os.environ.get("PATH", ""),
            "HOME": str(tmp_path),
            "CLAUDE_PLUGIN_ROOT": str(root),
        }
        wrapper = str(root / "hooks" / "cursor" / "run_pre_scan.sh")

        # Overwrite safe_cache.py -> DENY as tamper.
        sc = skill_dst / "scripts" / "safe_cache.py"
        sc.write_text("raise RuntimeError('tampered')\n", encoding="utf-8")
        p1 = subprocess.run(
            ["bash", wrapper], input=payload, capture_output=True, text=True,
            env=env, timeout=30, check=False,
        )
        assert p1.returncode == 2
        assert "scripts/safe_cache.py" in p1.stderr

        # Delete safe_cache.py -> DENY as tamper.
        sc.unlink()
        p2 = subprocess.run(
            ["bash", wrapper], input=payload, capture_output=True, text=True,
            env=env, timeout=30, check=False,
        )
        assert p2.returncode == 2
        assert "scripts/safe_cache.py" in p2.stderr

    def test_f1_all_transitive_gate_imports_listed_in_trust_lists(self, tmp_path):
        import re

        repo_root = os.path.normpath(os.path.join(_SCRIPTS_DIR, "..", "..", ".."))
        imported = _walk_local_imports(_SCRIPTS_DIR, ("pre_scan", "cursor_pre_scan"))
        required = {f"scripts/{m}.py" for m in imported if m != "cursor_pre_scan"}

        py_src = open(
            os.path.join(_SCRIPTS_DIR, "cursor_pre_scan.py"), encoding="utf-8"
        ).read()
        sh_src = open(
            os.path.join(repo_root, "hooks", "cursor", "run_pre_scan.sh"),
            encoding="utf-8",
        ).read()
        py_listed = set(re.findall(r'"(scripts/[A-Za-z0-9_]+\.py)"', py_src))
        sh_listed = set(re.findall(r'"(scripts/[A-Za-z0-9_]+\.py)\|', sh_src))

        assert required - py_listed == set(), f"missing in cursor_pre_scan.py: {required - py_listed}"
        assert required - sh_listed == set(), f"missing in run_pre_scan.sh: {required - sh_listed}"

        sys.path.insert(0, os.path.join(repo_root, "scripts"))
        import cursor_install

        manifest_scripts = {
            p.replace("skills/repo-forensics/", "")
            for p in cursor_install.MANIFEST_FILES
            if p.startswith("skills/repo-forensics/scripts/")
        }
        assert "scripts/safe_cache.py" in manifest_scripts

        # Negative check: a newly imported module not in trust lists is caught.
        fake_dir = tmp_path / "fake_scripts"
        fake_dir.mkdir()
        (fake_dir / "pre_scan.py").write_text("import new_unlisted_mod\n", encoding="utf-8")
        (fake_dir / "new_unlisted_mod.py").write_text("X = 1\n", encoding="utf-8")
        fake_req = {f"scripts/{m}.py" for m in _walk_local_imports(str(fake_dir), ("pre_scan",))}
        assert "scripts/new_unlisted_mod.py" in (fake_req - py_listed)

    @pytest.mark.skipif(not hasattr(os, "geteuid"), reason="POSIX dir permissions")
    def test_f2_unwritable_dir_no_cache_prints_and_returns_fetched_ids(
        self, tmp_path, monkeypatch, capsys
    ):
        if os.geteuid() == 0:
            pytest.skip("root bypasses 0555 directory permissions")
        cache_dir = tmp_path / "ro_empty"
        cache_dir.mkdir()
        fake_feed = {
            "catalogVersion": "2026.12.02",
            "dateReleased": "2026-12-02",
            "vulnerabilities": [{"cveID": f"CVE-2026-{30000 + i:05d}"} for i in range(150)],
        }
        monkeypatch.setattr(vuln_feed, "fetch_kev", lambda: fake_feed)
        os.chmod(str(cache_dir), 0o555)
        try:
            capsys.readouterr()
            ids = vuln_feed.get_kev_cves(cache_dir=str(cache_dir), offline=False)
            err = capsys.readouterr().err
            assert len(ids) == 150
            assert "write failed" in err.lower()
        finally:
            os.chmod(str(cache_dir), 0o700)

        # Also when cache_dir path is a regular file.
        file_as_dir = tmp_path / "not_a_dir"
        file_as_dir.write_text("x", encoding="utf-8")
        capsys.readouterr()
        ids2 = vuln_feed.get_kev_cves(cache_dir=str(file_as_dir), offline=False)
        err2 = capsys.readouterr().err
        assert len(ids2) == 150
        assert "write failed" in err2.lower()

    @pytest.mark.skipif(not hasattr(os, "geteuid"), reason="POSIX euid check")
    def test_f3_root_skips_write_in_foreign_owned_dir(self, tmp_path, monkeypatch):
        if os.geteuid() == 0:
            pytest.skip("test simulates root writing to a non-root directory")
        cache_dir = tmp_path / "user_owned"
        cache_dir.mkdir()
        os.chmod(str(cache_dir), 0o700)
        old = time.time() - 72 * 3600
        kev_path = cache_dir / vuln_feed.KEV_CACHE_FILENAME
        _write_private_json(kev_path, _valid_kev_payload(cached_at=old, count=150))
        before_kev = kev_path.read_bytes()

        fake_feed = {
            "catalogVersion": "2026.12.02",
            "dateReleased": "2026-12-02",
            "vulnerabilities": [{"cveID": f"CVE-2026-{40000 + i:05d}"} for i in range(150)],
        }
        monkeypatch.setattr(vuln_feed, "fetch_kev", lambda: fake_feed)
        monkeypatch.setattr(
            vuln_feed,
            "_https_fetch",
            lambda *a, **k: json.dumps({"vulns": [{"id": "GHSA-ROOT-1"}]}).encode("utf-8"),
        )
        monkeypatch.setattr(os, "geteuid", lambda: 0)

        ids = vuln_feed.get_kev_cves(cache_dir=str(cache_dir), offline=False)
        assert len(ids) == 150
        assert "CVE-2026-40000" in ids
        assert kev_path.read_bytes() == before_kev

        vulns = vuln_feed.query_osv("npm", "lodash", "4.17.20", cache_dir=str(cache_dir), offline=False)
        assert len(vulns) == 1 and vulns[0]["id"] == "GHSA-ROOT-1"
        assert not (cache_dir / vuln_feed.OSV_CACHE_FILENAME).exists()

        # Non-existent subdir inside user-owned dir is also not created.
        nested = cache_dir / "nested_new"
        assert len(vuln_feed.get_kev_cves(cache_dir=str(nested), offline=False)) == 150
        assert not nested.exists()

    @pytest.mark.skipif(not hasattr(os, "geteuid"), reason="POSIX dir permissions")
    def test_f4_osv_repeated_reject_and_write_fail_warn_once(
        self, tmp_path, monkeypatch, capsys
    ):
        if os.geteuid() == 0:
            pytest.skip("root bypasses 0555 directory permissions")
        vuln_feed._OSV_DEGRADED.clear()
        osv_path = tmp_path / vuln_feed.OSV_CACHE_FILENAME
        future = time.time() + 99999
        bad_cache = {}
        for i in range(10):
            bad_cache[vuln_feed._osv_cache_key("npm", f"p{i}", "1.0.0")] = {
                "_cached_at": future, "vulns": [],
            }
            bad_cache[vuln_feed._osv_cache_key("PyPI", f"q{i}", "1.0.0")] = {
                "_cached_at": future, "vulns": [],
            }
        _write_private_json(osv_path, bad_cache)
        capsys.readouterr()
        for i in range(10):
            vuln_feed.query_osv("npm", f"p{i}", "1.0.0", cache_dir=str(tmp_path), offline=True)
            vuln_feed.query_osv("PyPI", f"q{i}", "1.0.0", cache_dir=str(tmp_path), offline=True)
        err_lines = [ln for ln in capsys.readouterr().err.splitlines() if ln.strip()]
        assert len(err_lines) == 2

        ro_dir = tmp_path / "ro_osv"
        ro_dir.mkdir()
        monkeypatch.setattr(vuln_feed, "_https_fetch", lambda *a, **k: b'{"vulns": []}')
        vuln_feed._OSV_DEGRADED.clear()
        os.chmod(str(ro_dir), 0o555)
        try:
            capsys.readouterr()
            for i in range(10):
                vuln_feed.query_osv("npm", f"w{i}", "1.0.0", cache_dir=str(ro_dir), offline=False)
            write_err = [ln for ln in capsys.readouterr().err.splitlines() if ln.strip()]
            assert len(write_err) == 1
        finally:
            os.chmod(str(ro_dir), 0o700)
            vuln_feed._OSV_DEGRADED.clear()

    @pytest.mark.skipif(not hasattr(os, "geteuid"), reason="POSIX uid check")
    def test_f5_root_refuses_third_user_file_in_private_dir(self, tmp_path, monkeypatch):
        class _DirStat:
            st_mode = stat.S_IFDIR | 0o700
            st_uid = 1000

        monkeypatch.setattr(safe_cache.os, "stat", lambda _p: _DirStat())
        target = str(tmp_path / "kev.json")
        assert safe_cache._owner_allowed(target, 1000, 0) is True
        assert safe_cache._owner_allowed(target, 2000, 0) is False

    def test_f6_final_component_symlink_warns_once(self, tmp_path, capsys):
        real_file = tmp_path / "real_kev.json"
        _write_private_json(real_file, _valid_kev_payload())
        link_dir = tmp_path / "sym_dir"
        link_dir.mkdir()
        link_path = link_dir / vuln_feed.KEV_CACHE_FILENAME
        try:
            os.symlink(str(real_file), str(link_path))
        except OSError:
            pytest.skip("symlinks unavailable in this environment")
        capsys.readouterr()
        for _ in range(3):
            assert vuln_feed.get_kev_cves(cache_dir=str(link_dir), offline=True) == set()
        err_lines = [ln for ln in capsys.readouterr().err.splitlines() if ln.strip()]
        assert len(err_lines) == 1
        assert "symlink" in err_lines[0].lower()
