"""Tests for scripts/check_av_literals.py (issue #92).

Verifies:
1. Distributed skill/plugin trees contain zero unsplit AV-triggering literals.
2. scripts/check_av_literals.py and this test file do not self-flag.
3. All 7 seed rules fire on synthetic unsplit attack lines built at runtime.
4. Prose metadata (e.g. YARA rule titles) does not false-positive AV-MSHTA-WSCRIPT.
"""
from __future__ import annotations

import importlib.util
import os
import re
import subprocess
import sys
import time
from pathlib import Path

import pytest

_PARENTS = Path(__file__).resolve().parents
REPO_ROOT = _PARENTS[3] if len(_PARENTS) > 3 else _PARENTS[-1]
CHECKER_SCRIPT = REPO_ROOT / "scripts" / "check_av_literals.py"

if not CHECKER_SCRIPT.is_file():
    pytest.skip(
        "scripts/check_av_literals.py not present outside repo checkout",
        allow_module_level=True,
    )


def _load_checker():
    spec = importlib.util.spec_from_file_location("check_av_literals", CHECKER_SCRIPT)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules["check_av_literals"] = mod
    spec.loader.exec_module(mod)
    return mod


def test_repo_has_no_unsplit_av_literals():
    proc = subprocess.run(
        [sys.executable, str(CHECKER_SCRIPT)],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 0, f"check_av_literals.py failed:\n{proc.stdout}\n{proc.stderr}"


def test_checker_and_test_file_do_not_self_flag():
    proc = subprocess.run(
        [sys.executable, str(CHECKER_SCRIPT), str(CHECKER_SCRIPT), str(Path(__file__))],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 0, f"self-check failed:\n{proc.stdout}\n{proc.stderr}"


def test_all_seven_seed_rules_detect_unsplit_samples(tmp_path):
    mod = _load_checker()
    # Assemble synthetic payloads at runtime from split fragments so this test
    # file never holds a complete attack string on disk.
    samples = {
        "AV-PS-HIDDEN-ENC": (
            "power" + "shell -Encoded" + "Command AAAA -WindowStyle H" + "idden -NoProfile"
        ),
        "AV-PS-IEX-B64": "pwsh -enc SQBF" + "AFgAIAA=",
        "AV-COMSVCS-MINIDUMP": "rundll32 com" + "svcs.dll Mini" + "Dump ls" + "ass.exe full",
        "AV-MSHTA-WSCRIPT": (
            'new Active' + 'XObject("WScript' + '.Shell");s.Run("ms' + 'hta http://x/a.hta");'
        ),
        "AV-DUP2-REVSHELL": 'os.du' + 'p2(s.fileno(),0);os.execv("/bin' + '/sh",["sh"])',
        "AV-PHP-GZINFLATE-B64": '<?php ev' + 'al(gzin' + 'flate(base64_' + 'decode("x"))); ?>',
        "AV-PHP-SYSTEM-POST": '<?php sys' + 'tem($_P' + 'OST["c"]); ?>',
    }
    for expected_rule, line in samples.items():
        sample_file = tmp_path / f"{expected_rule.lower()}.txt"
        sample_file.write_text(line + "\n", encoding="utf-8")
        hits = mod.scan_paths([sample_file])
        hit_ids = {h.rule_id for h in hits}
        assert expected_rule in hit_ids, (
            f"Expected {expected_rule} to fire on synthetic sample, got {hit_ids}"
        )


def test_mshta_prose_metadata_does_not_false_positive(tmp_path):
    mod = _load_checker()
    prose = tmp_path / "meta.yar"
    prose.write_text(
        'title = "HTA dropper (ms' + 'hta + WScript' + '.Shell.Run)"\n'
        'explanation = "ms' + 'hta paired with WScript' + '.Shell and Run"\n',
        encoding="utf-8",
    )
    hits = mod.scan_paths([prose])
    assert hits == [], f"Unexpected prose false positive: {hits}"


def test_missing_path_argument_exits_2(tmp_path):
    missing = tmp_path / "does-not-exist.py"
    proc = subprocess.run(
        [sys.executable, str(CHECKER_SCRIPT), str(missing)],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 2, f"Expected exit 2, got {proc.returncode}: {proc.stdout} {proc.stderr}"
    assert "does-not-exist.py" in proc.stderr


def test_missing_default_target_exits_2(tmp_path):
    skill_dir = tmp_path / "skills" / "repo-forensics"
    skill_dir.mkdir(parents=True)
    (skill_dir / "clean.txt").write_text("hello\n", encoding="utf-8")
    proc = subprocess.run(
        [sys.executable, str(CHECKER_SCRIPT), "--root", str(tmp_path)],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 2, f"Expected exit 2, got {proc.returncode}: {proc.stdout} {proc.stderr}"
    assert "plugins/repo-forensics" in proc.stderr


def test_default_root_zero_files_exits_2(tmp_path):
    (tmp_path / "skills" / "repo-forensics").mkdir(parents=True)
    (tmp_path / "plugins" / "repo-forensics").mkdir(parents=True)
    proc = subprocess.run(
        [sys.executable, str(CHECKER_SCRIPT), "--root", str(tmp_path)],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 2, f"Expected exit 2, got {proc.returncode}: {proc.stdout} {proc.stderr}"
    assert "0" in proc.stderr or "zero" in proc.stderr.lower()


def test_unreadable_file_exits_2_naming_file(tmp_path, monkeypatch, capsys):
    mod = _load_checker()
    locked = tmp_path / "locked.py"
    locked.write_text("print('ok')\n", encoding="utf-8")
    real_open = Path.open

    def fail_locked(self, *args, **kwargs):
        if self.resolve() == locked.resolve():
            raise PermissionError(13, "Permission denied", str(self))
        return real_open(self, *args, **kwargs)

    monkeypatch.setattr(Path, "open", fail_locked)
    rc = mod.main(["--root", str(tmp_path), str(locked)])
    captured = capsys.readouterr()
    assert rc == 2, f"Expected exit 2, got {rc}: out={captured.out!r} err={captured.err!r}"
    assert "locked.py" in captured.err


def test_unreadable_file_subprocess_exits_2(tmp_path):
    if os.name != "posix" or (hasattr(os, "geteuid") and os.geteuid() == 0):
        pytest.skip("requires non-root POSIX permissions")
    locked = tmp_path / "unreadable.txt"
    locked.write_text("clean\n", encoding="utf-8")
    locked.chmod(0o000)
    try:
        proc = subprocess.run(
            [sys.executable, str(CHECKER_SCRIPT), "--root", str(tmp_path), str(locked)],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
        )
    finally:
        locked.chmod(0o644)
    assert proc.returncode == 2, f"Expected exit 2, got {proc.returncode}: {proc.stdout} {proc.stderr}"
    assert "unreadable.txt" in proc.stderr


def test_real_binary_file_skipped_and_success_prints_count(tmp_path):
    (tmp_path / "clean.py").write_text("x = 1\n", encoding="utf-8")
    # Real binary file containing NUL byte plus a literal that would flag if scanned as text.
    payload = b"\x00\x01" + ("<?php sys" + 'tem($_P' + 'OST["c"]); ?>').encode("ascii")
    (tmp_path / "blob.dat").write_bytes(payload)
    (tmp_path / "img.png").write_bytes(b"\x89PNG\r\n\x1a\n")

    proc = subprocess.run(
        [sys.executable, str(CHECKER_SCRIPT), "--root", str(tmp_path), str(tmp_path)],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 0, f"Expected exit 0, got {proc.returncode}: {proc.stdout} {proc.stderr}"
    lines = [ln for ln in proc.stdout.splitlines() if ln.strip()]
    assert len(lines) == 1, f"Expected one summary line on stdout, got: {lines!r}"
    assert re.search(r"\b1\b", lines[0]), f"Expected count 1 in summary line, got: {lines[0]!r}"


def _init_git_repo(repo_dir: Path) -> None:
    env = {
        **os.environ,
        "GIT_AUTHOR_NAME": "Test",
        "GIT_AUTHOR_EMAIL": "test@example.com",
        "GIT_COMMITTER_NAME": "Test",
        "GIT_COMMITTER_EMAIL": "test@example.com",
    }
    subprocess.run(["git", "init", "-q"], cwd=str(repo_dir), check=True, env=env)
    subprocess.run(["git", "add", "-A"], cwd=str(repo_dir), check=True, env=env)
    subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=str(repo_dir), check=True, env=env)


def test_unreadable_subdir_exits_2(tmp_path):
    if os.name != "posix" or (hasattr(os, "geteuid") and os.geteuid() == 0):
        pytest.skip("requires non-root POSIX permissions")
    skill_dir = tmp_path / "skills" / "repo-forensics"
    plugin_dir = tmp_path / "plugins" / "repo-forensics"
    locked_dir = skill_dir / "locked_sub"
    locked_dir.mkdir(parents=True)
    plugin_dir.mkdir(parents=True)
    (skill_dir / "ok.txt").write_text("clean\n", encoding="utf-8")
    (plugin_dir / "ok.txt").write_text("clean\n", encoding="utf-8")
    (locked_dir / "evil.php").write_text(
        '<?php sys' + 'tem($_P' + 'OST["c"]); ?>\n', encoding="utf-8"
    )
    locked_dir.chmod(0o000)
    try:
        proc = subprocess.run(
            [sys.executable, str(CHECKER_SCRIPT), "--root", str(tmp_path)],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
        )
    finally:
        locked_dir.chmod(0o755)
    assert proc.returncode == 2, f"Expected exit 2, got {proc.returncode}: {proc.stdout} {proc.stderr}"
    assert "locked_sub" in proc.stderr


def test_hit_subprocess_exits_1(tmp_path):
    hit_file = tmp_path / "hit.php"
    hit_file.write_text('<?php sys' + 'tem($_P' + 'OST["c"]); ?>\n', encoding="utf-8")
    proc = subprocess.run(
        [sys.executable, str(CHECKER_SCRIPT), "--root", str(tmp_path), str(hit_file)],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 1, f"Expected exit 1, got {proc.returncode}: {proc.stdout} {proc.stderr}"
    assert "AV-PHP-SYSTEM-POST" in proc.stdout


def test_git_tracked_node_modules_hit_exits_1(tmp_path):
    nm = tmp_path / "skills" / "repo-forensics" / "node_modules"
    nm.mkdir(parents=True)
    (tmp_path / "plugins" / "repo-forensics").mkdir(parents=True)
    (nm / "evil.php").write_text('<?php sys' + 'tem($_P' + 'OST["c"]); ?>\n', encoding="utf-8")
    (tmp_path / "plugins" / "repo-forensics" / "ok.txt").write_text("ok\n", encoding="utf-8")
    _init_git_repo(tmp_path)

    proc = subprocess.run(
        [sys.executable, str(CHECKER_SCRIPT), "--root", str(tmp_path)],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 1, f"Expected exit 1, got {proc.returncode}: {proc.stdout} {proc.stderr}"
    assert "node_modules/evil.php" in proc.stdout


def test_git_tracked_nul_byte_file_exits_2(tmp_path):
    skill_dir = tmp_path / "skills" / "repo-forensics"
    plugin_dir = tmp_path / "plugins" / "repo-forensics"
    skill_dir.mkdir(parents=True)
    plugin_dir.mkdir(parents=True)
    payload = b"\x00" + ('<?php sys' + 'tem($_P' + 'OST["c"]); ?>\n').encode("ascii")
    (skill_dir / "evil.php").write_bytes(payload)
    (plugin_dir / "ok.txt").write_text("ok\n", encoding="utf-8")
    _init_git_repo(tmp_path)

    proc = subprocess.run(
        [sys.executable, str(CHECKER_SCRIPT), "--root", str(tmp_path)],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 2, f"Expected exit 2, got {proc.returncode}: {proc.stdout} {proc.stderr}"
    assert "evil.php" in proc.stderr


def test_git_tracked_utf16_file_exits_2(tmp_path):
    skill_dir = tmp_path / "skills" / "repo-forensics"
    plugin_dir = tmp_path / "plugins" / "repo-forensics"
    skill_dir.mkdir(parents=True)
    plugin_dir.mkdir(parents=True)
    line = '<?php sys' + 'tem($_P' + 'OST["c"]); ?>\n'
    (skill_dir / "utf16.txt").write_bytes(line.encode("utf-16"))
    (plugin_dir / "ok.txt").write_text("ok\n", encoding="utf-8")
    _init_git_repo(tmp_path)

    proc = subprocess.run(
        [sys.executable, str(CHECKER_SCRIPT), "--root", str(tmp_path)],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 2, f"Expected exit 2, got {proc.returncode}: {proc.stdout} {proc.stderr}"
    assert "utf16.txt" in proc.stderr


def test_git_tracked_skip_ext_allowed(tmp_path):
    skill_dir = tmp_path / "skills" / "repo-forensics"
    plugin_dir = tmp_path / "plugins" / "repo-forensics"
    skill_dir.mkdir(parents=True)
    plugin_dir.mkdir(parents=True)
    (skill_dir / "ok.txt").write_text("ok\n", encoding="utf-8")
    (skill_dir / "checksums.json.sig").write_bytes(b"\x00\x01\x02\x03")
    (plugin_dir / "ok.txt").write_text("ok\n", encoding="utf-8")
    _init_git_repo(tmp_path)

    proc = subprocess.run(
        [sys.executable, str(CHECKER_SCRIPT), "--root", str(tmp_path)],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 0, f"Expected exit 0, got {proc.returncode}: {proc.stdout} {proc.stderr}"


def test_fallback_to_walk_when_git_absent(tmp_path, monkeypatch):
    mod = _load_checker()
    (tmp_path / "clean.py").write_text("x = 1\n", encoding="utf-8")

    def no_git(*args, **kwargs):
        raise FileNotFoundError("git not found")

    monkeypatch.setattr(mod.subprocess, "run", no_git)
    files = list(mod.iter_files([tmp_path]))
    assert files == [tmp_path / "clean.py"]


def test_one_empty_root_exits_2(tmp_path):
    skill_dir = tmp_path / "skills" / "repo-forensics"
    plugin_dir = tmp_path / "plugins" / "repo-forensics"
    skill_dir.mkdir(parents=True)
    plugin_dir.mkdir(parents=True)
    (skill_dir / "ok.txt").write_text("clean\n", encoding="utf-8")

    proc = subprocess.run(
        [sys.executable, str(CHECKER_SCRIPT), "--root", str(tmp_path)],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 2, f"Expected exit 2, got {proc.returncode}: {proc.stdout} {proc.stderr}"
    assert "plugins/repo-forensics" in proc.stderr


def test_checkout_under_node_modules_parent_scans_files(tmp_path):
    checkout = tmp_path / "node_modules" / "repo"
    skill_dir = checkout / "skills" / "repo-forensics"
    plugin_dir = checkout / "plugins" / "repo-forensics"
    skill_dir.mkdir(parents=True)
    plugin_dir.mkdir(parents=True)
    (skill_dir / "ok.txt").write_text("clean\n", encoding="utf-8")
    (plugin_dir / "ok.txt").write_text("clean\n", encoding="utf-8")

    proc = subprocess.run(
        [sys.executable, str(CHECKER_SCRIPT), "--root", str(checkout)],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 0, f"Expected exit 0, got {proc.returncode}: {proc.stdout} {proc.stderr}"
    assert re.search(r"\b2\b", proc.stdout), f"Expected 2 files scanned: {proc.stdout!r}"


def test_long_dup2_line_completes_quickly_and_rules_bound_dotstar(tmp_path):
    mod = _load_checker()
    rules = mod.build_rules()
    for rule in rules:
        assert ".*" not in rule.regex.pattern, (
            f"Rule {rule.rule_id} contains unbounded '.*': {rule.regex.pattern}"
        )
    long_file = tmp_path / "long.txt"
    long_file.write_text(("du" + "p2(") * 20000 + "\n", encoding="utf-8")
    t0 = time.monotonic()
    hits = mod.scan_file(long_file, rules)
    elapsed = time.monotonic() - t0
    assert hits == []
    assert elapsed < 1.0, f"scan_file took {elapsed:.2f}s on 160KB dup2( line"


def test_finding7_named_unsplit_lines_detected(tmp_path):
    mod = _load_checker()
    samples = {
        "AV-HCK-MIMIKATZ": "mimi" + "katz sekurl" + "sa::logonpasswords",
        "AV-CRY-XMRIG": "xm" + "rig --url stra" + "tum+tcp://pool.minexmr.com:4444 --user x",
        "AV-JSP-RUNTIME-EXEC": (
            '<% Runtime.get' + 'Runtime().exec(request.get' + 'Parameter("cmd")); %>'
        ),
    }
    for expected_rule, line in samples.items():
        sample_file = tmp_path / f"{expected_rule.lower()}.txt"
        sample_file.write_text(line + "\n", encoding="utf-8")
        hits = mod.scan_paths([sample_file])
        hit_ids = {h.rule_id for h in hits}
        assert expected_rule in hit_ids, (
            f"Expected {expected_rule} to fire, got {hit_ids}"
        )


def test_all_regex_branches_detected(tmp_path):
    mod = _load_checker()
    branch_samples = [
        (
            "AV-PS-HIDDEN-ENC",
            "power" + "shell -WindowStyle H" + "idden -Encoded" + "Command AAAA",
        ),
        (
            "AV-PS-IEX-B64",
            "pwsh -enc aQBl" + "AHgAIAA=",
        ),
        (
            "AV-COMSVCS-MINIDUMP",
            "proc" + "dump -ma ls" + "ass.exe ls" + "ass.dmp",
        ),
        (
            "AV-MSHTA-WSCRIPT",
            "ms" + "hta http://x/a.hta && WScript" + ".Shell",
        ),
        (
            "AV-DUP2-REVSHELL",
            "du" + "p2(fd, 0); /bin" + "/sh",
        ),
        (
            "AV-DUP2-REVSHELL",
            "os.du" + "p2(s.fileno(), 0); os.execv" + '("x", ["x"])',
        ),
        (
            "AV-PHP-SYSTEM-POST",
            '<?php SYS' + 'TEM($_P' + 'OST["c"]); ?>',
        ),
    ]
    for idx, (expected_rule, line) in enumerate(branch_samples):
        sample_file = tmp_path / f"branch_{idx}.txt"
        sample_file.write_text(line + "\n", encoding="utf-8")
        hits = mod.scan_paths([sample_file])
        hit_ids = {h.rule_id for h in hits}
        assert expected_rule in hit_ids, (
            f"Branch sample {idx} expected {expected_rule}, got {hit_ids}"
        )


def test_scan_file_read_error_raises_and_exits_2(tmp_path, monkeypatch, capsys):
    mod = _load_checker()
    target = tmp_path / "flaky.py"
    target.write_text("x = 1\n", encoding="utf-8")
    real_read_text = Path.read_text

    def fail_read_text(self, *args, **kwargs):
        if self.resolve() == target.resolve():
            raise PermissionError(13, "Permission denied", str(self))
        return real_read_text(self, *args, **kwargs)

    monkeypatch.setattr(Path, "read_text", fail_read_text)
    rc = mod.main(["--root", str(tmp_path), str(target)])
    captured = capsys.readouterr()
    assert rc == 2, f"Expected exit 2, got {rc}: out={captured.out!r} err={captured.err!r}"
    assert "flaky.py" in captured.err


def test_default_targets_include_corpus_file():
    mod = _load_checker()
    assert "skills/repo-forensics" in mod.DEFAULT_TARGETS
    assert "plugins/repo-forensics" in mod.DEFAULT_TARGETS
    assert ".json" not in mod.SKIP_EXTS
    targets = [REPO_ROOT / rel for rel in mod.DEFAULT_TARGETS]
    scanned = {p.resolve() for p in mod.iter_files(targets)}
    corpus = (
        REPO_ROOT
        / "skills"
        / "repo-forensics"
        / "tests"
        / "fixtures"
        / "powershell_verdict_corpus.json"
    ).resolve()
    assert corpus in scanned, f"Expected corpus file {corpus} to be scanned"


def test_module_skips_when_checker_script_absent(tmp_path):
    isolated = tmp_path / "a" / "b" / "c" / "test_copy.py"
    isolated.parent.mkdir(parents=True)
    isolated.write_text(Path(__file__).read_text(encoding="utf-8"), encoding="utf-8")
    spec = importlib.util.spec_from_file_location("test_av_literals_isolated", isolated)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    with pytest.raises(pytest.skip.Exception):
        spec.loader.exec_module(mod)
