"""Regression tests for package release safety (pkg103d: Findings 1-6 + release_regen.sh)."""

import importlib.util
import json
import os
import shutil
import signal
import subprocess
import sys
from pathlib import Path

import pytest


REPO_ROOT = Path(__file__).resolve().parents[3]
SCRIPTS_DIR = REPO_ROOT / "skills" / "repo-forensics" / "scripts"


def _run_pg(cmd, cwd, env=None, timeout=30):
    """Run a subprocess in its own process group and kill the group on timeout."""
    kwargs = {
        "cwd": str(cwd),
        "env": env,
        "stdout": subprocess.PIPE,
        "stderr": subprocess.PIPE,
        "text": True,
    }
    if os.name != "nt":
        kwargs["start_new_session"] = True
    proc = subprocess.Popen(cmd, **kwargs)
    try:
        stdout, stderr = proc.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        if os.name != "nt":
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
        else:
            proc.kill()
        proc.communicate()
        raise
    return subprocess.CompletedProcess(cmd, proc.returncode, stdout, stderr)


def _git_env(base_home):
    env = {
        k: v for k, v in os.environ.items()
        if not k.startswith("GIT_")
    }
    env.update({
        "HOME": str(base_home),
        "XDG_CACHE_HOME": str(base_home / "cache"),
        "XDG_CONFIG_HOME": str(base_home / "config"),
        "PYTHONDONTWRITEBYTECODE": "1",
        "GIT_AUTHOR_NAME": "Test",
        "GIT_AUTHOR_EMAIL": "test@example.com",
        "GIT_COMMITTER_NAME": "Test",
        "GIT_COMMITTER_EMAIL": "test@example.com",
    })
    return env


def _load_ed25519_signer():
    spec = importlib.util.spec_from_file_location(
        "_rf_test_ed25519", REPO_ROOT / "scripts" / "_ed25519_sign.py"
    )
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _make_disposable_key(tmp_path):
    """Create a disposable Ed25519 keypair for release tests."""
    signer = _load_ed25519_signer()
    seed = bytes(range(1, 33))
    _priv, pub = signer.keypair(seed)
    key_file = tmp_path / "disposable-signing-seed"
    key_file.write_text(seed.hex() + "\n", encoding="utf-8")
    return key_file, pub.hex()


def _build_release_fixture_repo(
    tmp_path,
    catalog_text=None,
    pub_hex=None,
    extra_files=None,
    init_sync=True,
):
    """Build a self-contained git repo with real verify_install, signer, sync, and release_regen."""
    repo = tmp_path / "repo"
    repo.mkdir()
    fake_home = tmp_path / "home"
    (fake_home / "cache").mkdir(parents=True)
    (fake_home / "config").mkdir(parents=True)
    env = _git_env(fake_home)

    # Copy real repo scripts needed for generation, signing, sync, and release_regen.
    (repo / "scripts").mkdir()
    for name in ("sync_codex_marketplace_plugin.sh", "sign_release_manifest.py", "_ed25519_sign.py"):
        shutil.copy2(REPO_ROOT / "scripts" / name, repo / "scripts" / name)
    release_regen = REPO_ROOT / "scripts" / "release_regen.sh"
    if release_regen.is_file():
        shutil.copy2(release_regen, repo / "scripts" / "release_regen.sh")

    # Copy minimal skill runtime scripts required by verify_install.py --verify and --verify-signature.
    skill_scripts = repo / "skills" / "repo-forensics" / "scripts"
    skill_scripts.mkdir(parents=True)
    # Every private helper module comes along: forensics_core imports new ones
    # as features land, and a hand-kept list silently goes stale.
    names = {"verify_install.py", "forensics_core.py", "refresh_controller.py"}
    names.update(p.name for p in SCRIPTS_DIR.glob("_*.py"))
    for name in sorted(names):
        src = SCRIPTS_DIR / name
        if src.is_file():
            shutil.copy2(src, skill_scripts / name)

    if pub_hex is not None:
        # Patch pinned public key in the fixture repo only.
        sign_path = repo / "scripts" / "sign_release_manifest.py"
        sign_text = sign_path.read_text(encoding="utf-8")
        old_key = "c86f717c5f3293da397435cde3d8ab49cddba2165eddbd47c6fb62aad3e9526a"
        assert old_key in sign_text
        sign_path.write_text(sign_text.replace(old_key, pub_hex), encoding="utf-8")

        rc_path = skill_scripts / "refresh_controller.py"
        rc_text = rc_path.read_text(encoding="utf-8")
        assert old_key in rc_text
        rc_path.write_text(rc_text.replace(old_key, pub_hex), encoding="utf-8")

    if catalog_text is None:
        catalog_text = json.dumps(
            {
                "name": "alexgreensh-repo-forensics",
                "metadata": {"description": "Original description", "version": "1.0.0"},
                "plugins": [
                    {
                        "name": "repo-forensics",
                        "description": "Original plugin description",
                        "source": "./plugins/repo-forensics",
                    }
                ],
            },
            indent=2,
        ) + "\n"

    files = {
        ".codex-plugin/plugin.json": '{"name":"repo-forensics","version":"1.0.0"}\n',
        ".claude-plugin/plugin.json": '{"name":"repo-forensics","version":"1.0.0"}\n',
        ".claude-plugin/marketplace.json": catalog_text,
        ".cursor-plugin/plugin.json": '{"name":"repo-forensics","version":"1.0.0"}\n',
        ".kimi-plugin/plugin.json": '{"name":"repo-forensics","version":"1.0.0"}\n',
        ".agents/plugins/marketplace.json": '{"name":"repo-forensics","plugins":[{"name":"repo-forensics","source":{"path":"./plugins/repo-forensics"}}]}\n',
        "hooks/hooks.json": '{"hooks":{}}\n',
        "hooks/first-run-nudge.sh": "#!/usr/bin/env bash\nexit 0\n",
        "hooks/cursor/run_pre_scan.sh": "#!/usr/bin/env bash\nexit 0\n",
        "hooks/cursor/run_auto_scan.sh": "#!/usr/bin/env bash\nexit 0\n",
        "hooks/cursor/run_session_scan.sh": "#!/usr/bin/env bash\nexit 0\n",
        "skills/repo-forensics/SKILL.md": "# repo-forensics\n",
        "skills/repo-forensics/scripts/run_forensics.sh": "#!/usr/bin/env bash\nexit 0\n",
        "skills/forensify/SKILL.md": "# forensify\n",
        "skills/forensify/docs/guide.md": "# Forensify Guide\n",
    }
    if extra_files:
        files.update(extra_files)

    for rel, content in files.items():
        path = repo / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")

    os.symlink("skills/repo-forensics", repo / "skill")

    _run_pg(["git", "init", "-q"], cwd=repo, env=env)
    _run_pg(["git", "add", "-A"], cwd=repo, env=env)
    res = _run_pg(["git", "commit", "-q", "-m", "initial"], cwd=repo, env=env)
    assert res.returncode == 0, res.stderr

    if init_sync:
        res = _run_pg(
            ["bash", str(repo / "scripts" / "sync_codex_marketplace_plugin.sh")],
            cwd=repo,
            env=env,
        )
        assert res.returncode == 0, res.stderr
        _run_pg(["git", "add", "-A"], cwd=repo, env=env)
        res = _run_pg(["git", "commit", "-q", "-m", "initial mirror"], cwd=repo, env=env)
        assert res.returncode == 0, res.stderr

    return repo, env


@pytest.mark.skipif(os.name == "nt", reason="sync script requires bash")
def test_finding1_catalog_edit_verifies_in_both_trees_after_correct_order(tmp_path):
    """Finding 1: after editing .claude-plugin/marketplace.json with an existing mirror,
    generate -> sign -> commit -> sync must verify VERIFIED in BOTH trees."""
    key_file, pub_hex = _make_disposable_key(tmp_path)
    repo, env = _build_release_fixture_repo(tmp_path, pub_hex=pub_hex, init_sync=True)

    # Edit catalog description (mirror still has the OLD catalog).
    cat_path = repo / ".claude-plugin" / "marketplace.json"
    cat = json.loads(cat_path.read_text(encoding="utf-8"))
    cat["metadata"]["description"] = "Updated description for release"
    cat_path.write_text(json.dumps(cat, indent=2) + "\n", encoding="utf-8")
    _run_pg(["git", "add", ".claude-plugin/marketplace.json"], cwd=repo, env=env)
    _run_pg(["git", "commit", "-q", "-m", "edit catalog"], cwd=repo, env=env)

    # Standard release order: generate -> sign -> commit -> sync -> commit.
    r = _run_pg(
        [sys.executable, str(repo / "skills/repo-forensics/scripts/verify_install.py"), "--generate"],
        cwd=repo, env=env,
    )
    assert r.returncode == 0, r.stderr
    r = _run_pg(
        [sys.executable, str(repo / "scripts/sign_release_manifest.py"), "--key-file", str(key_file)],
        cwd=repo, env=env,
    )
    assert r.returncode == 0, r.stderr
    _run_pg(["git", "add", "skills/repo-forensics/checksums.json", "skills/repo-forensics/checksums.json.sig"], cwd=repo, env=env)
    _run_pg(["git", "commit", "-q", "-m", "regen checksums"], cwd=repo, env=env)

    r = _run_pg(["bash", str(repo / "scripts/sync_codex_marketplace_plugin.sh")], cwd=repo, env=env)
    assert r.returncode == 0, r.stderr
    _run_pg(["git", "add", "-A", "plugins/repo-forensics"], cwd=repo, env=env)
    _run_pg(["git", "commit", "-q", "-m", "sync mirror"], cwd=repo, env=env)

    # Both source and package trees must report VERIFIED and pass signature check.
    for tree in (
        repo / "skills/repo-forensics/scripts/verify_install.py",
        repo / "plugins/repo-forensics/skills/repo-forensics/scripts/verify_install.py",
    ):
        rv = _run_pg([sys.executable, str(tree), "--verify"], cwd=repo, env=env)
        assert rv.returncode == 0, f"{tree} verify failed:\n{rv.stdout}\n{rv.stderr}"
        assert "[+] VERIFIED:" in rv.stdout, f"Expected VERIFIED, got:\n{rv.stdout}"
        rs = _run_pg([sys.executable, str(tree), "--verify-signature"], cwd=repo, env=env)
        assert rs.returncode == 0, f"{tree} sig failed:\n{rs.stdout}\n{rs.stderr}"


@pytest.mark.skipif(os.name == "nt", reason="sync script requires bash")
def test_finding2_and_3_mirror_check_detects_omitted_extra_and_stale_files(tmp_path):
    """Findings 2+3: sync --check compares committed package against fresh rebuild
    including untracked/omitted paths and fails on any difference without mutating disk."""
    repo, env = _build_release_fixture_repo(tmp_path, init_sync=True)

    # Baseline clean mirror passes --check.
    r_ok = _run_pg(
        ["bash", str(repo / "scripts/sync_codex_marketplace_plugin.sh"), "--check"],
        cwd=repo, env=env,
    )
    assert r_ok.returncode == 0, f"Clean mirror should pass --check:\n{r_ok.stdout}\n{r_ok.stderr}"

    # Case A (Finding 3): omit a Forensify guide from the committed package.
    omitted = repo / "plugins/repo-forensics/skills/forensify/docs/guide.md"
    omitted.unlink()
    _run_pg(["git", "add", "-A", "plugins/repo-forensics"], cwd=repo, env=env)
    _run_pg(["git", "commit", "-q", "-m", "omit guide from mirror"], cwd=repo, env=env)

    r_missing = _run_pg(
        ["bash", str(repo / "scripts/sync_codex_marketplace_plugin.sh"), "--check"],
        cwd=repo, env=env,
    )
    assert r_missing.returncode != 0, "Mirror check must fail when committed package omits a file"
    assert not omitted.exists(), "--check must not mutate plugins/repo-forensics"

    # Restore mirror cleanly.
    _run_pg(["bash", str(repo / "scripts/sync_codex_marketplace_plugin.sh")], cwd=repo, env=env)
    _run_pg(["git", "add", "-A", "plugins/repo-forensics"], cwd=repo, env=env)
    _run_pg(["git", "commit", "-q", "-m", "restore mirror"], cwd=repo, env=env)

    # Case B: untracked extra file in plugins/repo-forensics must fail --check.
    extra = repo / "plugins/repo-forensics/skills/forensify/docs/untracked.md"
    extra.write_text("sneaky\n", encoding="utf-8")
    r_extra = _run_pg(
        ["bash", str(repo / "scripts/sync_codex_marketplace_plugin.sh"), "--check"],
        cwd=repo, env=env,
    )
    assert r_extra.returncode != 0, "Mirror check must fail on untracked extra file in mirror"
    extra.unlink()

    # Case C (Finding 2): stale file content in committed mirror must fail --check.
    (repo / "skills/forensify/docs/guide.md").write_text("# Updated Guide\n", encoding="utf-8")
    _run_pg(["git", "add", "skills/forensify/docs/guide.md"], cwd=repo, env=env)
    _run_pg(["git", "commit", "-q", "-m", "update source guide without sync"], cwd=repo, env=env)
    r_stale = _run_pg(
        ["bash", str(repo / "scripts/sync_codex_marketplace_plugin.sh"), "--check"],
        cwd=repo, env=env,
    )
    assert r_stale.returncode != 0, "Mirror check must fail when committed mirror is stale"


@pytest.mark.skipif(os.name == "nt", reason="sync script requires bash")
def test_finding4_compact_json_catalog_rewrites_source_and_validates_destination(tmp_path):
    """Finding 4: compact JSON (no space after colon) must have its parsed JSON source
    rewritten to './', verify cleanly in both trees, and fail if destination does not exist."""
    compact_catalog = '{"plugins":[{"name":"repo-forensics","source":"./plugins/repo-forensics"}]}\n'
    repo, env = _build_release_fixture_repo(tmp_path, catalog_text=compact_catalog, init_sync=False)

    r = _run_pg(
        [sys.executable, str(repo / "skills/repo-forensics/scripts/verify_install.py"), "--generate"],
        cwd=repo, env=env,
    )
    assert r.returncode == 0, r.stderr
    _run_pg(["git", "add", "skills/repo-forensics/checksums.json"], cwd=repo, env=env)
    _run_pg(["git", "commit", "-q", "-m", "gen checksums"], cwd=repo, env=env)

    r = _run_pg(["bash", str(repo / "scripts/sync_codex_marketplace_plugin.sh")], cwd=repo, env=env)
    assert r.returncode == 0, r.stderr

    pkg_cat = json.loads(
        (repo / "plugins/repo-forensics/.claude-plugin/marketplace.json").read_text(encoding="utf-8")
    )
    assert pkg_cat["plugins"][0]["source"] == "./", f"Compact JSON source was not rewritten: {pkg_cat}"

    for tree in (
        repo / "skills/repo-forensics/scripts/verify_install.py",
        repo / "plugins/repo-forensics/skills/repo-forensics/scripts/verify_install.py",
    ):
        rv = _run_pg([sys.executable, str(tree), "--verify"], cwd=repo, env=env)
        assert rv.returncode == 0, f"{tree} verify failed:\n{rv.stdout}\n{rv.stderr}"
        assert "[+] VERIFIED:" in rv.stdout, rv.stdout

    # Broken destination must cause sync to fail.
    broken_catalog = '{"plugins":[{"name":"repo-forensics","source":"./does-not-exist"}]}\n'
    (repo / ".claude-plugin/marketplace.json").write_text(broken_catalog, encoding="utf-8")
    _run_pg(["git", "add", ".claude-plugin/marketplace.json"], cwd=repo, env=env)
    _run_pg(["git", "commit", "-q", "-m", "broken catalog"], cwd=repo, env=env)

    r_bad = _run_pg(["bash", str(repo / "scripts/sync_codex_marketplace_plugin.sh")], cwd=repo, env=env)
    assert r_bad.returncode != 0, "Sync must fail when catalog source destination does not exist inside package"


@pytest.mark.skipif(os.name == "nt", reason="sync script requires bash")
def test_finding5_non_ascii_filenames_covered_with_nul_delimited_git(tmp_path):
    """Finding 5: non-ASCII filenames in sibling skills and main skill must be hashed
    even with git core.quotepath=true, and both trees must report VERIFIED."""
    extra = {
        "skills/forensify/docs/guía-español.md": "# Guía\n",
        "skills/repo-forensics/docs/café.md": "# Café\n",
    }
    repo, env = _build_release_fixture_repo(tmp_path, extra_files=extra, init_sync=False)
    _run_pg(["git", "config", "core.quotepath", "true"], cwd=repo, env=env)

    r = _run_pg(
        [sys.executable, str(repo / "skills/repo-forensics/scripts/verify_install.py"), "--generate"],
        cwd=repo, env=env,
    )
    assert r.returncode == 0, r.stderr

    data = json.loads((repo / "skills/repo-forensics/checksums.json").read_text(encoding="utf-8"))
    assert "skills/forensify/docs/guía-español.md" in data.get("repo_sibling_skills", {}), (
        f"Non-ASCII sibling file missing from checksums.json: {list(data.get('repo_sibling_skills', {}))}"
    )
    assert "docs/café.md" in data.get("files", {}), (
        f"Non-ASCII skill file missing from checksums.json: {list(data.get('files', {}))}"
    )

    _run_pg(["git", "add", "skills/repo-forensics/checksums.json"], cwd=repo, env=env)
    _run_pg(["git", "commit", "-q", "-m", "checksums with non-ascii"], cwd=repo, env=env)
    r = _run_pg(["bash", str(repo / "scripts/sync_codex_marketplace_plugin.sh")], cwd=repo, env=env)
    assert r.returncode == 0, r.stderr

    for tree in (
        repo / "skills/repo-forensics/scripts/verify_install.py",
        repo / "plugins/repo-forensics/skills/repo-forensics/scripts/verify_install.py",
    ):
        rv = _run_pg([sys.executable, str(tree), "--verify"], cwd=repo, env=env)
        assert rv.returncode == 0, f"{tree} verify failed:\n{rv.stdout}\n{rv.stderr}"
        assert "[+] VERIFIED:" in rv.stdout, f"Expected VERIFIED (not PARTIAL), got:\n{rv.stdout}"


def test_finding6_generation_requires_canonical_git_skill_symlink_when_materialized_as_file(tmp_path):
    """Finding 6: when Git records 'skill' as mode 120000 symlink but the checkout
    materialized it as a plain file, --generate must still record repo_symlinks['skill']
    so source verification catches the non-symlink checkout."""
    repo, env = _build_release_fixture_repo(tmp_path, init_sync=False)

    # Materialize the Git-recorded symlink as a plain text file (like core.symlinks=false).
    skill_link = repo / "skill"
    assert skill_link.is_symlink()
    skill_link.unlink()
    skill_link.write_text("skills/repo-forensics", encoding="utf-8")
    assert not skill_link.is_symlink() and skill_link.is_file()

    r = _run_pg(
        [sys.executable, str(repo / "skills/repo-forensics/scripts/verify_install.py"), "--generate"],
        cwd=repo, env=env,
    )
    assert r.returncode == 0, r.stderr

    data = json.loads((repo / "skills/repo-forensics/checksums.json").read_text(encoding="utf-8"))
    assert data.get("repo_symlinks", {}).get("skill") == "skills/repo-forensics", (
        f"Canonical git symlink was dropped from checksums.json: {data.get('repo_symlinks')}"
    )

    # Verification on the materialized plain-file checkout must FAIL.
    rv_bad = _run_pg(
        [sys.executable, str(repo / "skills/repo-forensics/scripts/verify_install.py"), "--verify"],
        cwd=repo, env=env,
    )
    assert rv_bad.returncode != 0, f"Plain-file skill checkout must fail verify:\n{rv_bad.stdout}"

    # Restoring the real symlink makes verification PASS.
    skill_link.unlink()
    os.symlink("skills/repo-forensics", skill_link)
    rv_ok = _run_pg(
        [sys.executable, str(repo / "skills/repo-forensics/scripts/verify_install.py"), "--verify"],
        cwd=repo, env=env,
    )
    assert rv_ok.returncode == 0, rv_ok.stdout
    assert "[+] VERIFIED:" in rv_ok.stdout


@pytest.mark.skipif(os.name == "nt", reason="release_regen.sh requires bash")
def test_release_regen_script_green_on_clean_run_and_red_on_dirty_or_stale_mirror(tmp_path):
    """scripts/release_regen.sh must refuse dirty trees, go GREEN on a correct run,
    and go RED on a stale mirror."""
    key_file, pub_hex = _make_disposable_key(tmp_path)
    repo, env = _build_release_fixture_repo(tmp_path, pub_hex=pub_hex, init_sync=True)
    regen_script = repo / "scripts" / "release_regen.sh"
    assert regen_script.is_file(), "scripts/release_regen.sh must exist"

    # Place disposable key at default HOME/.config/repo-forensics/release-signing-seed
    # to test default signing key path resolution without copying/printing seeds.
    default_key = Path(env["HOME"]) / ".config" / "repo-forensics" / "release-signing-seed"
    default_key.parent.mkdir(parents=True, exist_ok=True)
    default_key.write_text(key_file.read_text(encoding="utf-8"), encoding="utf-8")
    env["PYTHON"] = sys.executable

    # 1. Dirty tree must be refused.
    dirty = repo / "untracked-dirty.txt"
    dirty.write_text("dirty\n", encoding="utf-8")
    r_dirty = _run_pg(["bash", str(regen_script)], cwd=repo, env=env)
    assert r_dirty.returncode != 0, "release_regen.sh must refuse a dirty tree"
    dirty.unlink()

    # 2. Stale mirror before regen must go RED in --verify-only mode.
    r_stale = _run_pg(["bash", str(regen_script), "--verify-only"], cwd=repo, env=env)
    assert r_stale.returncode != 0, "release_regen.sh --verify-only must go RED on stale/unsigned mirror"

    # 3. Edit catalog, commit, then run release_regen.sh -> must go GREEN.
    cat_path = repo / ".claude-plugin" / "marketplace.json"
    cat = json.loads(cat_path.read_text(encoding="utf-8"))
    cat["metadata"]["description"] = "Release regen test description"
    cat_path.write_text(json.dumps(cat, indent=2) + "\n", encoding="utf-8")
    _run_pg(["git", "add", ".claude-plugin/marketplace.json"], cwd=repo, env=env)
    _run_pg(["git", "commit", "-q", "-m", "bump catalog description"], cwd=repo, env=env)

    r_green = _run_pg(["bash", str(regen_script)], cwd=repo, env=env, timeout=60)
    assert r_green.returncode == 0, f"release_regen.sh should succeed:\nSTDOUT:\n{r_green.stdout}\nSTDERR:\n{r_green.stderr}"
    # Seed material must never appear in stdout or stderr.
    seed_hex = default_key.read_text(encoding="utf-8").strip()
    assert seed_hex not in r_green.stdout
    assert seed_hex not in r_green.stderr

    # Verify byte-equal checksums.json and checksums.json.sig in both trees.
    src_cs = (repo / "skills/repo-forensics/checksums.json").read_bytes()
    pkg_cs = (repo / "plugins/repo-forensics/skills/repo-forensics/checksums.json").read_bytes()
    src_sig = (repo / "skills/repo-forensics/checksums.json.sig").read_bytes()
    pkg_sig = (repo / "plugins/repo-forensics/skills/repo-forensics/checksums.json.sig").read_bytes()
    assert src_cs == pkg_cs
    assert src_sig == pkg_sig

    # --verify-only must now be GREEN.
    r_verify = _run_pg(["bash", str(regen_script), "--verify-only"], cwd=repo, env=env)
    assert r_verify.returncode == 0, f"--verify-only should pass:\n{r_verify.stdout}\n{r_verify.stderr}"

    # 4. Mutate a source file and commit WITHOUT syncing mirror -> --verify-only must go RED.
    (repo / "skills/forensify/docs/guide.md").write_text("# Drifted\n", encoding="utf-8")
    _run_pg(["git", "add", "skills/forensify/docs/guide.md"], cwd=repo, env=env)
    _run_pg(["git", "commit", "-q", "-m", "drift source"], cwd=repo, env=env)
    r_red = _run_pg(["bash", str(regen_script), "--verify-only"], cwd=repo, env=env)
    assert r_red.returncode != 0, "release_regen.sh --verify-only must go RED on stale mirror"
