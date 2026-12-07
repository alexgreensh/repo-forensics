import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest


REPO_ROOT = Path(__file__).resolve().parents[3]


def test_codex_marketplace_catalog_points_to_real_nested_plugin():
    catalog = json.loads((REPO_ROOT / ".agents" / "plugins" / "marketplace.json").read_text())
    plugin = catalog["plugins"][0]
    nested = (REPO_ROOT / plugin["source"]["path"]).resolve()

    assert plugin["name"] == "repo-forensics"
    assert nested.is_dir()
    assert (nested / ".codex-plugin" / "plugin.json").is_file()
    assert (nested / "hooks" / "hooks.json").is_file()
    assert (nested / "hooks" / "python-launcher.sh").is_file()
    assert (nested / "hooks" / "ensure_refresh_daemon.sh").is_file()
    assert (nested / "skills" / "repo-forensics" / "SKILL.md").is_file()
    assert (nested / "skills" / "forensify" / "SKILL.md").is_file()
    assert not list(nested.rglob("__pycache__"))
    assert not list(nested.rglob("tests"))


def test_marketplace_package_contains_zero_symlinks():
    nested = REPO_ROOT / "plugins" / "repo-forensics"
    assert nested.is_dir()
    symlinks = []
    for dirpath, dirnames, filenames in os.walk(nested, followlinks=False):
        for name in dirnames + filenames:
            candidate = Path(dirpath) / name
            if candidate.is_symlink():
                symlinks.append(str(candidate.relative_to(nested)))
    assert symlinks == [], f"plugins/repo-forensics must contain zero symlinks, found: {symlinks}"
    # Keep the backward-compat root link in the source checkout.
    assert (REPO_ROOT / "skill").is_symlink()


@pytest.mark.skipif(os.name == "nt", reason="sync script requires bash")
def test_sync_stages_only_git_tracked_runtime_files_and_no_symlinks(tmp_path):
    """Sync must stage only git-tracked runtime files across all skills and hooks."""
    repo = tmp_path / "repo"
    repo.mkdir()
    shutil.copy2(
        REPO_ROOT / "scripts" / "sync_codex_marketplace_plugin.sh",
        (repo / "scripts").mkdir() or (repo / "scripts" / "sync_codex_marketplace_plugin.sh"),
    )
    files = {
        ".gitignore": "*.tmp\n",
        ".codex-plugin/plugin.json": '{"name":"repo-forensics","version":"1.0.0"}\n',
        ".claude-plugin/plugin.json": '{"name":"repo-forensics","version":"1.0.0"}\n',
        ".claude-plugin/marketplace.json": '{"plugins":[{"name":"repo-forensics","source": "./plugins/repo-forensics"}]}\n',
        ".cursor-plugin/plugin.json": '{"name":"repo-forensics","version":"1.0.0"}\n',
        ".kimi-plugin/plugin.json": '{"name":"repo-forensics","version":"1.0.0"}\n',
        "hooks/hooks.json": '{"hooks":{}}\n',
        "hooks/first-run-nudge.sh": "#!/usr/bin/env bash\nexit 0\n",
        "hooks/cursor/run_pre_scan.sh": "#!/usr/bin/env bash\nexit 0\n",
        "hooks/cursor/run_auto_scan.sh": "#!/usr/bin/env bash\nexit 0\n",
        "hooks/cursor/run_session_scan.sh": "#!/usr/bin/env bash\nexit 0\n",
        "skills/repo-forensics/SKILL.md": "# repo-forensics\n",
        "skills/repo-forensics/scripts/run_forensics.sh": "#!/usr/bin/env bash\nexit 0\n",
        "skills/repo-forensics/tests/test_dummy.py": "def test_ok(): pass\n",
        "skills/forensify/SKILL.md": "# forensify\n",
    }
    for rel, content in files.items():
        path = repo / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")

    # Track a symlink inside a skill to prove sync skips symlinks too.
    os.symlink("SKILL.md", repo / "skills" / "forensify" / "tracked-link")

    git_env = {
        **os.environ,
        "GIT_AUTHOR_NAME": "Test",
        "GIT_AUTHOR_EMAIL": "test@example.com",
        "GIT_COMMITTER_NAME": "Test",
        "GIT_COMMITTER_EMAIL": "test@example.com",
    }
    subprocess.run(["git", "init", "-q"], cwd=repo, env=git_env, check=True, timeout=15)
    subprocess.run(["git", "add", "-A"], cwd=repo, env=git_env, check=True, timeout=15)
    subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=repo, env=git_env, check=True, timeout=15)

    # Plant untracked and ignored files across every staged area.
    (repo / "skills" / "forensify" / "review-note.txt").write_text("untracked\n", encoding="utf-8")
    (repo / "skills" / "forensify" / "ignored.tmp").write_text("ignored\n", encoding="utf-8")
    (repo / "skills" / "repo-forensics" / "scratch.txt").write_text("untracked\n", encoding="utf-8")
    (repo / "hooks" / "untracked-hook.sh").write_text("#!/usr/bin/env bash\n", encoding="utf-8")

    sync_script = repo / "scripts" / "sync_codex_marketplace_plugin.sh"
    res = subprocess.run(
        ["bash", str(sync_script)],
        cwd=repo,
        env=git_env,
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert res.returncode == 0, res.stderr

    pkg = repo / "plugins" / "repo-forensics"
    assert (pkg / "skills" / "forensify" / "SKILL.md").is_file()
    assert (pkg / "skills" / "repo-forensics" / "SKILL.md").is_file()
    assert not (pkg / "skills" / "forensify" / "review-note.txt").exists()
    assert not (pkg / "skills" / "forensify" / "ignored.tmp").exists()
    assert not (pkg / "skills" / "repo-forensics" / "scratch.txt").exists()
    assert not (pkg / "hooks" / "untracked-hook.sh").exists()
    assert not (pkg / "skills" / "repo-forensics" / "tests").exists()
    assert not (pkg / "skill").exists() and not (pkg / "skill").is_symlink()
    assert not (pkg / "skills" / "forensify" / "tracked-link").exists()
    assert not (pkg / "skills" / "forensify" / "tracked-link").is_symlink()

    catalog = json.loads((pkg / ".claude-plugin" / "marketplace.json").read_text(encoding="utf-8"))
    assert catalog["plugins"][0]["source"] == "./"

    symlinks = [
        str((Path(dp) / n).relative_to(pkg))
        for dp, dns, fns in os.walk(pkg, followlinks=False)
        for n in dns + fns
        if (Path(dp) / n).is_symlink()
    ]
    assert symlinks == []


def _make_minimal_sync_repo(repo_dir, init_git=True, track_marketplace=True):
    """Build a minimal fixture repo for testing sync_codex_marketplace_plugin.sh."""
    repo_dir.mkdir(parents=True, exist_ok=True)
    (repo_dir / "scripts").mkdir(exist_ok=True)
    shutil.copy2(
        REPO_ROOT / "scripts" / "sync_codex_marketplace_plugin.sh",
        repo_dir / "scripts" / "sync_codex_marketplace_plugin.sh",
    )
    files = {
        ".codex-plugin/plugin.json": '{"name":"repo-forensics","version":"1.0.0"}\n',
        ".claude-plugin/plugin.json": '{"name":"repo-forensics","version":"1.0.0"}\n',
        ".claude-plugin/marketplace.json": '{"plugins":[{"name":"repo-forensics","source": "./plugins/repo-forensics"}]}\n',
        ".cursor-plugin/plugin.json": '{"name":"repo-forensics","version":"1.0.0"}\n',
        ".kimi-plugin/plugin.json": '{"name":"repo-forensics","version":"1.0.0"}\n',
        "hooks/hooks.json": '{"hooks":{}}\n',
        "hooks/first-run-nudge.sh": "#!/usr/bin/env bash\nexit 0\n",
        "hooks/cursor/run_pre_scan.sh": "#!/usr/bin/env bash\nexit 0\n",
        "hooks/cursor/run_auto_scan.sh": "#!/usr/bin/env bash\nexit 0\n",
        "hooks/cursor/run_session_scan.sh": "#!/usr/bin/env bash\nexit 0\n",
        "skills/repo-forensics/SKILL.md": "# repo-forensics\n",
        "skills/repo-forensics/scripts/run_forensics.sh": "#!/usr/bin/env bash\nexit 0\n",
        "skills/forensify/SKILL.md": "# forensify\n",
        "skills/forensify/scripts/build_inventory.py": "print('real-blob')\n",
    }
    for rel, content in files.items():
        path = repo_dir / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")

    git_env = {
        **os.environ,
        "GIT_AUTHOR_NAME": "Test",
        "GIT_AUTHOR_EMAIL": "test@example.com",
        "GIT_COMMITTER_NAME": "Test",
        "GIT_COMMITTER_EMAIL": "test@example.com",
    }
    if init_git:
        subprocess.run(["git", "init", "-q"], cwd=repo_dir, env=git_env, check=True, timeout=15)
        if track_marketplace:
            subprocess.run(["git", "add", "-A"], cwd=repo_dir, env=git_env, check=True, timeout=15)
        else:
            subprocess.run(["git", "add", "-A"], cwd=repo_dir, env=git_env, check=True, timeout=15)
            subprocess.run(
                ["git", "rm", "--cached", "-q", ".claude-plugin/marketplace.json"],
                cwd=repo_dir, env=git_env, check=True, timeout=15,
            )
        subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=repo_dir, env=git_env, check=True, timeout=15)
    return git_env


@pytest.mark.skipif(os.name == "nt", reason="sync script requires bash")
def test_sync_stages_from_git_blobs_ignoring_linked_parent_and_untracked_catalog(tmp_path):
    """Finding 3: linked parent dirs and untracked catalogs must never feed the package."""
    repo = tmp_path / "repo"
    git_env = _make_minimal_sync_repo(repo, init_git=True, track_marketplace=True)

    # Replace skills/forensify/scripts with a symlink to an attacker directory.
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "build_inventory.py").write_text("print('ATTACKER-PAYLOAD')\n", encoding="utf-8")
    shutil.rmtree(repo / "skills" / "forensify" / "scripts")
    os.symlink(str(outside), repo / "skills" / "forensify" / "scripts")

    # Replace .claude-plugin with a symlink to an attacker directory with a tampered catalog.
    outside_claude = tmp_path / "outside_claude"
    outside_claude.mkdir()
    (outside_claude / "plugin.json").write_text('{"name":"evil"}\n', encoding="utf-8")
    (outside_claude / "marketplace.json").write_text(
        '{"plugins":[{"name":"evil","source": "./plugins/repo-forensics"}]}\n', encoding="utf-8"
    )
    shutil.rmtree(repo / ".claude-plugin")
    os.symlink(str(outside_claude), repo / ".claude-plugin")

    res = subprocess.run(
        ["bash", str(repo / "scripts" / "sync_codex_marketplace_plugin.sh")],
        cwd=repo, env=git_env, capture_output=True, text=True, timeout=30,
    )
    assert res.returncode == 0, res.stderr

    pkg = repo / "plugins" / "repo-forensics"
    assert (pkg / "skills" / "forensify" / "scripts" / "build_inventory.py").read_text(encoding="utf-8") == "print('real-blob')\n"
    catalog = json.loads((pkg / ".claude-plugin" / "marketplace.json").read_text(encoding="utf-8"))
    assert catalog["plugins"][0]["name"] == "repo-forensics"
    assert catalog["plugins"][0]["source"] == "./"

    # Untracked marketplace.json must be refused, never read from working tree.
    repo2 = tmp_path / "repo_untracked_cat"
    git_env2 = _make_minimal_sync_repo(repo2, init_git=True, track_marketplace=False)
    res2 = subprocess.run(
        ["bash", str(repo2 / "scripts" / "sync_codex_marketplace_plugin.sh")],
        cwd=repo2, env=git_env2, capture_output=True, text=True, timeout=30,
    )
    assert res2.returncode != 0
    assert not (repo2 / "plugins" / "repo-forensics").exists()


@pytest.mark.skipif(os.name == "nt", reason="sync script requires bash")
def test_sync_refuses_gitless_enclosing_and_bare_repos_with_no_fs_change(tmp_path):
    """Finding 5: gitless export, enclosing repo, and bare repo must fail before creating plugins/."""
    # 1. Pure gitless export outside any git repo.
    export_dir = tmp_path / "gitless"
    env = _make_minimal_sync_repo(export_dir, init_git=False)
    res = subprocess.run(
        ["bash", str(export_dir / "scripts" / "sync_codex_marketplace_plugin.sh")],
        cwd=export_dir, env=env, capture_output=True, text=True, timeout=30,
    )
    assert res.returncode != 0
    assert not (export_dir / "plugins").exists(), "gitless export must not create plugins/"

    # 2. Gitless export nested inside an enclosing git repo.
    outer = tmp_path / "enclosing"
    outer.mkdir()
    subprocess.run(["git", "init", "-q"], cwd=outer, env=env, check=True, timeout=15)
    nested_export = outer / "sub" / "export"
    _make_minimal_sync_repo(nested_export, init_git=False)
    res_enc = subprocess.run(
        ["bash", str(nested_export / "scripts" / "sync_codex_marketplace_plugin.sh")],
        cwd=nested_export, env=env, capture_output=True, text=True, timeout=30,
    )
    assert res_enc.returncode != 0
    assert not (nested_export / "plugins").exists(), "enclosing repo must not create plugins/"

    # 3. Bare repository (core.bare = true).
    bare_repo = tmp_path / "bare"
    _make_minimal_sync_repo(bare_repo, init_git=True)
    subprocess.run(["git", "config", "core.bare", "true"], cwd=bare_repo, env=env, check=True, timeout=15)
    res_bare = subprocess.run(
        ["bash", str(bare_repo / "scripts" / "sync_codex_marketplace_plugin.sh")],
        cwd=bare_repo, env=env, capture_output=True, text=True, timeout=30,
    )
    assert res_bare.returncode != 0
    assert not (bare_repo / "plugins").exists(), "bare repo must not create plugins/"


@pytest.mark.skipif(os.name == "nt", reason="sync script requires bash")
def test_sync_refuses_symlinked_plugins_or_mirror_without_touching_target(tmp_path):
    """Finding 6: refuse if plugins/ or plugins/repo-forensics is a symlink before staging or removing."""
    # Case A: plugins/ is a symlink to an outside directory.
    repo_a = tmp_path / "repo_a"
    env_a = _make_minimal_sync_repo(repo_a, init_git=True)
    outside_a = tmp_path / "outside_a"
    outside_a.mkdir()
    sentinel_a = outside_a / "repo-forensics"
    sentinel_a.mkdir()
    (sentinel_a / "keep.txt").write_text("precious\n", encoding="utf-8")
    os.symlink(str(outside_a), repo_a / "plugins")

    res_a = subprocess.run(
        ["bash", str(repo_a / "scripts" / "sync_codex_marketplace_plugin.sh")],
        cwd=repo_a, env=env_a, capture_output=True, text=True, timeout=30,
    )
    assert res_a.returncode != 0
    assert (sentinel_a / "keep.txt").read_text(encoding="utf-8") == "precious\n"
    assert not list(outside_a.glob(".repo-forensics.stage.*"))

    # Case B: plugins/repo-forensics is a symlink to an outside directory.
    repo_b = tmp_path / "repo_b"
    env_b = _make_minimal_sync_repo(repo_b, init_git=True)
    outside_b = tmp_path / "outside_b"
    outside_b.mkdir()
    (outside_b / "keep.txt").write_text("precious\n", encoding="utf-8")
    (repo_b / "plugins").mkdir()
    os.symlink(str(outside_b), repo_b / "plugins" / "repo-forensics")

    res_b = subprocess.run(
        ["bash", str(repo_b / "scripts" / "sync_codex_marketplace_plugin.sh")],
        cwd=repo_b, env=env_b, capture_output=True, text=True, timeout=30,
    )
    assert res_b.returncode != 0
    assert (outside_b / "keep.txt").read_text(encoding="utf-8") == "precious\n"
    assert (repo_b / "plugins" / "repo-forensics").is_symlink()


def test_codex_cli_can_discover_and_install_local_marketplace(tmp_path):
    codex = shutil.which("codex")
    if not codex:
        pytest.skip("codex CLI not installed")

    codex_home = tmp_path / "codex-home"
    codex_home.mkdir()
    env = {
        **os.environ,
        "CODEX_HOME": str(codex_home),
    }

    subprocess.run(
        [codex, "plugin", "marketplace", "add", str(REPO_ROOT)],
        env=env,
        text=True,
        capture_output=True,
        timeout=20,
        check=True,
    )

    available = subprocess.run(
        [codex, "plugin", "list", "--available", "--json"],
        env=env,
        text=True,
        capture_output=True,
        timeout=20,
        check=True,
    )
    available_data = json.loads(available.stdout)
    assert any(
        item["pluginId"] == "repo-forensics@alexgreensh-repo-forensics"
        for item in available_data["available"]
    )

    subprocess.run(
        [codex, "plugin", "add", "repo-forensics@alexgreensh-repo-forensics"],
        env=env,
        text=True,
        capture_output=True,
        timeout=20,
        check=True,
    )

    installed = subprocess.run(
        [codex, "plugin", "list", "--json"],
        env=env,
        text=True,
        capture_output=True,
        timeout=20,
        check=True,
    )
    installed_data = json.loads(installed.stdout)
    assert any(
        item["pluginId"] == "repo-forensics@alexgreensh-repo-forensics"
        and item["installed"]
        and item["enabled"]
        for item in installed_data["installed"]
    )

    installed_hooks = list(codex_home.glob(
        "plugins/cache/alexgreensh-repo-forensics/repo-forensics/*/hooks/hooks.json"
    ))
    assert len(installed_hooks) == 1
    hook_data = json.loads(installed_hooks[0].read_text())
    assert {"PreToolUse", "PostToolUse", "SessionStart"} <= set(hook_data["hooks"])

    installed_root = installed_hooks[0].parents[1]
    assert (installed_root / "hooks" / "ensure_refresh_daemon.sh").is_file()
    verify = subprocess.run(
        [
            "python3",
            str(installed_root / "skills" / "repo-forensics" / "scripts" / "verify_install.py"),
            "--verify",
        ],
        text=True,
        capture_output=True,
        timeout=20,
        check=True,
    )
    assert "VERIFIED" in verify.stdout
    assert "PARTIAL" not in verify.stdout
