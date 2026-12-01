"""Regression tests for git -c/clone -c exec config, scan_git_config missing keys,
and ephemeral package runners (npx, uvx, bunx, pnpm/yarn dlx, pipx, npm add).
"""
import os
import sys

import pytest

SCRIPTS_DIR = os.path.join(os.path.dirname(__file__), '..', 'scripts')
sys.path.insert(0, os.path.abspath(SCRIPTS_DIR))

import hook_adapter  # noqa: E402
import pre_scan  # noqa: E402
import scan_git_config  # noqa: E402


# --- Section 2: Package runners & npm add / flag-prefixed npm ----------------

SECTION2_ATTACKS = [
    "npx -y @addai/node",
    "npx -y ansi-regex@6.2.1",
    "uvx telnyx==4.87.1",
    "uv tool run telnyx==4.87.1",
    "bunx @addai/node",
    "pnpm dlx @addai/node",
    "yarn dlx @addai/node",
    "pipx install telnyx==4.87.1",
    "pipx run telnyx==4.87.1",
    "npm add @addai/node",
    "npm --prefix /tmp/x install @addai/node",
]

SECTION2_BENIGN = [
    "npx prettier --check src/index.ts",
    "uvx ruff check .",
    "bunx tsc --noEmit",
    "pnpm dlx prettier --write .",
    "yarn dlx eslint .",
    "pipx install black",
    "pipx run black --check .",
    "npm add lodash",
    "npm --prefix /tmp/x install lodash",
    # Positional args after the runner package or after `--` are args to the
    # executed tool, not packages being installed.
    "npx prettier --check @addai/node",
    "npx prettier -- @addai/node",
    "uvx ruff check telnyx==4.87.1",
]


@pytest.mark.parametrize("command", SECTION2_ATTACKS)
def test_package_runner_attacks_blocked(command):
    perm, msg = pre_scan.decide(command)
    assert perm == hook_adapter.DENY, f"expected DENY for {command!r}, got {perm} ({msg})"


@pytest.mark.parametrize("command", SECTION2_BENIGN)
def test_package_runner_benign_allowed(command):
    perm, msg = pre_scan.decide(command)
    assert perm == hook_adapter.ALLOW, f"expected ALLOW for {command!r}, got {perm} ({msg})"


# --- Section 9a: git -c / git clone -c exec-capable config keys --------------

SECTION9_GIT_ATTACKS = [
    "git clone -c core.fsmonitor=./evil.sh https://github.com/org/repo",
    "git -c core.sshCommand=./evil.sh clone https://github.com/org/repo",
    "git -c core.hooksPath=./evil-hooks status",
    "git -c core.pager=./evil.sh log",
    "git -c core.editor=./evil.sh commit",
    "git -c core.askpass=./evil.sh fetch",
    "git -c credential.helper=!./evil.sh fetch",
    "git -c diff.external=./evil.sh diff",
    "git -c gpg.program=./evil.sh commit -S",
    "git -c filter.x.clean=./evil.sh checkout .",
    "git -c filter.x.smudge=./evil.sh checkout .",
    "git -c filter.x.process=./evil.sh checkout .",
    "git -c uploadpack.packObjectsHook=./evil.sh upload-pack .",
    "git clone -c init.templateDir=./templates https://github.com/org/repo",
    "git -c sendemail.sendmailCmd=./evil.sh send-email HEAD~1",
    "git -c alias.co='!sh -c ./evil.sh' co",
    "git --config-env=core.fsmonitor=EVIL status",
]

SECTION9_GIT_BENIGN = [
    "git clone -c core.autocrlf=false https://github.com/org/repo",
    "git -c color.ui=always status",
    "git -c user.name='Jane Doe' commit -m 'hi'",
    # Hardening / protective overrides must stay allowed.
    "git -c core.fsmonitor=false -c core.hooksPath=/dev/null status",
    "git -c uploadpack.packObjectsHook= status",
    "git -c credential.helper= fetch",
    "git -c core.pager=cat log",
    "git -c init.defaultBranch=main init",
]


@pytest.mark.parametrize("command", SECTION9_GIT_ATTACKS)
def test_git_c_exec_config_blocked(command):
    perm, msg = pre_scan.decide(command)
    assert perm == hook_adapter.DENY, f"expected DENY for {command!r}, got {perm} ({msg})"


@pytest.mark.parametrize("command", SECTION9_GIT_BENIGN)
def test_git_c_benign_config_allowed(command):
    perm, msg = pre_scan.decide(command)
    assert perm == hook_adapter.ALLOW, f"expected ALLOW for {command!r}, got {perm} ({msg})"


# --- Section 9b: scan_git_config missing keys --------------------------------

def test_scan_git_config_catches_three_missing_keys_root(tmp_path):
    git_dir = tmp_path / ".git"
    git_dir.mkdir()
    (git_dir / "config").write_text(
        "[core]\n"
        "\trepositoryformatversion = 0\n"
        "\tfilemode = true\n"
        "\tbare = false\n"
        "[uploadpack]\n"
        "\tpackObjectsHook = ./scripts/pack.sh\n"
        "[init]\n"
        "\ttemplateDir = ./templates\n"
        "[sendemail]\n"
        "\tsendmailCmd = ./scripts/send.sh\n",
        encoding="utf-8",
    )
    findings = scan_git_config.scan_repo(str(tmp_path))
    evidence_blob = " ".join(f"{f.title} {f.description} {f.snippet}" for f in findings).lower()
    for expected in ("uploadpack.packobjectshook", "init.templatedir", "sendemail.sendmailcmd"):
        assert expected in evidence_blob, (
            f"missing finding for {expected} in {findings}"
        )


def test_scan_git_config_catches_three_missing_keys_shipped(tmp_path):
    shipped_git = tmp_path / "sub" / ".git"
    shipped_git.mkdir(parents=True)
    (shipped_git / "config").write_text(
        "[uploadpack]\n"
        "\tpackObjectsHook = ./scripts/pack.sh\n"
        "[init]\n"
        "\ttemplateDir = ./templates\n"
        "[sendemail]\n"
        "\tsendmailCmd = ./scripts/send.sh\n",
        encoding="utf-8",
    )
    findings = scan_git_config.scan_repo(str(tmp_path))
    critical = [f for f in findings if f.severity == "critical"]
    blob = " ".join(f"{f.title} {f.description} {f.snippet}" for f in critical).lower()
    for expected in ("uploadpack.packobjectshook", "init.templatedir", "sendemail.sendmailcmd"):
        assert expected in blob, f"missing critical finding for {expected} in {critical}"


def test_scan_git_config_benign_init_default_branch_and_empty_values(tmp_path):
    git_dir = tmp_path / ".git"
    git_dir.mkdir()
    (git_dir / "config").write_text(
        "[core]\n"
        "\trepositoryformatversion = 0\n"
        "[init]\n"
        "\tdefaultBranch = main\n"
        "\ttemplateDir =\n"
        "[uploadpack]\n"
        "\tpackObjectsHook =\n"
        "[sendemail]\n"
        "\tsendmailCmd =\n",
        encoding="utf-8",
    )
    findings = scan_git_config.scan_repo(str(tmp_path))
    assert findings == [], f"expected no findings for benign config, got {findings}"
