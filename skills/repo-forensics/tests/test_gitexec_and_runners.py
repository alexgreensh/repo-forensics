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


# --- Probe parity, wrapper/separator/env attacks, everyday allows, fuzz, 512KB ---

PROBE_GIT_ATTACKS = [
    "git -c core.fsmonitor=/x/a.sh status",
    "cd x\ngit -c core.fsmonitor=/x/a.sh status",
    "cd x;git -c core.fsmonitor=/x/a.sh status",
    "cd x&&git -c core.fsmonitor=/x/a.sh status",
    "true & git -c core.fsmonitor=/x/a.sh status",
    "(git -c core.fsmonitor=/x/a.sh status)",
    "echo $(git -c core.fsmonitor=/x/a.sh status)",
    'echo "$(git -c core.fsmonitor=/x/a.sh status)"',
    "echo `git -c core.fsmonitor=/x/a.sh status`",
    'echo "`git -c core.fsmonitor=/x/a.sh status`"',
    "bash -c 'git -c core.fsmonitor=/x/a.sh status'",
    "sh -c 'git -c core.fsmonitor=/x/a.sh status'",
    "timeout 5 git -c core.fsmonitor=/x/a.sh status",
    "if true; then git -c core.fsmonitor=/x/a.sh status; fi",
    "if false; then true; elif git -c core.fsmonitor=/x/a.sh status; then true; fi",
    "{ git -c core.fsmonitor=/x/a.sh status; }",
    "git -C d -c core.fsmonitor=/x/a.sh status",
    "git -c include.path=/x/evil status",
    "git -c includeIf.gitdir:/.path=/x/evil status",
    "GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=core.fsmonitor GIT_CONFIG_VALUE_0=/x/a.sh git status",
    "GIT_CONFIG_PARAMETERS=\"'core.fsmonitor=/x/a.sh'\" git status",
    "xargs git -c core.fsmonitor=/x/a.sh status",
    "stdbuf -oL git -c core.fsmonitor=/x/a.sh status",
    "env -S 'git -c core.fsmonitor=/x/a.sh status'",
    "git -c 'alias.z=!id' z",
    "git -c core.sshCommand='sh /x/a.sh' fetch",
    "! git -c core.fsmonitor=/x/a.sh status",
    "git -c core.editor='sh /x/a.sh' commit",
    "GIT_SSH_COMMAND='sh /x/a.sh' git fetch",
    "GIT_EDITOR='sh /x/a.sh' git commit",
    "GIT_PAGER='sh /x/a.sh' git log",
    "GIT_EXTERNAL_DIFF='/x/a.sh' git diff",
    "GIT_ASKPASS='/x/a.sh' git fetch",
    "env GIT_SSH_COMMAND='sh /x/a.sh' git fetch",
    "env GIT_EDITOR='sh /x/a.sh' git commit",
    "env -S \"GIT_SSH_COMMAND='sh /x/a.sh' git fetch\"",
    "export GIT_SSH_COMMAND='sh /x/a.sh'; git fetch",
    "export GIT_EDITOR='sh /x/a.sh'\ngit commit",
    "export GIT_PAGER='sh /x/a.sh' && git log",
    "export GIT_EXTERNAL_DIFF='/x/a.sh'; git diff",
    "export GIT_ASKPASS='/x/a.sh'; git fetch",
    "export GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=core.fsmonitor GIT_CONFIG_VALUE_0=/x/a.sh; git status",
    "export GIT_CONFIG_PARAMETERS=\"'include.path=/x/evil'\"; git status",
    # core.hooksPath other than /dev/null or empty stays blocked
    "git -c core.hooksPath=.husky commit",
    # Dangerous sshCommand options and repo-local -F stay blocked
    "git -c core.sshCommand='ssh -o ProxyCommand=id' fetch",
    "git -c core.sshCommand='ssh -o LocalCommand=id -o PermitLocalCommand=yes' fetch",
    "git -c core.sshCommand='ssh -o KnownHostsCommand=id' fetch",
    "git -c core.sshCommand='ssh -F ./ssh_config' fetch",
    "git -c core.sshCommand='ssh -F ssh_config' fetch",
    # Shell metacharacters in otherwise-safe values must block
    "git -c core.pager='less -R; id' log",
    "git -c core.pager='delta | sh' diff",
    "git -c core.editor='code --wait && id' commit",
    "git -c core.editor='vim -c !id' commit",
    "git -c core.sshCommand='ssh -i ~/.ssh/key $(id)' fetch",
    "git -c 'credential.helper=!gh auth git-credential; id' push",
    # Round 3 bypasses: quoted program name, line continuation, find -exec/-execdir/-ok,
    # GIT_CONFIG_GLOBAL/SYSTEM, --exec-path, protocol.ext.allow=always, PAGER=.
    '"git" -c core.fsmonitor=/x/a.sh status',
    "'git' -c core.fsmonitor=/x/a.sh status",
    "g'i't -c core.fsmonitor=/x/a.sh status",
    'g"i"t -c core.fsmonitor=/x/a.sh status',
    "git \\\n-c core.fsmonitor=/x/a.sh status",
    "git \\\r\n-c core.fsmonitor=/x/a.sh status",
    "find . -exec git -c core.fsmonitor=/x/a.sh status \\;",
    "find . -execdir git -c core.fsmonitor=/x/a.sh status +",
    "find . -ok git -c core.fsmonitor=/x/a.sh status \\;",
    "find . -exec echo {} + -exec git -c core.fsmonitor=/x/a.sh status +",
    "GIT_CONFIG_GLOBAL=/x/evil git status",
    "GIT_CONFIG_SYSTEM=/x/evil git status",
    "env GIT_CONFIG_GLOBAL=/x/evil git status",
    "export GIT_CONFIG_SYSTEM=/x/evil; git status",
    "git --exec-path=/x status",
    "git '--exec-path=/x' status",
    "git -c protocol.ext.allow=always clone ext::sh",
    "git clone -c protocol.ext.allow=always ext::sh",
    'PAGER="sh /x" git log',
    'PAGER="less -R; id" git log',
    'PAGER="less cat" git log',
    'export PAGER="sh /x"; git log',
]

PROBE_EVERYDAY_ALLOWED = [
    "git -c core.pager='less -R' log",
    "git -c core.pager='less -FRX' log",
    "git -c core.pager='more -s' log",
    "git -c core.pager=cat log",
    "git -c core.pager=delta diff",
    "git -c core.pager=diff-so-fancy diff",
    "git -c core.pager='bat --style=plain' log",
    "git -c sequence.editor=: rebase -i HEAD~2",
    "git -c core.editor=true commit --amend",
    "git -c core.editor=vi commit",
    "git -c core.editor=vim commit",
    "git -c core.editor=nano commit",
    "git -c core.editor=emacs commit",
    "git -c core.editor='code --wait' commit",
    "git -c core.sshCommand='ssh -i ~/.ssh/key -o IdentitiesOnly=yes' fetch",
    "git -c core.sshCommand='ssh -i key' clone x",
    "git -c core.sshCommand='ssh -i ~/.ssh/id_ed25519 -o StrictHostKeyChecking=accept-new -p 2222' fetch",
    "git -c core.sshCommand='ssh -F /dev/null -i ~/.ssh/key' fetch",
    "git -c core.sshCommand='ssh -F none -i ~/.ssh/key' fetch",
    "git -c user.name=t -c user.email=t@e commit -m x",
    "git -c color.ui=never log",
    "git commit -m 'never run git -c core.fsmonitor=x'",
    "echo 'git -c core.fsmonitor=x status'",
    "grep -c 'git' f",
    "git -c diff.external= diff",
    "git -c init.templateDir= init",
    "git -c core.hooksPath=/dev/null commit",
    "git -c core.hooksPath= commit",
    "git -c 'credential.helper=!gh auth git-credential' push",
    "git -c 'credential.helper=!glab auth git-credential' push",
    "git log -c core.pager=x",
    "git log -c",
    "git -c gpg.program=gpg commit",
    "GIT_PAGER='less -R' git log",
    "GIT_EDITOR='code --wait' git commit",
    "GIT_SSH_COMMAND='ssh -i ~/.ssh/key -o IdentitiesOnly=yes' git fetch",
    "cat <<'EOF'\ngit -c core.fsmonitor=/x/a.sh status\nEOF",
    # Round 3 everyday benign commands that must remain allowed.
    "GIT_CONFIG_GLOBAL=/dev/null git status",
    "GIT_CONFIG_SYSTEM=/dev/null git status",
    "GIT_CONFIG_GLOBAL=~/.gitconfig git status",
    "GIT_CONFIG_GLOBAL= git status",
    "git --exec-path",
    "git -c protocol.ext.allow=never clone https://github.com/org/repo",
    "PAGER=cat git log",
    "PAGER=less git log",
    'PAGER="less -R" git log',
    "PAGER=more git log",
    "PAGER=delta git diff",
    "PAGER=bat git log",
    "find . -exec git -c core.pager=cat status \\;",
    "find . -exec grep -c git {} +",
    '"git" -c core.pager=cat log',
    "git \\\n-c core.pager=cat log",
]


@pytest.mark.parametrize("command", PROBE_GIT_ATTACKS)
def test_probe_git_exec_attacks_blocked(command):
    ptype, msg = pre_scan.detect_install_command(command)
    assert ptype == "git_exec_config", f"expected git_exec_config for {command!r}, got {ptype} ({msg})"


@pytest.mark.parametrize("command", PROBE_EVERYDAY_ALLOWED)
def test_probe_everyday_git_allowed(command):
    ptype, msg = pre_scan.detect_install_command(command)
    assert ptype not in ("git_exec_config", "inspection_limit"), (
        f"expected allow for {command!r}, got {ptype} ({msg})"
    )


def test_probe_package_runner_and_install_lines():
    assert pre_scan.detect_install_command("npx -y evil-pkg")[0] == "npm_runner"
    assert pre_scan.detect_install_command("echo hi\nnpm --prefix d install x")[0] == "npm_install"


_SEPARATOR_TEMPLATES = [
    "{cmd}",
    "true\n{cmd}",
    "true;{cmd}",
    "true; {cmd}",
    "true&&{cmd}",
    "true && {cmd}",
    "false||{cmd}",
    "echo hi | {cmd}",
    "true & {cmd}",
    "({cmd})",
    "{{ {cmd}; }}",
    "echo $({cmd})",
    'echo "$({cmd})"',
    "echo `{cmd}`",
    "if true; then {cmd}; fi",
    "! {cmd}",
    "timeout 5 {cmd}",
    "xargs {cmd}",
    "stdbuf -oL {cmd}",
    "bash -c '{cmd}'",
    "sh -c '{cmd}'",
    "env -S '{cmd}'",
]


@pytest.mark.parametrize("template", _SEPARATOR_TEMPLATES)
def test_fuzz_allowed_vs_blocked_across_separators(template):
    blocked_cmd = template.format(cmd="git -c core.fsmonitor=/x/a.sh status")
    allowed_cmd = template.format(cmd="git -c core.pager=delta diff")
    assert pre_scan.detect_install_command(blocked_cmd)[0] == "git_exec_config", (
        f"blocked form escaped wrapper {template!r}: {blocked_cmd!r}"
    )
    assert pre_scan.detect_install_command(allowed_cmd)[0] not in (
        "git_exec_config", "inspection_limit"
    ), f"allowed form blocked in wrapper {template!r}: {allowed_cmd!r}"


def test_512kb_command_linear_within_work_budget():
    import time
    pad = "echo " + ("a" * 524000) + "\n"
    benign = pad + "git -c core.pager=delta diff"
    attack = pad + "git -c core.fsmonitor=/x/a.sh status"
    t0 = time.process_time()
    ptype_ok, _ = pre_scan.detect_install_command(benign)
    ptype_bad, _ = pre_scan.detect_install_command(attack)
    elapsed = time.process_time() - t0
    assert ptype_ok not in ("git_exec_config", "inspection_limit")
    assert ptype_bad == "git_exec_config"
    assert elapsed < pre_scan._PS_WORK_BUDGET, f"512 KB commands took {elapsed:.2f}s CPU"
