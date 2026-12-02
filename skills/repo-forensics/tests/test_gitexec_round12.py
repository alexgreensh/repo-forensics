"""Regression tests for gitexec11-astra.md findings (round 12).

Covers:
1. Finding 2: missing-helper JS fallback allows ONLY when the first remaining
   token (after skipping options and bare true/false/null) is a read-only
   action; denies npm --x ls install, aliases/abbreviations (npm i, npm inst,
   npm isntall), and read-only words used as option values or later operands.
"""
import json
import os
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
SCRIPTS_DIR = os.path.join(REPO_ROOT, "skills", "repo-forensics", "scripts")
sys.path.insert(0, SCRIPTS_DIR)

import hook_adapter  # noqa: E402
import pre_scan  # noqa: E402

ALLOW = hook_adapter.ALLOW
DENY = hook_adapter.DENY

# (case_id, command, expected_helper_present, expected_helper_absent)
ASTRA11_FALLBACK_CASES = [
    ("x_ls_install", "npm --x ls install", ALLOW, DENY),
    ("x_ls_install_pkg", "npm --x ls install lodash", ALLOW, DENY),
    ("x_ls_i", "npm --x ls i lodash", ALLOW, DENY),
    ("x_ls_inst", "npm --x ls inst lodash", ALLOW, DENY),
    ("x_ls_isntall", "npm --x ls isntall lodash", ALLOW, DENY),
    ("x_view_add", "npm --x view add lodash", ALLOW, DENY),
    ("alias_i", "npm i", ALLOW, DENY),
    ("alias_i_pkg", "npm i lodash", ALLOW, DENY),
    ("alias_i_ls", "npm i ls", ALLOW, DENY),
    ("abbr_inst", "npm inst lodash", ALLOW, DENY),
    ("abbr_inst_ls", "npm inst ls", ALLOW, DENY),
    ("typo_isntall", "npm isntall lodash", ALLOW, DENY),
    ("typo_isntall_ls", "npm isntall ls", ALLOW, DENY),
    ("optval_loglevel_info_install", "npm --loglevel info install lodash", ALLOW, DENY),
    ("optval_prefix_ls_install", "npm --prefix ls install lodash", ALLOW, DENY),
    ("optval_registry_view_install", "npm --registry view install lodash", ALLOW, DENY),
    ("optval_prefix_help_install", "npm --prefix help install lodash", ALLOW, DENY),
    ("later_readonly_word", "npm unknowncmd ls", ALLOW, DENY),
    ("later_readonly_view", "npm exec view", ALLOW, DENY),
    ("config_get_version", "npm config get version", ALLOW, ALLOW),
    ("config_list", "npm config list", ALLOW, ALLOW),
    ("config_set_ls", "npm config set ls true", ALLOW, DENY),
    ("audit_ro", "npm audit", ALLOW, ALLOW),
    ("audit_fix", "npm audit fix", ALLOW, DENY),
    ("audit_flag_fix", "npm audit --fix", ALLOW, DENY),
    ("version_alone", "npm --version", ALLOW, ALLOW),
]


def _eval_adapter(adapter, command):
    if adapter == hook_adapter.ADAPTER_CLAUDE:
        raw = json.dumps({"tool_name": "Bash", "tool_input": {"command": command}})
    else:
        raw = json.dumps({
            "hook_event_name": "beforeShellExecution",
            "command": command,
            "cwd": "",
            "workspace_roots": [],
        })
    req = hook_adapter.parse_request(adapter, raw)
    assert req.ok and req.command == command
    perm, msg = pre_scan.decide(req.command)
    payload, rc = hook_adapter.render_verdict(adapter, perm, msg)
    return perm, rc, payload


@pytest.mark.parametrize("adapter", [hook_adapter.ADAPTER_CLAUDE, hook_adapter.ADAPTER_CURSOR])
@pytest.mark.parametrize("helper_present", [True, False], ids=["helper_present", "helper_absent"])
@pytest.mark.parametrize(
    "case_id,command,exp_present,exp_absent",
    ASTRA11_FALLBACK_CASES,
    ids=[c[0] for c in ASTRA11_FALLBACK_CASES],
)
def test_astra11_fallback_behavior_rows(
    monkeypatch, adapter, helper_present, case_id, command, exp_present, exp_absent
):
    if not helper_present:
        monkeypatch.setattr(pre_scan, "pre_scan_extras", None)
    expected = exp_present if helper_present else exp_absent
    perm, rc, payload = _eval_adapter(adapter, command)
    assert perm == expected, (
        f"[{case_id}][{adapter}][helper={helper_present}] "
        f"expected {expected} for {command!r}, got {perm} (rc={rc}, payload={payload!r})"
    )
    assert rc == hook_adapter.EXIT_FOR[expected]
