"""Regression tests for gitexec10-astra.md findings (round 11).

Covers:
1. gitexec10-astra.md examples and near variants across BOTH Claude and Cursor
   adapters, with helper present AND helper absent.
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
ASTRA10_ADAPTER_CASES = [
    ("offline_false_ls", "npm --offline false ls", ALLOW, ALLOW),
    ("offline_false_install", "npm --offline false install lodash", ALLOW, DENY),
    ("pkg_lock_only_true_ls", "npm --package-lock-only true ls", ALLOW, ALLOW),
    ("pkg_lock_only_true_install", "npm --package-lock-only true install lodash", ALLOW, DENY),
    ("save_dev_false_ls", "npm --save-dev false ls", ALLOW, ALLOW),
    ("save_dev_false_install", "npm --save-dev false install lodash", ALLOW, DENY),
    ("no_browser_eq_false_ls", "npm --no-browser=false ls", ALLOW, ALLOW),
    ("no_browser_eq_false_install", "npm --no-browser=false install lodash", ALLOW, DENY),
    ("loglevel_silent_install", "npm --loglevel silent install x", ALLOW, DENY),
    ("save_false_add", "npm --save false add x", ALLOW, DENY),
    ("true_install", "npm true install x", ALLOW, DENY),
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
    ASTRA10_ADAPTER_CASES,
    ids=[c[0] for c in ASTRA10_ADAPTER_CASES],
)
def test_astra10_both_adapters_and_modes(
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
