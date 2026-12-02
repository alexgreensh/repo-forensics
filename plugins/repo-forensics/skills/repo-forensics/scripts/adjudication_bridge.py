#!/usr/bin/env python3
"""Run optional advisory lanes outside the deterministic scan process."""

import json
import os
import shlex
import subprocess
import sys

_SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
if _SCRIPT_DIR not in sys.path:
    sys.path.insert(0, _SCRIPT_DIR)

import adjudication
from _safe_exec import safe_child_path


def command_runner(role, prompt, scanned_root=None):
    variable = "REPO_FORENSICS_CONFIRM_COMMAND" if role == "confirm" else "REPO_FORENSICS_REFUTE_COMMAND"
    command = os.environ.get(variable, "")
    if not command:
        raise RuntimeError("advisory lane unavailable")
    result = subprocess.run(
        shlex.split(command), input=prompt, capture_output=True, text=True,
        timeout=30, check=False, env={"PATH": safe_child_path(scanned_root=scanned_root)},
    )
    if result.returncode != 0:
        raise RuntimeError("advisory lane failed")
    return json.loads(result.stdout)


def main():
    report = json.load(sys.stdin)
    scanned_root = report.get("target") or None
    result = adjudication.build_advisory_annotations(
        report.get("findings", []),
        lambda role, prompt: command_runner(role, prompt, scanned_root=scanned_root),
    )
    json.dump(result, sys.stdout, sort_keys=True)
    sys.stdout.write("\n")


if __name__ == "__main__":
    main()
