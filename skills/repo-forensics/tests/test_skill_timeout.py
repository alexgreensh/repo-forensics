"""Check the CLI budget with inert scanners and the real report aggregator."""

import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys

import pytest

from shell_compat import sh_argv


SCRIPTS = Path(__file__).resolve().parents[1] / "scripts"
RUNNER = SCRIPTS / "run_forensics.sh"


@pytest.mark.parametrize("args", [
    ["--skill-timeout"], ["--skill-timeout="], ["--skill-timeout=119"],
    ["--skill-timeout=901"], ["--skill-timeout=+120"],
    ["--skill-timeout=0120"], ["--skill-timeout=1.5"],
    ["--skill-timeout=9999999999999999999999"],
])
def test_invalid_skill_timeout_is_rejected(tmp_path, args):
    result = subprocess.run(sh_argv(RUNNER, tmp_path, *args),
                            capture_output=True, text=True, timeout=20)
    assert result.returncode == 1
    assert "--skill-timeout" in result.stderr
    assert "120" in result.stderr and "900" in result.stderr


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="uses GNU timeout")
@pytest.mark.parametrize("args,jobs,expected_budget,complete", [
    ([], 4, 120, False),
    (["--skill-timeout=240"], 1, 240, True),
    (["--skill-scan", "--skill-timeout", "900"], 4, 900, True),
])
def test_skill_timeout_reaches_only_skill_scanner(tmp_path, args, jobs, expected_budget, complete):
    gnu_timeout = shutil.which("timeout")
    if not gnu_timeout or "GNU coreutils" not in subprocess.run(
        [gnu_timeout, "--version"], capture_output=True, text=True, timeout=5,
    ).stdout:
        pytest.skip("GNU timeout unavailable")

    scanner_dir = tmp_path / "install" / "scripts"
    shutil.copytree(SCRIPTS, scanner_dir)
    runner = scanner_dir / RUNNER.name
    fixture = tmp_path / "repo"
    fixture.mkdir()
    (fixture / "README.md").write_text("# Garden notes\n", encoding="utf-8")
    for name in set(re.findall(r':(scan_\w+\.py)"', runner.read_text(encoding="utf-8"))):
        delay = "import time\ntime.sleep(1.5)\n" if name == "scan_skill_threats.py" else ""
        (scanner_dir / name).write_text(delay + 'print("[]")\n', encoding="utf-8")

    # Record the unmodified budget; compress wall time only for the slow leaf.
    # Probes and neighboring scanners pass through to the real watchdog.
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    shim = bin_dir / "timeout"
    shim.write_text(
        '#!/bin/bash\n'
        'if [[ "${1:-}" == -k && "${4:-}" == */python* && "${5:-}" == */scan_*.py ]]; then\n'
        '    printf "%s %s\\n" "${5##*/}" "$3" >> "$RF_TEST_BUDGET_LOG"\n'
        '    if [[ "$5" == */scan_skill_threats.py ]]; then\n'
        '        seconds=6; [[ "$3" != 120 ]] || seconds=0.25\n'
        '        shift 3; exec "$RF_TEST_TIMEOUT" -k 2 "$seconds" "$@"\n'
        '    fi\n'
        'fi\n'
        'exec "$RF_TEST_TIMEOUT" "$@"\n', encoding="utf-8",
    )
    shim.chmod(0o755)
    log = tmp_path / "budget.log"
    home = tmp_path / "home"
    home.mkdir()
    env = dict(os.environ, HOME=str(home), PATH=f"{bin_dir}{os.pathsep}{os.environ['PATH']}",
               RF_TEST_TIMEOUT=gnu_timeout, RF_TEST_BUDGET_LOG=str(log), SKILL_TIMEOUT="900")
    result = subprocess.run(
        sh_argv(runner, fixture, "--offline", "--no-vulns", "--format", "json",
                f"--max-jobs={jobs}", *args),
        env=env, capture_output=True, text=True, timeout=30,
    )
    assert result.returncode == (0 if complete else 99), (result.stdout[:200], result.stderr)
    report = json.loads(result.stdout)
    budgets = dict(line.split() for line in log.read_text(encoding="utf-8").splitlines())
    assert budgets.pop("scan_skill_threats.py") == str(expected_budget)
    assert len(budgets) > 1 and set(budgets.values()) == {"120"}
    coverage = report["coverage_status"]
    assert coverage["overall"] == ("COMPLETE" if complete else "INCOMPLETE")
    assert coverage["per_scanner"]["skill_threats"]["status"] == coverage["overall"]
    assert all(info["status"] == "COMPLETE" for name, info in coverage["per_scanner"].items()
               if name != "skill_threats")
    skill = next(scanner for scanner in report["scanners"] if scanner["name"] == "skill_threats")
    assert skill["exit_code"] == (0 if complete else 124)
