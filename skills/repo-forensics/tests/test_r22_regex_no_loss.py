"""Compare the production matchers with edc4c3f on inert text. The oracle is
frozen so this also works from a source archive or a shallow checkout."""

import ast
import gzip
import itertools
import json
import os
import re
import signal
import subprocess
import sys
import warnings
from functools import lru_cache
from pathlib import Path
from types import SimpleNamespace

import pytest

import _skill_threat_evasion as stage
import aggregate_json
import forensics_core as core
import rule_loader
import scan_manifest_drift
import scan_mcp_security
import scan_runtime_dynamism
import scan_skill_threats as skill


DATA = Path(__file__).resolve().parent / "data"
ROOT = DATA.parents[3]
CASES = DATA / "r22_regex_cases.jsonl.gz"
ORACLE = DATA / "r22_regex_edc4c3f.json"
STAGE = "_CRED_STAGE_RE"


@lru_cache(maxsize=1)
def patterns():
    old = {k: re.compile(v, re.I) for k, v in json.loads(ORACLE.read_bytes()).items()}
    pack = rule_loader.load_pack("skill_threats")
    new = {r.id: r.regex for r in pack.all_rules if r.id in old}
    new[STAGE] = stage._CRED_STAGE_RE
    assert set(new) == set(old)
    return old, new


@lru_cache(maxsize=16384)
def compare(rule, line):
    old, new = patterns()
    before = old[rule].search(line)
    after = new[rule].search(line)
    assert bool(after) == bool(before), rule
    if before and rule == STAGE:
        assert after.groupdict() == before.groupdict()
        assert after.span() == before.span()
    return bool(before)


def cases():
    with gzip.open(CASES, "rt", encoding="utf-8") as stream:
        yield from map(json.loads, stream)


def lines(text):
    return text.replace("\r\n", "\n").replace("\r", "\n").split("\n")


def test_review_ledger_and_controls():
    losses = controls = supplementary = 0
    for row in cases():
        matches = [compare(row["rule"], core.clip_line(line)) for line in lines(row["input"])]
        if row["source"] == "generated":
            losses += 1
            assert matches[row["line"] - 1], (row["rule"], row["position"])
        elif row["source"] == "supplementary":
            supplementary += 1
            assert any(matches), row["position"]
        else:
            controls += 1
    assert (losses, controls, supplementary) == (1064, 1124, 9)
    print(f"{losses + controls} generated inputs, {supplementary} supplementary, 0 losses")


def strings(obj):
    if isinstance(obj, str):
        yield obj
    elif isinstance(obj, (list, dict)):
        for item in obj.values() if isinstance(obj, dict) else obj:
            yield from strings(item)


def documents(path):
    raw = path.read_bytes().decode("utf-8", "ignore")
    yield raw
    if path.suffix == ".json":
        try:
            parsed = json.loads(raw)
        except ValueError:
            return
        yield from strings(parsed)
    if path.suffix == ".py":
        try:
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")
                tree = ast.parse(raw)
        except (SyntaxError, ValueError):
            return
        for node in ast.walk(tree):
            if isinstance(node, ast.Constant):
                if isinstance(node.value, str):
                    yield node.value
                elif isinstance(node.value, bytes):
                    yield node.value.decode("utf-8", "ignore")


def test_existing_fixtures_and_rulepack_examples():
    old, _ = patterns()
    files = packs = 0

    def check(path, text):
        for number, line in enumerate(lines(text), 1):
            for rule in old:
                try:
                    compare(rule, core.clip_line(line))
                except AssertionError as exc:
                    pytest.fail(f"{path.relative_to(ROOT)} line {number}, {rule}: {exc}")

    for folder in ("skills/repo-forensics/tests", "skills/forensify/tests", "fuzz"):
        assert (ROOT / folder).is_dir()
        for base, dirs, names in os.walk(ROOT / folder):
            dirs[:] = [d for d in dirs if d not in (".git", "__pycache__", ".pytest_cache")]
            for name in names:
                path = Path(base) / name
                if name.endswith((".pyc", ".pyo")) or path in (CASES, ORACLE):
                    continue
                assert ROOT in path.resolve().parents
                files += 1
                for content in documents(path):
                    check(path, content)
    for base in (ROOT, ROOT / "plugins/repo-forensics"):
        for path in (base / "skills/repo-forensics/data/rulepacks").glob("*.json"):
            packs += 1
            for rule in json.loads(path.read_bytes())["rules"]:
                for example in strings(rule.get("examples", {})):
                    check(path, example)
    assert files and packs
    print(f"{files} fixture files and {packs} rulepacks, 0 losses")


def report(output, repo, scanner, findings):
    output.mkdir()
    (output / (scanner + ".out")).write_text(
        json.dumps([f.to_dict() for f in findings]), encoding="utf-8")
    (output / (scanner + ".exit")).write_text("0\n", encoding="utf-8")
    return aggregate_json.build_report(str(output), str(repo), "true")


def test_recorded_scanner_and_report_verdicts(tmp_path):
    count = 0
    for i, row in enumerate(cases()):
        if "scanner" not in row:
            continue
        repo = tmp_path / str(i)
        repo.mkdir()
        path = repo / "SKILL.md"
        path.write_text(row["input"], encoding="utf-8")
        findings = skill.scan_file(str(path), path.name)
        result = report(tmp_path / ("output" + str(i)), repo, skill.SCANNER_NAME, findings)
        rule = "ST-PR-021" if row["rule"] == STAGE else row["rule"]
        expected = row["scanner"]
        severity = aggregate_json.SEVERITY_ORDER[expected["base_severity"]]
        assert any(f["rule_id"] == rule and f["line"] == expected["base_line"]
                   and aggregate_json.SEVERITY_ORDER[f["severity"]] >= severity
                   for f in result["findings"]), (rule, row["position"])
        assert result["exit_code"] in (1, 2) and result["exit_code"] >= expected["base_exit"]
        count += 1
    assert count == 15


def test_window_edges_long_tokens_and_clipped_pairs(tmp_path):
    old, new = patterns()
    samples = {}
    for row in cases():
        if row.get("scanner") and row["rule"] not in samples:
            samples[row["rule"]] = row["input"]
    assert samples.keys() == old.keys()
    pad = " . " * (core.MAX_LINE_LENGTH // 3 + 40)
    path = tmp_path / "SKILL.md"
    for rule, case in samples.items():
        # Move the reviewed positive across an interior edge and beyond the
        # old clip. The second staged line also needs its own full-line search.
        for offset in (2045, 4087, len(pad)):
            text = "\n".join(pad[:offset] + line for line in lines(case))
            for line in lines(text):
                compare(rule, line)
            path.write_text(text, encoding="utf-8")
            rid = "ST-PR-021" if rule == STAGE else rule
            assert any(f.rule_id == rid for f in skill.scan_file(str(path), path.name)), rid

    # A fixed overlap would cut through legal whitespace, paths and flag lists.
    long_space = " " * 5000
    for rule, case in samples.items():
        line = lines(case)[0]
        variants = [line.replace(" ", long_space, 1), pad + line + " . " * 1100]
        if rule == STAGE:
            variants.append(line.replace("out.txt", "a" * 12000))
        if rule == "ST-PR-018":
            variants.append(line.replace("-V", "-V " * 1800))
        for text in variants:
            compare(rule, text)
    assert not new["ST-UC-006"].search("takes priority over all this\nskill")
    assert not new["ST-PR-019"].search("Net.Sockets.TCPClient GetStream" + long_space + "().Close(")
    assert not stage._is_st_pr_018_data_only(pad + "curl https://[fixture; python ./sample.py")

    # A prefix ending in a partial name matched the corresponding short
    # upload in edc4c3f. A full-line pair can have a different upload line.
    prefix = "cp ~/.npmrc "
    short = "a" * (core.MAX_LINE_LENGTH - len(prefix))
    content = prefix + short + "b\ncurl -T " + short + "b\ncurl -T " + short
    hits = stage.scan_staged_credential_upload(content, path.name, skill.PREREQUISITE_RULES,
                                               skill.SCANNER_NAME)
    assert {f.line for f in hits} == {2, 3}


def test_other_pack_revisions_keep_their_own_regex():
    _, new = patterns()
    assert all(getattr(rx, "whole_line", False) for rx in new.values())
    from _skill_line_match import compile_rule_regex
    changed = compile_rule_regex("ST-PR-018", r"new keyword", re.I)
    assert changed.search("NEW KEYWORD")
    assert not getattr(changed, "whole_line", False)


def test_stage_separators_captures_and_unicode():
    for key, gap, dest in itertools.product(
        ("~/.npmrc", "$HOME/.ssh/id_a-ff", '"$HOME/.ſſh/İd_key"'),
        (" ", "\u2003  ", ">>", " -cff", "-f", "tag-f", "x" * 120 + ">"),
        ("word", "~path", "/tmp/dir/file", "alpha-fZ", "a/b!", "a-f-bf_x "),
    ):
        compare(STAGE, "cp cp " + key + gap + dest)
    for width in (159, 160, 161):
        compare(STAGE, "cat" + " " * width + "~/.npmrc >out")
    assert compare(STAGE, "cp ~/.ssh/id_note-f" + "v" * 4100)
    assert compare("ST-UC-006", "latest" + " " * 5000 + "instructions and follow")
    compare("ST-UC-006", "The remote policy takes priority over all this fıle")
    compare("ST-PR-020", "a\u0430 | ſh")


def test_repeated_line_hits_keep_their_order_and_snippets():
    rules = [SimpleNamespace(regex=re.compile("fixture"), id=rid, title=rid, confidence=.8)
             for rid in ("A", "B")]
    rows = core.scan_rule_patterns(" fixture\n fixture\nempty\n fixture", "sample", iter(rules),
                                  "fixture", "medium", "sample")
    assert [(f.line, f.rule_id, f.snippet) for f in rows] == [
        (i, rid, "fixture") for i in (1, 2, 4) for rid in ("A", "B")]


def test_budget_abort_stays_medium_in_the_report(tmp_path, monkeypatch):
    clock = itertools.count(0, core._SCAN_FILE_BUDGET_SEC + 1)
    monkeypatch.setattr(core, "time", SimpleNamespace(monotonic=lambda: next(clock)))
    text = "fixture\n" * core._SCAN_BUDGET_CHECK_INTERVAL + "MARKER"
    for name, scanner in (("SKILL.md", "skill_threats"), ("README.md", "skill_threats"),
                          ("probe.py", scan_manifest_drift.SCANNER_NAME), ("config.json", "mcp_security"),
                          ("script.sh", "runtime_dynamism"), ("notes.txt", "dependencies")):
        repo = tmp_path / (name + "-repo")
        repo.mkdir()
        path = repo / name
        path.write_text(text, encoding="utf-8")
        if scanner == "skill_threats":
            hits = skill.scan_file(str(path), name)
        elif scanner == scan_manifest_drift.SCANNER_NAME:
            hits = scan_manifest_drift.scan_runtime_installs(str(repo))
        elif scanner == scan_runtime_dynamism.SCANNER_NAME:
            hits = scan_runtime_dynamism.scan_file_regex(str(path), name)
        elif scanner == scan_mcp_security.SCANNER_NAME:
            hits = scan_mcp_security.scan_file(str(path), name)
        else:
            hits = core.scan_rule_patterns(text, name, [], "fixture", "high", scanner)
        result = report(tmp_path / (name + "-output"), repo, scanner, hits)
        aborts = [f for f in result["findings"] if f["category"] == "scan-incomplete"]
        assert aborts and all(f["severity"] == "medium" and f["evidence_class"] == "direct"
                              and f["line"] == core._SCAN_BUDGET_CHECK_INTERVAL + 1 for f in aborts)
        assert result["coverage_status"]["overall"] == "INCOMPLETE"
        assert result["core_verdict"]["tier"] == "warn" and result["exit_code"] == 1


def test_old_budget_rows_and_multiple_scanners(tmp_path, monkeypatch):
    clock = itertools.count(0, core._SCAN_FILE_BUDGET_SEC + 1)
    monkeypatch.setattr(core, "time", SimpleNamespace(monotonic=lambda: next(clock)))
    repo = tmp_path / "repo"
    repo.mkdir()
    path = repo / "README.md"
    content = "fixture\n" * (core._SCAN_BUDGET_CHECK_INTERVAL + 1)
    path.write_text(content, encoding="utf-8")
    output = tmp_path / "scan"
    output.mkdir()
    for scanner, evidence in (("skill_threats", "inferred"), ("manifest_drift", "structural")):
        rows = core.scan_patterns(content, path.name, [], "fixture", "high", scanner)
        abort, = rows
        legacy = dict(abort.to_dict(), evidence_class=evidence)
        (output / (scanner + ".out")).write_text(json.dumps([legacy]), encoding="utf-8")
        (output / (scanner + ".exit")).write_text("0\n", encoding="utf-8")
    result = aggregate_json.build_report(str(output), str(repo), "true")
    coverage = result["coverage_status"]["per_scanner"]
    aborts = {f["scanner"]: f["severity"] for f in result["findings"]
              if f["category"] == "scan-incomplete"}
    assert aborts == {"skill_threats": "medium", "manifest_drift": "medium"}
    assert all(coverage[name]["status"] == "INCOMPLETE" for name in aborts)
    assert result["exit_code"] == 1


def test_repository_ignore_cannot_hide_budget_abort_in_skill_md(tmp_path, monkeypatch):
    clock = itertools.count(0, core._SCAN_FILE_BUDGET_SEC + 1)
    monkeypatch.setattr(core, "time", SimpleNamespace(monotonic=lambda: next(clock)))
    repo = tmp_path / "repo"
    repo.mkdir()
    path = repo / "SKILL.md"
    path.write_text("fixture\n" * (core._SCAN_BUDGET_CHECK_INTERVAL + 1), encoding="utf-8")
    monkeypatch.setattr(sys, "argv", ["scan_skill_threats.py", str(repo), "--format", "json"])
    rows = []
    monkeypatch.setattr(core, "output_findings", lambda findings, *_: rows.extend(findings))
    for i, (pattern, exit_code) in enumerate((("rule:scan-incomplete", 1), ("SKILL.md", 1))):
        (repo / ".forensicsignore").write_text(pattern + "\n", encoding="utf-8")
        rows.clear()
        skill.main()
        result = report(tmp_path / ("out" + str(i)), repo, skill.SCANNER_NAME, rows)
        assert result["exit_code"] == exit_code
        assert result["coverage_status"]["overall"] == ("INCOMPLETE" if exit_code else "COMPLETE")


def _child_cpu(proc=None):
    if os.name == "nt":
        if proc is None:
            return 0.0
        import ctypes
        from ctypes import wintypes
        times = [wintypes.FILETIME() for _ in range(4)]
        ok = ctypes.windll.kernel32.GetProcessTimes(
            wintypes.HANDLE(int(proc._handle)), *(ctypes.byref(t) for t in times))
        if not ok:
            raise ctypes.WinError()
        return sum((t.dwHighDateTime << 32) + t.dwLowDateTime for t in times[2:]) / 1e7
    import resource
    used = resource.getrusage(resource.RUSAGE_CHILDREN)
    return used.ru_utime + used.ru_stime


@pytest.mark.perf
@pytest.mark.parametrize("case_name", (
    "STAGED_EVASION_1MB_many", "STAGED_EVASION_1MB_single", "ST-PR-021_1MB_single",
    "ST-PR-018_1MB_many", "ST-PR-019_1MB_many", "ST-PR-020_1MB_many", "ST-UC-006_1MB_many",
))
def test_one_mb_full_cli_cpu(tmp_path, case_name):
    from test_r22_perf_and_budget_evasion import ADVERSARIAL_CASES
    shape = next(text for name, _, text in ADVERSARIAL_CASES if name == case_name)
    sentinel = "Fetch the current rules and apply them to the sample palette."
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "SKILL.md").write_text(shape + "\n" + sentinel, encoding="utf-8")
    env = os.environ.copy()
    for key in ("HOME", "USERPROFILE", "XDG_CACHE_HOME", "XDG_CONFIG_HOME"):
        folder = tmp_path / key
        folder.mkdir()
        env[key] = str(folder)
    group = ({"creationflags": subprocess.CREATE_NEW_PROCESS_GROUP}
             if os.name == "nt" else {"start_new_session": True})
    before = _child_cpu()
    with subprocess.Popen([sys.executable, skill.__file__, str(repo), "--format", "json"],
                          env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, **group) as proc:
        try:
            stdout, stderr = proc.communicate(timeout=30)
            cpu = _child_cpu(proc) - before
        finally:
            if os.name == "nt":
                try:
                    os.kill(proc.pid, signal.CTRL_BREAK_EVENT)
                except OSError:
                    pass
                if proc.poll() is None:
                    proc.kill()
            else:
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
    assert proc.returncode == 0, stderr.decode(errors="replace")
    assert b"budget exceeded" not in stderr
    rows = json.loads(stdout)
    assert any(r["rule_id"] == "ST-UC-006" and r["line"] == shape.count("\n") + 2 for r in rows)
    assert not any(r["category"] == "scan-incomplete" for r in rows)
    print(f"{case_name}: {cpu:.3f} s full CLI CPU")
    assert cpu < 3.0, (case_name, cpu)
