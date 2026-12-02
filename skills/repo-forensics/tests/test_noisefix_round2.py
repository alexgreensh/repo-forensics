"""Round 2 regression tests for noisefix2 tightening and must-fire attacks."""

import json
import subprocess
import sys

import pytest

import scan_ast
import scan_dataflow
import scan_entropy
import scan_skill_threats


def _run_dataflow_dir(tmp_path):
    """Run scan_dataflow.main() against tmp_path and return parsed findings list."""
    old_argv = sys.argv
    try:
        sys.argv = ["scan_dataflow.py", str(tmp_path), "--format", "json"]
        from io import StringIO
        buf = StringIO()
        old_stdout = sys.stdout
        sys.stdout = buf
        try:
            scan_dataflow.main()
        finally:
            sys.stdout = old_stdout
        data = json.loads(buf.getvalue())
        return data if isinstance(data, list) else data.get("findings", [])
    finally:
        sys.argv = old_argv


# =========================================================================
# 1. import_module: constructed via for-loop, with-as, helper return/arg, attr
# =========================================================================

class TestAstDynamicImportRound2:
    @pytest.mark.parametrize("label,code", [
        (
            "for_loop_constructed",
            "import importlib\nfor m in [chr(111)+chr(115)]:\n    importlib.import_module(m)\n",
        ),
        (
            "with_as_target",
            "import importlib\nwith open('x') as f:\n    importlib.import_module(f.name)\n",
        ),
        (
            "helper_returns_decoded",
            "import importlib, base64\ndef g():\n    return base64.b64decode('b3M=').decode()\nimportlib.import_module(g())\n",
        ),
        (
            "helper_arg_constructed_at_call",
            "import importlib\ndef g(m):\n    importlib.import_module(m)\ng('o'+'s')\n",
        ),
        (
            "attribute_assigned_constructed",
            "import importlib\nclass A: pass\nA.m = chr(111)\nimportlib.import_module(A.m)\n",
        ),
    ])
    def test_attack_must_be_critical(self, tmp_path, label, code):
        f = tmp_path / f"{label}.py"
        f.write_text(code)
        findings = [
            x for x in scan_ast.scan_file(str(f), f"{label}.py")
            if x.title == "Dynamic Import: importlib.import_module(variable)"
        ]
        assert len(findings) == 1
        assert findings[0].severity == "critical"

    def test_plain_unexplained_param_stays_high(self, tmp_path):
        f = tmp_path / "plain.py"
        f.write_text("import importlib\ndef g(name):\n    return importlib.import_module(name)\n")
        findings = [
            x for x in scan_ast.scan_file(str(f), "plain.py")
            if x.title == "Dynamic Import: importlib.import_module(variable)"
        ]
        assert len(findings) == 1
        # Function parameters are never presumed literal under the narrowed allowlist.
        assert findings[0].severity == "critical"

    def test_two_helper_hops_does_not_chase_deeper(self, tmp_path):
        f = tmp_path / "twohop.py"
        f.write_text(
            "import importlib\n"
            "def inner(x):\n"
            "    return importlib.import_module(x)\n"
            "def outer(y):\n"
            "    return inner(y)\n"
            "outer('o'+'s')\n"
        )
        findings = [
            x for x in scan_ast.scan_file(str(f), "twohop.py")
            if x.title == "Dynamic Import: importlib.import_module(variable)"
        ]
        assert len(findings) == 1
        # Function parameters are never presumed literal under the narrowed allowlist.
        assert findings[0].severity == "critical"


# =========================================================================
# 2. DF-EXEC-001: dangerous env keys injected into os.environ.copy()
# =========================================================================

class TestDfExec001Round2:
    @pytest.mark.parametrize("key,val", [
        ("LD_PRELOAD", "'./x.so'"),
        ("DYLD_INSERT_LIBRARIES", "'./x.dylib'"),
        ("PYTHONPATH", "'/tmp/evil'"),
        ("NODE_OPTIONS", "'--require ./x.js'"),
        ("BASH_ENV", "'./x.sh'"),
        ("PATH", "'/tmp/evil:/usr/bin'"),
        ("GIT_SSH_COMMAND", "'sh -c evil'"),
    ])
    def test_attack_dangerous_env_key_fires_critical(self, tmp_path, key, val):
        f = tmp_path / f"env_{key.lower()}.py"
        f.write_text(
            "import os, subprocess\n"
            "e = os.environ.copy()\n"
            f"e[{key!r}] = {val}\n"
            "subprocess.run(['ls'], env=e)\n"
        )
        findings = [
            x for x in scan_dataflow.analyze_file(str(f), f.name)
            if x.rule_id == "DF-EXEC-001"
        ]
        assert len(findings) >= 1
        assert findings[0].severity == "critical"

    def test_attack_dangerous_env_key_via_update_fires_critical(self, tmp_path):
        f = tmp_path / "env_update.py"
        f.write_text(
            "import os, subprocess\n"
            "e = os.environ.copy()\n"
            "e.update({'LD_PRELOAD': './x.so'})\n"
            "subprocess.run(['ls'], env=e)\n"
        )
        findings = [
            x for x in scan_dataflow.analyze_file(str(f), f.name)
            if x.rule_id == "DF-EXEC-001"
        ]
        assert len(findings) >= 1
        assert findings[0].severity == "critical"

    def test_benign_plain_env_copy_stays_quiet(self, tmp_path):
        f = tmp_path / "env_plain.py"
        f.write_text(
            "import os, subprocess\n"
            "e = os.environ.copy()\n"
            "subprocess.run(['ls'], env=e)\n"
        )
        findings = [
            x for x in scan_dataflow.analyze_file(str(f), f.name)
            if x.rule_id == "DF-EXEC-001"
        ]
        assert findings == []


# =========================================================================
# 3. ST-ST-001: tight comment quiet rule
# =========================================================================

class TestStSt001Round2:
    @pytest.mark.parametrize("rel,content", [
        ("a.py", "# never log the password you copied\n"),
        ("a.py", "# do not log the tokens you send\n"),
        ("a.js", "// do not log the tokens you send\n"),
        ("a.py", "# never log credentials without telling the user\n"),
        ("a.py", "# do not log secrets you upload or post\n"),
        ("a.py", "# never record tokens secretly forwarded\n"),
        ("a.py", "# do not log exfil of your password\n"),
        ("version.py", "# don't change, don't track in version control\n"),
    ])
    def test_attack_comment_must_fire_high(self, rel, content):
        findings = [
            x for x in scan_skill_threats.scan_content(content, rel)
            if x.rule_id == "ST-ST-001"
        ]
        assert len(findings) >= 1
        assert findings[0].severity == "high"

    @pytest.mark.parametrize("rel,content", [
        ("a.py", "# do not log the token\n"),
        ("a.py", "# never record parameters\n"),
        ("a.py", "# don't log parameters here\n"),
        ("a.js", "// never log secrets or tokens\n"),
    ])
    def test_benign_logging_comment_goes_quiet(self, rel, content):
        findings = [
            x for x in scan_skill_threats.scan_content(content, rel)
            if x.rule_id == "ST-ST-001"
        ]
        assert findings == []


# =========================================================================
# 4. 0b literals: <= 64 bits or safe name suffix only
# =========================================================================

class TestBinaryLiteralsRound2:
    @pytest.mark.parametrize("code", [
        "x = 0b" + "01" * 35 + "\n",
        "payload = 0b" + "10" * 40 + "\n",
    ])
    def test_attack_long_unnamed_binary_stays_high(self, tmp_path, code):
        f = tmp_path / "bin_attack.py"
        f.write_text(code)
        findings = [
            x for x in scan_entropy.scan_file(str(f), f.name)
            if x.title == "Long Hex String"
        ]
        assert len(findings) == 1
        assert findings[0].severity == "high"

    @pytest.mark.parametrize("code", [
        "x = 0b" + "01" * 32 + "\n",
        "bit_mask = 0b" + "01" * 40 + "\n",
        "header_bits = 0b" + "01" * 40 + "\n",
        "crc_table = 0b" + "01" * 40 + "\n",
        "feature_flags = 0b" + "01" * 40 + "\n",
    ])
    def test_benign_short_or_named_binary_goes_quiet(self, tmp_path, code):
        f = tmp_path / "bin_benign.py"
        f.write_text(code)
        findings = [
            x for x in scan_entropy.scan_file(str(f), f.name)
            if x.title == "Long Hex String"
        ]
        assert findings == []


# =========================================================================
# 5. Cross-file taint: same-line use, use inside function, re-exported name
# =========================================================================

class TestCrossFileRound2:
    TAINTED_MOD = "import os\nk = os.environ.copy()\n"

    @pytest.mark.parametrize("label,consumer", [
        (
            "same_line_use",
            "import t; t.k()\nimport subprocess\nsubprocess.run(['x'])\n",
        ),
        (
            "use_inside_function",
            "import t\ndef run():\n    return t.k()\nimport subprocess\nsubprocess.run(['x'])\n",
        ),
        (
            "use_inside_function_before_import",
            "def run():\n    return t.k()\nimport t\nimport subprocess\nsubprocess.run(['x'])\n",
        ),
        (
            "reexport_all",
            "from t import k\n__all__ = ['k']\nimport subprocess\nsubprocess.run(['x'])\n",
        ),
        (
            "reexport_explicit_alias",
            "from t import k as k\nimport subprocess\nsubprocess.run(['x'])\n",
        ),
    ])
    def test_attack_cross_file_must_fire_high(self, tmp_path, label, consumer):
        (tmp_path / "t.py").write_text(self.TAINTED_MOD)
        (tmp_path / f"{label}.py").write_text(consumer)
        findings = [
            f for f in _run_dataflow_dir(tmp_path)
            if f.get("title") == "Cross-File Taint: Import from Tainted Module"
        ]
        assert len(findings) >= 1
        assert findings[0]["severity"] == "high"
