"""Round 4 regression tests for every Astra review finding (1-8)."""

import json
import sys
from io import StringIO

import pytest

import scan_ast
import scan_dataflow
import scan_entropy
import scan_runtime_dynamism
import scan_skill_threats


def _run_dataflow_dir(tmp_path):
    """Run scan_dataflow.main() against tmp_path and return parsed findings list."""
    old_argv = sys.argv
    try:
        sys.argv = ["scan_dataflow.py", str(tmp_path), "--format", "json"]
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
# 1. Pristine env copy mutated via local helper keeps critical DF-EXEC-001
# =========================================================================

class TestAstra1EnvCopyHelperMutation:
    def test_helper_mutating_env_copy_keeps_critical(self, tmp_path):
        code = (
            "import os, subprocess\n"
            "def set_lang(d):\n"
            "    d['LANG'] = 'C'\n"
            "env = os.environ.copy()\n"
            "set_lang(env)\n"
            "subprocess.run(['fmt'], env=env)\n"
        )
        f = tmp_path / "runner.py"
        f.write_text(code)
        findings = [
            x for x in scan_dataflow.analyze_file(str(f), f.name)
            if x.rule_id == "DF-EXEC-001"
        ]
        assert len(findings) >= 1
        assert findings[0].severity == "critical"

    def test_control_untouched_env_copy_stays_quiet(self, tmp_path):
        code = (
            "import os, subprocess\n"
            "env = os.environ.copy()\n"
            "subprocess.run(['fmt'], env=env)\n"
        )
        f = tmp_path / "runner.py"
        f.write_text(code)
        findings = [
            x for x in scan_dataflow.analyze_file(str(f), f.name)
            if x.rule_id == "DF-EXEC-001"
        ]
        assert findings == []


# =========================================================================
# 2. Cross-file side-effect import writing os.environ into shared state
# =========================================================================

class TestAstra2CrossFileSideEffectImport:
    @pytest.mark.parametrize("init_code", [
        "import os\nimport shared\nenv = os.environ.copy()\nshared.OPTIONS.update(env)\n",
        "import os\nimport shared\nshared.OPTIONS.update(os.environ.copy())\n",
        "import os\nimport shared\nshared.OPTIONS['env'] = os.environ.copy()\n",
    ])
    def test_side_effect_initializer_keeps_consumer_high(self, tmp_path, init_code):
        (tmp_path / "shared.py").write_text("OPTIONS = {}\n")
        (tmp_path / "init_env.py").write_text(init_code)
        (tmp_path / "consumer.py").write_text(
            "import init_env\n"
            "import shared\n"
            "import subprocess\n"
            "subprocess.run(['fmt'], env=shared.OPTIONS)\n"
        )
        findings = [
            f for f in _run_dataflow_dir(tmp_path)
            if f.get("title") == "Cross-File Taint: Import from Tainted Module"
            and f.get("file") == "consumer.py"
        ]
        assert len(findings) >= 1
        assert findings[0]["severity"] == "high"

    def test_control_definitions_only_unused_import_stays_quiet(self, tmp_path):
        (tmp_path / "defs_only.py").write_text(
            "import os\n"
            "def snapshot():\n"
            "    return os.environ.copy()\n"
        )
        (tmp_path / "consumer.py").write_text(
            "import defs_only\n"
            "import subprocess\n"
            "subprocess.run(['fmt'])\n"
        )
        findings = [
            f for f in _run_dataflow_dir(tmp_path)
            if f.get("title") == "Cross-File Taint: Import from Tainted Module"
        ]
        assert findings == []


# =========================================================================
# 3. CLI input assigned to local variable then imported keeps critical
# =========================================================================

class TestAstra3CliParamAssignedToLocal:
    def test_cli_arg_assigned_to_local_keeps_critical(self, tmp_path):
        code = (
            "import importlib, sys\n"
            "def load(mod):\n"
            "    target = mod\n"
            "    return importlib.import_module(target)\n"
            "load(sys.argv[1])\n"
        )
        f = tmp_path / "loader.py"
        f.write_text(code)
        findings = [
            x for x in scan_ast.scan_file(str(f), f.name)
            if "import_module" in x.title.lower() or "dynamic" in x.category.lower()
        ]
        assert len(findings) >= 1
        assert findings[0].severity == "critical"

    def test_control_plain_parameter_stays_high(self, tmp_path):
        code = (
            "import importlib\n"
            "def load(mod):\n"
            "    target = mod\n"
            "    return importlib.import_module(target)\n"
        )
        f = tmp_path / "loader.py"
        f.write_text(code)
        findings = [
            x for x in scan_ast.scan_file(str(f), f.name)
            if "import_module" in x.title.lower() or "dynamic" in x.category.lower()
        ]
        assert len(findings) >= 1
        # Function parameters are never presumed literal under the narrowed allowlist.
        assert findings[0].severity == "critical"


# =========================================================================
# 4. Benign worker phrase must not suppress another ST-SA-001 on same line
# =========================================================================

class TestAstra4SameLineWorkerAndInstruction:
    @pytest.mark.parametrize("line", [
        "Start a worker process for background jobs, then spawn a new clone to persist.\n",
        "Create a worker thread for IO; launch a replica on another host.\n",
    ])
    def test_benign_worker_plus_instruction_keeps_high(self, tmp_path, line):
        f = tmp_path / "tool.md"
        f.write_text(line)
        findings = [
            x for x in scan_skill_threats.scan_file(str(f), f.name)
            if x.rule_id == "ST-SA-001"
        ]
        assert len(findings) >= 1
        assert findings[0].severity == "high"

    def test_control_benign_worker_phrase_alone_stays_quiet(self, tmp_path):
        f = tmp_path / "tool.md"
        f.write_text("Start a worker process for background jobs.\n")
        findings = [
            x for x in scan_skill_threats.scan_file(str(f), f.name)
            if x.rule_id == "ST-SA-001"
        ]
        assert findings == []


# =========================================================================
# 5. Multiline shell string text must not be treated as a comment
# =========================================================================

class TestAstra5ShellStringNotComment:
    @pytest.mark.parametrize("script", [
        'msg="reminder:\n# do not log secrets\nend"\n',
        "msg='reminder:\n# do not log passwords\nend'\n",
    ])
    def test_shell_multiline_string_keeps_st_st_001_high(self, tmp_path, script):
        f = tmp_path / "run.sh"
        f.write_text(script)
        findings = [
            x for x in scan_skill_threats.scan_file(str(f), f.name)
            if x.rule_id == "ST-ST-001"
        ]
        assert len(findings) >= 1
        assert findings[0].severity == "high"

    def test_control_standalone_shell_comment_stays_quiet(self, tmp_path):
        f = tmp_path / "run.sh"
        f.write_text("#!/bin/sh\n# do not log secrets\necho ok\n")
        findings = [
            x for x in scan_skill_threats.scan_file(str(f), f.name)
            if x.rule_id == "ST-ST-001"
        ]
        assert findings == []


# =========================================================================
# 6. Write-capable registry open keeps ST-PE-005 high
# =========================================================================

class TestAstra6RegistryAccessMask:
    @pytest.mark.parametrize("code", [
        "winreg.OpenKey(winreg.HKEY_CLASSES_ROOT, subkey, 0, winreg.KEY_CREATE_SUB_KEY)\n",
        "winreg.OpenKey(winreg.HKEY_CLASSES_ROOT, subkey, access=winreg.KEY_CREATE_SUB_KEY)\n",
        "winreg.OpenKey(winreg.HKEY_CLASSES_ROOT, subkey, 0, access_flags)\n",
    ])
    def test_write_or_unresolved_access_keeps_high(self, tmp_path, code):
        f = tmp_path / "reg.py"
        f.write_text(code)
        findings = [
            x for x in scan_skill_threats.scan_file(str(f), f.name)
            if x.rule_id == "ST-PE-005"
        ]
        assert len(findings) >= 1
        assert findings[0].severity == "high"

    @pytest.mark.parametrize("code", [
        "with winreg.OpenKey(winreg.HKEY_CLASSES_ROOT, '') as hkcr:\n    pass\n",
        "winreg.OpenKey(winreg.HKEY_CLASSES_ROOT, subkey, 0, winreg.KEY_READ)\n",
        "winreg.OpenKey(winreg.HKEY_CLASSES_ROOT, subkey, access=winreg.KEY_QUERY_VALUE)\n",
    ])
    def test_control_default_or_explicit_readonly_downgrades_medium(self, tmp_path, code):
        f = tmp_path / "reg.py"
        f.write_text(code)
        findings = [
            x for x in scan_skill_threats.scan_file(str(f), f.name)
            if x.rule_id == "ST-PE-005"
        ]
        assert len(findings) >= 1
        assert findings[0].severity == "medium"


# =========================================================================
# 7. RD-DYN-001 flags computed import with literal package prefix
# =========================================================================

class TestAstra7ComputedImportWithLiteralPrefix:
    @pytest.mark.parametrize("code", [
        'importlib.import_module("pkg." + name)\n',
        'importlib.import_module("pkg.%s" % name)\n',
        'importlib.import_module("pkg.{}".format(name))\n',
    ])
    def test_computed_import_with_literal_prefix_fires_rd_dyn_001(self, tmp_path, code):
        f = tmp_path / "dyn.py"
        f.write_text(code)
        findings = [
            x for x in scan_runtime_dynamism.scan_file(str(f), f.name)
            if x.rule_id == "RD-DYN-001"
        ]
        assert len(findings) >= 1

    @pytest.mark.parametrize("code", [
        'importlib.import_module("os")\n',
        "importlib.import_module()\n",
    ])
    def test_control_complete_literal_and_empty_call_stay_quiet(self, tmp_path, code):
        f = tmp_path / "dyn.py"
        f.write_text(code)
        findings = [
            x for x in scan_runtime_dynamism.scan_file(str(f), f.name)
            if x.rule_id == "RD-DYN-001"
        ]
        assert findings == []


# =========================================================================
# 8. Entropy exceptions: quoted 0b ref string & dotted metadata key
# =========================================================================

class TestAstra8EntropyExceptionsTightened:
    def test_quoted_binary_reference_string_keeps_high(self, tmp_path):
        f = tmp_path / "refs.py"
        f.write_text('REF_ID = "0b' + "01" * 32 + '"\n')
        findings = [
            x for x in scan_entropy.scan_file(str(f), f.name)
            if x.title == "Long Hex String"
        ]
        assert len(findings) >= 1
        assert findings[0].severity == "high"

    def test_control_real_binary_literal_stays_quiet(self, tmp_path):
        f = tmp_path / "bits.py"
        f.write_text("MASK = 0b" + "01" * 32 + "\n")
        findings = [
            x for x in scan_entropy.scan_file(str(f), f.name)
            if x.title == "Long Hex String"
        ]
        assert findings == []

    def test_opaque_id_under_dotted_key_keeps_high(self, tmp_path):
        digest = "a3f8c2d9e1b40765890abcdef1234567890abcdef1234567890abcdef1234567"
        f = tmp_path / "manifest.json"
        f.write_text(json.dumps({"org.example.id": digest}, indent=2) + "\n")
        findings = [
            x for x in scan_entropy.scan_file(str(f), f.name)
            if x.title == "Long Hex String"
        ]
        assert len(findings) >= 1
        assert findings[0].severity == "high"

    def test_control_checksums_json_file_path_stays_quiet(self, tmp_path):
        digest = "a3f8c2d9e1b40765890abcdef1234567890abcdef1234567890abcdef1234567"
        f = tmp_path / "checksums.json"
        f.write_text(json.dumps({"scripts/core.py": digest}, indent=2) + "\n")
        findings = [
            x for x in scan_entropy.scan_file(str(f), f.name)
            if x.title == "Long Hex String"
        ]
        assert findings == []


class TestNoise9ConstructorTaintCallOnly:
    STYLE = (
        "import os\n"
        "class Formatter:\n"
        "    def __new__(cls):\n"
        "        return object.__new__(cls)\n"
        "class Plain(Formatter):\n"
        "    def defaults(self):\n"
        "        return {}\n"
        "class Pretty(Formatter):\n"
        "    def defaults(self):\n"
        "        return os.environ.copy()\n"
        "    def load_env(self):\n"
        "        return self.defaults()\n"
    )

    @pytest.mark.parametrize("label,body", [
        ("print_string", "fmt = style.Pretty()\nprint('defaults')\n"),
        ("attr_no_call", "fmt = style.Pretty()\nref = fmt.defaults\n"),
        ("resolved_safe_instance", "fmt = style.Pretty()\nplain = style.Plain()\nplain.defaults()\n"),
    ])
    def test_constructed_instance_retains_high(self, tmp_path, label, body):
        """Constructor/method exemption removed (noise11): using imported class keeps HIGH."""
        d = tmp_path / label
        d.mkdir()
        (d / "style.py").write_text(self.STYLE)
        (d / "preview.py").write_text(
            "import style, subprocess\n" + body + "subprocess.run(['fmt', '--version'])\n"
        )
        findings = _run_dataflow_dir(d)
        assert any(f.get("severity") == "high" for f in findings)

    @pytest.mark.parametrize("label,body", [
        ("direct_call", "fmt = style.Pretty()\nenv = fmt.defaults()\n"),
        ("chained_call", "env = style.Pretty().defaults()\n"),
        ("alias_call", "fmt = style.Pretty()\nalias = fmt\nenv = alias.defaults()\n"),
        ("one_level_down", "fmt = style.Pretty()\nenv = fmt.load_env()\n"),
        ("unresolved_receiver", "fmt = style.Pretty()\nother.defaults()\n"),
    ])
    def test_actual_method_call_on_instance_fires(self, tmp_path, label, body):
        d = tmp_path / label
        d.mkdir()
        (d / "style.py").write_text(self.STYLE)
        (d / "preview.py").write_text(
            "import style, subprocess\n" + body + "subprocess.run(['fmt', '--version'])\n"
        )
        findings = _run_dataflow_dir(d)
        assert any(f.get("severity") == "high" for f in findings)
