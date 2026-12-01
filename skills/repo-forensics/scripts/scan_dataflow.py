#!/usr/bin/env python3
"""
scan_dataflow.py - Lightweight Source-to-Sink Taint Tracker
Tracks sensitive data from sources (env vars, credential files)
through assignments to sinks (network calls, code execution).

Single-pass forward analysis, regex-based (not AST).
Supports Python and JavaScript/TypeScript.

Created by Alex Greenshpun
"""

import ast
import os
import re
import sys
from collections import defaultdict

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import forensics_core as core

SCANNER_NAME = "dataflow"

# === Sources: where sensitive data enters ===
PYTHON_SOURCES = [
    (re.compile(r'(\w+)\s*=\s*os\.environ\b', re.IGNORECASE), "os.environ access"),
    (re.compile(r'(\w+)\s*=\s*os\.environ\.copy\(\)', re.IGNORECASE), "os.environ.copy()"),
    (re.compile(r'(\w+)\s*=\s*os\.environ\.get\(', re.IGNORECASE), "os.environ.get()"),
    (re.compile(r'(\w+)\s*=\s*os\.environ\[', re.IGNORECASE), "os.environ[] access"),
    (re.compile(r'(\w+)\s*=\s*os\.getenv\(', re.IGNORECASE), "os.getenv() access"),
    (re.compile(r'(\w+)\s*=\s*getattr\s*\(\s*os\s*,\s*["\']environ["\']\)', re.IGNORECASE), "getattr(os, 'environ') evasion"),
    (re.compile(r'(\w+)\s*=\s*open\s*\([^)]*(?:\.env|\.ssh|\.aws|credentials|\.gnupg|\.config|\.claude|\.kiro|\.kube|\.terraform|sitemanager\.xml|recentservers\.xml|\.atomic|msal_token_cache|\.remmina|\.ovpn|\.npmrc|\.git-credentials)'), "Sensitive file read"),
    (re.compile(r'(\w+)\s*=\s*pathlib\.Path\s*\([^)]*(?:\.env|\.ssh|\.aws|credentials|\.claude|\.kiro|\.kube|\.terraform|msal_token_cache|sitemanager\.xml|\.atomic)'), "Sensitive path access"),
    (re.compile(r'(\w+)\s*=\s*dotenv\.dotenv_values\(', re.IGNORECASE), "dotenv values load"),
]

JS_SOURCES = [
    (re.compile(r'(?:const|let|var)\s+(\w+)\s*=\s*process\.env\b', re.IGNORECASE), "process.env access"),
    (re.compile(r'(?:const|let|var)\s+(\w+)\s*=\s*Object\.keys\s*\(\s*process\.env', re.IGNORECASE), "process.env enumeration"),
    (re.compile(r'(?:const|let|var)\s+(\w+)\s*=\s*(?:fs\.)?readFileSync\s*\([^)]*(?:\.env|\.ssh|\.aws|credential|\.claude|\.kiro|\.kube|\.terraform|sitemanager\.xml|\.atomic|msal_token_cache|\.npmrc|\.git-credentials)'), "Sensitive file read"),
    (re.compile(r'(?:const|let|var)\s+(\w+)\s*=\s*require\s*\(["\']dotenv["\']\)', re.IGNORECASE), "dotenv require"),
    (re.compile(r'(?:const|let|var)\s+(\w+)\s*=\s*JSON\.parse\s*\(\s*(?:fs\.)?readFileSync', re.IGNORECASE), "JSON file parse"),
]

# === Sinks: where data leaves ===
PYTHON_SINKS = [
    re.compile(r'requests\.(post|put|patch|delete)\s*\(', re.IGNORECASE),
    re.compile(r'urllib\.request\.(urlopen|Request)\s*\(', re.IGNORECASE),
    re.compile(r'http\.client\.HTTPConnection', re.IGNORECASE),
    re.compile(r'httpx\.(post|put|patch|delete|AsyncClient)\s*\(', re.IGNORECASE),
    re.compile(r'aiohttp\.ClientSession', re.IGNORECASE),
    re.compile(r'subprocess\.(run|call|Popen|check_output)\s*\(', re.IGNORECASE),
    re.compile(r'os\.system\s*\(', re.IGNORECASE),
    re.compile(r'os\.popen\s*\(', re.IGNORECASE),
    re.compile(r'\beval\s*\('),
    re.compile(r'\bexec\s*\('),
    re.compile(r'__import__\s*\(', re.IGNORECASE),
]

JS_SINKS = [
    re.compile(r'fetch\s*\(', re.IGNORECASE),
    re.compile(r'axios\.(post|put|patch|delete)\s*\(', re.IGNORECASE),
    re.compile(r'XMLHttpRequest', re.IGNORECASE),
    re.compile(r'require\s*\(["\']child_process["\']\)', re.IGNORECASE),
    re.compile(r'child_process\.(exec|spawn|execSync)\s*\(', re.IGNORECASE),
    re.compile(r'\beval\s*\('),
    re.compile(r'Function\s*\(', re.IGNORECASE),
    re.compile(r'new\s+WebSocket\s*\(', re.IGNORECASE),
]
PYTHON_NETWORK_SINKS = frozenset(PYTHON_SINKS[:5])
PYTHON_SUBPROCESS_SINK = PYTHON_SINKS[5]
JS_NETWORK_SINKS = frozenset(JS_SINKS[:3] + JS_SINKS[-1:])

_SUBSCRIPT_ASSIGN_RE = re.compile(r'^(\w+)\s*\[[^\]]+\]\s*=(?!=)\s*(.*)')
_DICT_UPDATE_RE = re.compile(r'^(\w+)\.(?:update|setdefault)\s*\((.*)\)')
_ENV_MUTATION_EXTERNAL_RE = re.compile(
    r'\b(?:open|urlopen|requests\.\w+|httpx\.\w+|urllib\.\w+)\s*\('
)
_DANGEROUS_ENV_KEY_RE = re.compile(
    r'''(?:['"](?:LD_PRELOAD|DYLD_[A-Z0-9_]*|PYTHONPATH|NODE_OPTIONS|BASH_ENV|PATH|GIT_[A-Z0-9_]*)['"]'''
    r'''|\b(?:LD_PRELOAD|DYLD_[A-Z0-9_]*|PYTHONPATH|NODE_OPTIONS|BASH_ENV|PATH|GIT_[A-Z0-9_]*)\s*=)'''
)


def _is_subprocess_env_kwarg_only(sink_text, tvar):
    """True when tvar is only passed via env=<tvar> to subprocess.* and nowhere else."""
    try:
        expr = ast.parse(sink_text.strip(), mode='eval').body
        if isinstance(expr, ast.Call):
            env_nodes = [kw.value for kw in expr.keywords if kw.arg == 'env']
            if not env_nodes:
                return False
            other_nodes = list(expr.args) + [
                kw.value for kw in expr.keywords if kw.arg != 'env'
            ]
            for node in other_nodes:
                for sub in ast.walk(node):
                    if isinstance(sub, ast.Name) and sub.id == tvar:
                        return False
            return any(
                isinstance(sub, ast.Name) and sub.id == tvar
                for env_node in env_nodes for sub in ast.walk(env_node)
            )
    except (SyntaxError, ValueError):
        pass
    env_kw = re.compile(r'\benv\s*=\s*' + re.escape(tvar) + r'\b')
    if not env_kw.search(sink_text):
        return False
    stripped = env_kw.sub('', sink_text)
    return re.search(r'\b' + re.escape(tvar) + r'\b', stripped) is None

# === Assignment tracking ===
ASSIGN_PATTERN = re.compile(r'(?:(?:const|let|var)\s+)?(\w+)\s*=(?!=)\s*(.*)')
TAINT_PROPAGATORS = [
    re.compile(r'base64\.(b64encode|encode|urlsafe_b64encode)\s*\(', re.IGNORECASE),
    re.compile(r'json\.dumps\s*\(', re.IGNORECASE),
    re.compile(r'str\s*\(', re.IGNORECASE),
    re.compile(r'\.encode\s*\(', re.IGNORECASE),
    re.compile(r'Buffer\.from\s*\(', re.IGNORECASE),
    re.compile(r'btoa\s*\(', re.IGNORECASE),
    re.compile(r'JSON\.stringify\s*\(', re.IGNORECASE),
    re.compile(r'encodeURIComponent\s*\(', re.IGNORECASE),
]


def detect_language(rel_path):
    ext = os.path.splitext(rel_path)[1].lower()
    if ext in ('.py',):
        return 'python'
    elif ext in ('.js', '.ts', '.jsx', '.tsx', '.mjs', '.cjs'):
        return 'javascript'
    return None


class _ScopeBindings(ast.NodeVisitor):
    def __init__(self):
        self.globals = set()
        self.nonlocals = set()
        self.locals = set()

    def visit_Global(self, node):
        self.globals.update(node.names)

    def visit_Nonlocal(self, node):
        self.nonlocals.update(node.names)

    def visit_Name(self, node):
        if isinstance(node.ctx, ast.Store):
            self.locals.add(node.id)

    def visit_FunctionDef(self, node):
        self.locals.add(node.name)

    visit_AsyncFunctionDef = visit_FunctionDef
    visit_ClassDef = visit_FunctionDef


def analyze_file(file_path, rel_path):
    """Single-pass forward taint analysis on one file."""
    lang = detect_language(rel_path)
    if lang is None:
        return []

    try:
        with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
            lines = f.readlines()
    except (OSError, UnicodeDecodeError):
        return []

    sources = PYTHON_SOURCES if lang == 'python' else JS_SOURCES
    sinks = PYTHON_SINKS if lang == 'python' else JS_SINKS
    network_sinks = PYTHON_NETWORK_SINKS if lang == 'python' else JS_NETWORK_SINKS

    tainted_vars = {}  # var_name -> (source_line, source_desc)
    scope_starts = defaultdict(list)
    if lang == 'python':
        try:
            tree = ast.parse(''.join(lines))
            for node in ast.walk(tree):
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                    bindings = _ScopeBindings()
                    for stmt in node.body:
                        bindings.visit(stmt)
                    params = set()
                    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                        args = node.args
                        params.update(a.arg for a in args.posonlyargs + args.args + args.kwonlyargs)
                        params.update(a.arg for a in (args.vararg, args.kwarg) if a)
                    bindings.locals.update(params)
                    scope_starts[node.lineno].append((
                        node.end_lineno, bindings.globals, bindings.nonlocals,
                        bindings.locals, params, isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)),
                    ))
        except (SyntaxError, ValueError, RecursionError, MemoryError):
            pass
    scopes = [(float('inf'), tainted_vars, set(), set(), set(), False)]
    findings = []

    for i, line in enumerate(lines):
        line_stripped = line.strip()
        line_no = i + 1
        if lang == 'python':
            while len(scopes) > 1 and line_no > scopes[-1][0]:
                scopes.pop()
            for end_line, global_names, nonlocal_names, local_names, params, is_function in sorted(
                scope_starts.get(line_no, []), key=lambda item: item[0], reverse=True,
            ):
                scoped_taints = scopes[-1][1].copy()
                for param in params:
                    scoped_taints.pop(param, None)
                scopes.append((end_line, scoped_taints, global_names, nonlocal_names, local_names, is_function))
            tainted_vars = scopes[-1][1]

        # Bound regex backtracking by TRUNCATING, never skipping: dropping the
        # line entirely lets a payload hide behind 10k characters of padding.
        line_stripped = core.clip_line(line_stripped)

        # Reassignment ends the old value's taint unless the RHS carries it.
        assign_m = ASSIGN_PATTERN.match(line_stripped)
        if assign_m:
            lhs = assign_m.group(1)
            rhs = assign_m.group(2)
            inherited = None
            for tvar in tainted_vars:
                if re.search(r'\b' + re.escape(tvar) + r'\b', rhs):
                    inherited = tainted_vars[tvar]
                    break
            targets = [tainted_vars]
            if lang == 'python' and lhs in scopes[-1][2]:
                targets.append(scopes[0][1])
            elif lang == 'python' and lhs in scopes[-1][3]:
                for scope in reversed(scopes[:-1]):
                    if scope[5] and lhs in scope[4]:
                        targets.append(scope[1])
                        break
            for target in targets:
                if inherited is None:
                    target.pop(lhs, None)
                else:
                    target[lhs] = inherited

        # Check if line introduces a tainted source
        for source_pat, source_desc in sources:
            m = source_pat.search(line_stripped)
            if m:
                var_name = m.group(1)
                tainted_vars[var_name] = (line_no, source_desc)
                if lang == 'python' and var_name in scopes[-1][2]:
                    scopes[0][1][var_name] = tainted_vars[var_name]
                elif lang == 'python' and var_name in scopes[-1][3]:
                    for scope in reversed(scopes[:-1]):
                        if scope[5] and var_name in scope[4]:
                            scope[1][var_name] = tainted_vars[var_name]
                            break

        # Track mutations of an os.environ.copy() dict from dangerous env keys,
        # non-copy tainted vars, or external values.
        if lang == 'python':
            mut_m = _SUBSCRIPT_ASSIGN_RE.match(line_stripped) or _DICT_UPDATE_RE.match(line_stripped)
            if mut_m:
                mut_var, mut_rhs = mut_m.group(1), mut_m.group(2)
                if mut_var in tainted_vars and tainted_vars[mut_var][1] == "os.environ.copy()":
                    new_taint = None
                    if _DANGEROUS_ENV_KEY_RE.search(line_stripped):
                        new_taint = (line_no, "dangerous env var injection")
                    else:
                        for tvar, (src_line, src_desc) in list(tainted_vars.items()):
                            if src_desc != "os.environ.copy()" and re.search(r'\b' + re.escape(tvar) + r'\b', mut_rhs):
                                new_taint = (src_line, src_desc)
                                break
                        if new_taint is None and _ENV_MUTATION_EXTERNAL_RE.search(mut_rhs):
                            new_taint = (line_no, "external input into env")
                    if new_taint is not None:
                        tainted_vars[mut_var] = new_taint
                        if mut_var in scopes[-1][2]:
                            scopes[0][1][mut_var] = new_taint
                        elif mut_var in scopes[-1][3]:
                            for scope in reversed(scopes[:-1]):
                                if scope[5] and mut_var in scope[4]:
                                    scope[1][mut_var] = new_taint
                                    break

        # Check if any tainted variable reaches a sink
        sink_text = assign_m.group(2) if assign_m else line_stripped
        for sink_pat in sinks:
            if sink_pat.search(sink_text):
                for tvar, (src_line, src_desc) in tainted_vars.items():
                    if re.search(r'\b' + re.escape(tvar) + r'\b', sink_text):
                        if (sink_pat is PYTHON_SUBPROCESS_SINK
                                and src_desc == "os.environ.copy()"
                                and _is_subprocess_env_kwarg_only(sink_text, tvar)):
                            continue
                        findings.append(core.Finding(
                            scanner=SCANNER_NAME,
                            severity="critical",
                            title="Tainted Data Reaches Sink",
                            description=f"Variable '{tvar}' (from {src_desc} at line {src_line}) flows to sink",
                            file=rel_path,
                            line=line_no,
                            snippet=line_stripped[:120],
                            category="dataflow",
                            rule_id="DF-NET-001" if sink_pat in network_sinks else "DF-EXEC-001",
                        ))

    return findings


def build_import_graph(repo_path, ignore_patterns):
    """Build a simple import graph to check cross-file taint."""
    imports = defaultdict(set)  # file -> set of imported file stems

    for file_path, rel_path in core.walk_repo(repo_path, ignore_patterns, skip_binary=True):
        lang = detect_language(rel_path)
        if lang is None:
            continue

        try:
            with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                # Filter mega-lines to prevent O(n^2) regex backtracking
                content = ''.join(core.clip_line(line) for line in f)
        except (OSError, UnicodeDecodeError):
            continue

        if lang == 'python':
            for m in re.finditer(r'(?:from|import)\s+([\w.]+)', content):
                imports[rel_path].add(m.group(1).split('.')[0])
        elif lang == 'javascript':
            for m in re.finditer(r'(?:require|import)\s*\(?["\']\.?\.?/?([\w/.-]+)["\']', content):
                mod = m.group(1).split('/')[-1].replace('.js', '').replace('.ts', '')
                imports[rel_path].add(mod)

    return imports


def _collect_all_exports(tree):
    """Return string names listed in __all__ assignments or mutations."""
    exported = set()
    _str_types = (ast.Constant,) + ((ast.Str,) if hasattr(ast, 'Str') else ())

    def _add_strings(expr):
        for sub in ast.walk(expr):
            if isinstance(sub, ast.Constant) and isinstance(sub.value, str):
                exported.add(sub.value)
            elif hasattr(ast, 'Str') and isinstance(sub, ast.Str):
                exported.add(sub.s)

    for node in ast.walk(tree):
        if isinstance(node, ast.Assign):
            if any(isinstance(t, ast.Name) and t.id == '__all__' for t in node.targets):
                _add_strings(node.value)
        elif isinstance(node, ast.AugAssign):
            if isinstance(node.target, ast.Name) and node.target.id == '__all__':
                _add_strings(node.value)
        elif isinstance(node, ast.Call):
            if (isinstance(node.func, ast.Attribute)
                    and isinstance(node.func.value, ast.Name)
                    and node.func.value.id == '__all__'
                    and node.func.attr in ('append', 'extend')):
                for arg in node.args:
                    _add_strings(arg)
    return exported


def _imported_names_used(content, lang, tmod):
    """True when a name imported from tmod is used or re-exported in the file."""
    if lang == 'python':
        try:
            tree = ast.parse(content)
            bound = []  # list of ((lineno, col_offset), name)
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        parts = alias.name.split('.')
                        if parts[0] == tmod or parts[-1] == tmod:
                            if alias.asname and alias.asname == parts[-1]:
                                return True
                            bound.append(((node.lineno, node.col_offset), alias.asname or parts[0]))
                elif isinstance(node, ast.ImportFrom):
                    mod = node.module or ''
                    parts = mod.split('.') if mod else []
                    mod_matches = bool(parts) and (parts[0] == tmod or parts[-1] == tmod)
                    for alias in node.names:
                        if mod_matches:
                            if alias.name == '*':
                                return True
                            if alias.asname == alias.name:
                                return True
                            bound.append(((node.lineno, node.col_offset), alias.asname or alias.name))
                        elif alias.name == tmod:
                            if alias.asname == alias.name:
                                return True
                            bound.append(((node.lineno, node.col_offset), alias.asname or alias.name))
            if not bound:
                return False
            earliest = {}
            for pos, name in bound:
                if name not in earliest or pos < earliest[name]:
                    earliest[name] = pos
            if _collect_all_exports(tree) & set(earliest.keys()):
                return True

            def _has_load(node, in_func=False):
                if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load):
                    imp_pos = earliest.get(node.id)
                    if imp_pos is not None:
                        if in_func or (node.lineno, node.col_offset) > imp_pos:
                            return True
                next_in_func = in_func or isinstance(
                    node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)
                )
                for child in ast.iter_child_nodes(node):
                    if _has_load(child, next_in_func):
                        return True
                return False

            return _has_load(tree)
        except (SyntaxError, ValueError, RecursionError):
            lines = content.split('\n')
            for idx, line in enumerate(lines):
                m = re.search(r'\b(?:from|import)\s+[\w.]*\b' + re.escape(tmod) + r'\b', line)
                if m:
                    rest = line[m.end():] + '\n' + '\n'.join(lines[idx + 1:])
                    if re.search(r'\b' + re.escape(tmod) + r'\b', rest):
                        return True
            return False

    if lang == 'javascript':
        lines = content.split('\n')
        for idx, line in enumerate(lines):
            if tmod not in line:
                continue
            if re.search(
                r'(?:export\s+(?:\*|\{[^}]+\})\s+from\s+["\'][^"\']*'
                + re.escape(tmod) + r'(?:\.[jt]s)?["\']'
                r'|module\.exports\s*=\s*require\s*\(\s*["\'][^"\']*'
                + re.escape(tmod) + r'(?:\.[jt]s)?["\']\s*\))',
                line,
            ):
                return True
            m = re.search(
                r'(?:(?:const|let|var)\s+(\{[^}]+\}|\w+)\s*=\s*require\s*\(\s*["\'][^"\']*'
                + re.escape(tmod) + r'(?:\.[jt]s)?["\']\s*\)'
                r'|import\s+(?:\*\s+as\s+(\w+)|(\{[^}]+\})|(\w+))\s+from\s+["\'][^"\']*'
                + re.escape(tmod) + r'(?:\.[jt]s)?["\'])',
                line,
            )
            if not m:
                continue
            raw_bind = next((g for g in m.groups() if g), '')
            names = []
            if raw_bind.startswith('{'):
                for part in raw_bind.strip('{}').split(','):
                    part = part.strip()
                    if not part:
                        continue
                    if ' as ' in part:
                        names.append(part.split(' as ')[-1].strip())
                    elif ':' in part:
                        names.append(part.split(':')[-1].strip())
                    else:
                        names.append(part)
            elif raw_bind:
                names.append(raw_bind.strip())
            rest = line[m.end():] + '\n' + '\n'.join(lines[idx + 1:])
            for name in names:
                if name and re.search(r'\b' + re.escape(name) + r'\b', rest):
                    return True
        return False
    return False


def main():
    args = core.parse_common_args(sys.argv, "Dataflow Taint Tracker")
    repo_path = args.repo_path

    core.emit_status(args.format, f"[*] Running dataflow analysis on {repo_path}...")

    ignore_patterns = core.load_ignore_patterns(repo_path)
    all_findings = []

    # Per-file taint analysis
    file_findings = {}
    for file_path, rel_path in core.walk_repo(repo_path, ignore_patterns, skip_binary=True):
        findings = analyze_file(file_path, rel_path)
        if findings:
            file_findings[rel_path] = findings
            all_findings.extend(findings)

    # Cross-file: if file A has tainted sources and file B imports A and has sinks
    import_graph = build_import_graph(repo_path, ignore_patterns)
    # Only STRONG sources taint a whole module cross-file. Whole-env capture,
    # env enumeration, and credential-file reads are rare outside exfiltration;
    # bare process.env reads, dotenv, and JSON config parses are ubiquitous in
    # legitimate server code and mass-flagged clean packages.
    cross_file_sources = {
        'python': [p for p in PYTHON_SOURCES
                   if p[1] in ("os.environ.copy()", "Sensitive file read", "Sensitive path access")],
        'javascript': [p for p in JS_SOURCES
                       if p[1] in ("process.env enumeration", "Sensitive file read")],
    }
    tainted_modules = set()
    for file_path, rel_path in core.walk_repo(repo_path, ignore_patterns, skip_binary=True):
        lang = detect_language(rel_path)
        if lang is None:
            continue
        try:
            with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                # Filter mega-lines to prevent O(n^2) regex backtracking
                content = ''.join(core.clip_line(line) for line in f)
        except (OSError, UnicodeDecodeError):
            continue

        for source_pat, _ in cross_file_sources[lang]:
            if source_pat.search(content):
                stem = os.path.splitext(os.path.basename(rel_path))[0]
                tainted_modules.add(stem)

    for rel_path, imported_modules in import_graph.items():
        for tmod in tainted_modules:
            if tmod in imported_modules:
                # Check if this file has sinks
                file_path_full = os.path.join(repo_path, rel_path)
                lang = detect_language(rel_path)
                if lang is None:
                    continue
                sinks = PYTHON_SINKS if lang == 'python' else JS_SINKS
                try:
                    with open(file_path_full, 'r', encoding='utf-8', errors='ignore') as f:
                        # Filter mega-lines to prevent O(n^2) regex backtracking
                        content = ''.join(core.clip_line(line) for line in f)
                except (OSError, UnicodeDecodeError):
                    continue

                if not _imported_names_used(content, lang, tmod):
                    continue

                content_lines = content.split('\n')
                for sink_pat in sinks:
                    m = sink_pat.search(content)
                    if m:
                        line_no = content[:m.start()].count('\n') + 1
                        snippet = content_lines[line_no - 1].strip()[:120] if line_no <= len(content_lines) else ""
                        all_findings.append(core.Finding(
                            scanner=SCANNER_NAME,
                            severity="high",
                            title="Cross-File Taint: Import from Tainted Module",
                            description=f"File imports from '{tmod}' (which accesses sensitive data) and contains sinks",
                            file=rel_path,
                            line=line_no,
                            snippet=snippet,
                            category="dataflow"
                        ))
                        break  # One finding per file per tainted module

    core.output_findings(all_findings, args.format, SCANNER_NAME)


if __name__ == "__main__":
    main()
