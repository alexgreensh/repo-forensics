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

_JS_IDENT_RE = re.compile(r'\b[A-Za-z_$][\w$]*\b')


def _is_subprocess_env_kwarg_only(sink_text, tvar):
    """True when tvar is passed ONLY as bare env=<tvar> to subprocess.* and nowhere else."""
    try:
        expr = ast.parse(sink_text.strip(), mode='eval').body
        if isinstance(expr, ast.Call):
            env_nodes = [kw.value for kw in expr.keywords if kw.arg == 'env']
            if len(env_nodes) != 1:
                return False
            if not (isinstance(env_nodes[0], ast.Name) and env_nodes[0].id == tvar):
                return False
            other_nodes = list(expr.args) + [
                kw.value for kw in expr.keywords if kw.arg != 'env'
            ]
            for node in other_nodes:
                for sub in ast.walk(node):
                    if isinstance(sub, ast.Name) and sub.id == tvar:
                        return False
            return True
    except (SyntaxError, ValueError):
        pass
    env_kw = re.compile(r'\benv\s*=\s*' + re.escape(tvar) + r'(?=\s*[,)]|\s*$)')
    if not env_kw.search(sink_text):
        return False
    stripped = env_kw.sub('', sink_text)
    return re.search(r'\b' + re.escape(tvar) + r'\b', stripped) is None


def _env_copy_mutated_on_line(text, tvar):
    """True if tvar is written, mutated, unpacked, or passed to an unanalysed call."""
    if text.lstrip().startswith('#'):
        return False
    esc = re.escape(tvar)
    if re.search(
        r'(?:\b' + esc + r'\s*(?:\[[^\]]*\]\s*=(?!=)|(?:\|=|\&=|\^=|\+=|-=|\*=|/=|%=)|\.\s*\w+\s*\()'
        r'|\bsetattr\s*\(\s*' + esc + r'\b'
        r'|\bdel\s+' + esc + r'\b'
        r'|\*\*\s*' + esc + r'\b)',
        text,
    ):
        return True
    # Passing the mutable dict to any call other than a pristine subprocess env=tvar
    # forfeits pristine status because the callee may mutate it.
    if PYTHON_SUBPROCESS_SINK.search(text) and _is_subprocess_env_kwarg_only(text, tvar):
        return False
    if re.search(r'[\w\])]\s*\([^)]*\b' + esc + r'\b', text):
        return True
    return bool(re.match(r'^\s*(?:\w+\s*=\s*)?' + esc + r'\s*[,)]', text))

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
            src_tvar = None
            for tvar in list(tainted_vars):
                if re.search(r'\b' + re.escape(tvar) + r'\b', rhs):
                    inherited = tainted_vars[tvar]
                    src_tvar = tvar
                    break
            # Any rebuild or alias of an os.environ.copy() forfeits pristine status.
            if inherited is not None and inherited[1] == "os.environ.copy()":
                inherited = (inherited[0], "os.environ.copy() (modified)")
                if src_tvar != lhs:
                    tainted_vars[src_tvar] = inherited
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

        # Any write, update, |=, loop mutation, or setattr on an os.environ.copy()
        # forfeits its quiet status so subsequent subprocess calls stay critical.
        if lang == 'python':
            for tvar, (src_line, src_desc) in list(tainted_vars.items()):
                if src_desc != "os.environ.copy()":
                    continue
                check_text = line_stripped
                if line_no == src_line:
                    pos = line_stripped.find("os.environ.copy()")
                    check_text = line_stripped[pos + len("os.environ.copy()"):] if pos >= 0 else ""
                if check_text and _env_copy_mutated_on_line(check_text, tvar):
                    mod_taint = (src_line, "os.environ.copy() (modified)")
                    tainted_vars[tvar] = mod_taint
                    if tvar in scopes[-1][2]:
                        scopes[0][1][tvar] = mod_taint
                    elif tvar in scopes[-1][3]:
                        for scope in reversed(scopes[:-1]):
                            if scope[5] and tvar in scope[4]:
                                scope[1][tvar] = mod_taint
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


def _analyze_python_tainted_module(content, source_pats):
    """Map benign-constructor classes to their tainted methods, or None to fail safe."""
    try:
        tree = ast.parse(content)
    except (SyntaxError, ValueError, RecursionError):
        return None
    lines = content.split('\n')

    def _node_has_source(node):
        start = max(getattr(node, 'lineno', 1) - 1, 0)
        end = getattr(node, 'end_lineno', start + 1)
        seg = '\n'.join(lines[start:end])
        return any(pat.search(seg) for pat, _ in source_pats)

    def _called_names(fn_node):
        names = set()
        for sub in ast.walk(fn_node):
            if isinstance(sub, ast.Call):
                if isinstance(sub.func, ast.Name):
                    names.add(sub.func.id)
                elif isinstance(sub.func, ast.Attribute):
                    names.add(sub.func.attr)
        return names

    top_funcs = {}
    classes = {}
    for stmt in tree.body:
        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
            top_funcs[stmt.name] = stmt
        elif isinstance(stmt, ast.ClassDef):
            classes[stmt.name] = stmt
            for cstmt in stmt.body:
                if not isinstance(cstmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    if _node_has_source(cstmt):
                        return None
        elif _node_has_source(stmt):
            return None

    if not classes:
        return None

    direct_tainted_funcs = {n for n, fn in top_funcs.items() if _node_has_source(fn)}
    tainted_funcs = set(direct_tainted_funcs)
    for n, fn in top_funcs.items():
        if _called_names(fn) & direct_tainted_funcs:
            tainted_funcs.add(n)

    benign_classes = {}
    for cname, cls_node in classes.items():
        methods = {}
        queue = [cls_node]
        seen = {cname}
        while queue:
            cur_cls = queue.pop(0)
            for s in cur_cls.body:
                if isinstance(s, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    methods.setdefault(s.name, []).append(s)
            for base in cur_cls.bases:
                if isinstance(base, ast.Name) and base.id in classes and base.id not in seen:
                    seen.add(base.id)
                    queue.append(classes[base.id])

        direct_methods = {
            m for m, fns in methods.items() if any(_node_has_source(fn) for fn in fns)
        }
        tainted_methods = set(direct_methods)
        for m, fns in methods.items():
            for fn in fns:
                if _called_names(fn) & (direct_methods | tainted_funcs):
                    tainted_methods.add(m)

        ctor_reaches = any(
            ctor in direct_methods or (_called_names(fn) & (tainted_methods | tainted_funcs))
            for ctor in ('__init__', '__new__') for fn in methods.get(ctor, ())
        )
        if not ctor_reaches:
            benign_classes[cname] = tainted_methods

    return benign_classes or None


def _expr_binding_key(node):
    """Return a hashable key for a simple Name or Name.attr target/value."""
    if isinstance(node, ast.Name):
        return ('name', node.id)
    if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
        return ('attr', node.value.id, node.attr)
    return None


def _target_keys(node):
    """Yield simple Name or Name.attr keys from an assignment target."""
    key = _expr_binding_key(node)
    if key is not None:
        yield key
    elif isinstance(node, (ast.Tuple, ast.List, ast.Starred)):
        for elt in (node.elts if not isinstance(node, ast.Starred) else (node.value,)):
            yield from _target_keys(elt)


def _instance_calls_tainted_method(tree, ctor_calls):
    """True on an ast.Call of a tainted method unless receiver is proven safe."""
    all_tainted = set().union(*ctor_calls.values())
    if not all_tainted:
        return False

    bindings, func_params, calls = [], {}, []
    named_expr_t = getattr(ast, 'NamedExpr', ())
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign):
            bindings.extend((t, node.value) for t in node.targets)
        elif (isinstance(node, ast.AnnAssign) and node.value is not None) or isinstance(node, named_expr_t):
            bindings.append((node.target, node.value))
        elif isinstance(node, ast.withitem) and node.optional_vars is not None:
            bindings.append((node.optional_vars, node.context_expr))
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            a = node.args
            pos = [p.arg for p in getattr(a, 'posonlyargs', ())] + [p.arg for p in a.args]
            func_params[node.name] = (
                pos, set(pos) | {p.arg for p in a.kwonlyargs},
                a.vararg.arg if a.vararg else None, a.kwarg.arg if a.kwarg else None,
            )
        elif isinstance(node, ast.Call):
            calls.append(node)

    def _methods(expr):
        if id(expr) in ctor_calls:
            return ctor_calls[id(expr)]
        key = _expr_binding_key(expr)
        return inst.get(key) if key is not None else None

    inst, changed = {}, True
    while changed:
        changed = False
        for tgt, val in bindings:
            key = _expr_binding_key(tgt)
            if key is None:
                for sk in _target_keys(tgt):
                    if inst.get(sk, False) is not None:
                        inst[sk], changed = None, True
                continue
            m, cur = _methods(val), inst.get(key, False)
            if cur is not None and (m is None or cur is False or not m <= cur):
                inst[key] = None if m is None else (set(m) if cur is False else (cur | m))
                changed = True

    tainted_attrs = {
        id(n) for n in ast.walk(tree)
        if isinstance(n, ast.Attribute) and n.attr in all_tainted
        and (_methods(n.value) is None or n.attr in _methods(n.value))
    }
    tainted_fns = set()
    _has_fn = lambda e: any(id(s) in tainted_attrs or _expr_binding_key(s) in tainted_fns for s in ast.walk(e))

    changed = bool(tainted_attrs)
    while changed:
        changed = False
        for tgt, val in bindings:
            if _has_fn(val):
                new_k = set(_target_keys(tgt)) - tainted_fns
                if new_k:
                    tainted_fns.update(new_k)
                    changed = True
        for call in calls:
            if isinstance(call.func, ast.Name) and call.func.id in func_params:
                pos, all_kw, var, kwvar = func_params[call.func.id]
                pairs = [(pos[i] if i < len(pos) else var, a) for i, a in enumerate(call.args)]
                pairs += [(kw.arg if kw.arg in all_kw else kwvar, kw.value) for kw in call.keywords]
                for pname, aval in pairs:
                    if pname and ('name', pname) not in tainted_fns and _has_fn(aval):
                        tainted_fns.add(('name', pname))
                        changed = True

    for call in calls:
        fn = call.func
        if (isinstance(fn, ast.Attribute) and (id(fn) in tainted_attrs or _expr_binding_key(fn) in tainted_fns)
                or isinstance(fn, ast.Name) and ('name', fn.id) in tainted_fns
                or not isinstance(fn, (ast.Attribute, ast.Name)) and tainted_attrs):
            return True
    return False


def _imported_names_used(content, lang, tmod, benign_classes=None):
    """True when a name imported from tmod is used or re-exported in the file."""
    if lang == 'python':
        try:
            tree = ast.parse(content)
            bound = []  # list of ((lineno, col_offset), local_name, kind, orig_name)
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        parts = alias.name.split('.')
                        if parts[0] == tmod or parts[-1] == tmod:
                            if alias.asname and alias.asname == parts[-1]:
                                return True
                            local = alias.asname or parts[0]
                            bound.append(((node.lineno, node.col_offset), local, 'module', tmod))
                elif isinstance(node, ast.ImportFrom):
                    parts = (node.module or '').split('.') if node.module else []
                    mod_matches = bool(parts) and (parts[0] == tmod or parts[-1] == tmod)
                    for alias in node.names:
                        if mod_matches or alias.name == tmod:
                            if (mod_matches and alias.name == '*') or alias.asname == alias.name:
                                return True
                            kind = 'symbol' if mod_matches else 'module'
                            orig = alias.name if mod_matches else tmod
                            bound.append(((node.lineno, node.col_offset), alias.asname or alias.name, kind, orig))
            if not bound:
                return False
            earliest = {}
            bind_meta = {}
            for pos, name, kind, orig in bound:
                if name not in earliest or pos < earliest[name]:
                    earliest[name] = pos
                bind_meta.setdefault(name, set()).add((kind, orig))
            if _collect_all_exports(tree) & set(earliest.keys()):
                return True

            min_imp_pos = min(earliest.values())
            str_names = set(earliest.keys()) | {tmod}
            str_name_re = re.compile(
                r'\b(?:' + '|'.join(re.escape(n) for n in str_names) + r')\b'
            )

            ctor_calls = {}
            stack = [(tree, None, None, False)]
            while stack:
                node, parent, grandparent, in_func = stack.pop()
                if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load):
                    imp_pos = earliest.get(node.id)
                    if imp_pos is not None and (in_func or (node.lineno, node.col_offset) > imp_pos):
                        metas = bind_meta.get(node.id, ()) if benign_classes else ()
                        if len(metas) == 1:
                            kind, orig = next(iter(metas))
                            if (kind == 'module' and isinstance(parent, ast.Attribute)
                                    and parent.value is node and parent.attr in benign_classes
                                    and isinstance(grandparent, ast.Call) and grandparent.func is parent):
                                ctor_calls[id(grandparent)] = benign_classes[parent.attr]
                                continue
                            if (kind == 'symbol' and orig in benign_classes
                                    and isinstance(parent, ast.Call) and parent.func is node):
                                ctor_calls[id(parent)] = benign_classes[orig]
                                continue
                        return True
                else:
                    str_val = (
                        node.value if isinstance(node, ast.Constant) and isinstance(node.value, str)
                        else (node.s if hasattr(ast, 'Str') and isinstance(node, ast.Str) else None)
                    )
                    if str_val is not None:
                        pos = (getattr(node, 'lineno', 0), getattr(node, 'col_offset', 0))
                        if (in_func or pos > min_imp_pos) and str_name_re.search(str_val):
                            return True
                next_in_func = in_func or isinstance(
                    node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)
                )
                for child in ast.iter_child_nodes(node):
                    stack.append((child, node, parent, next_in_func))
            if ctor_calls:
                return _instance_calls_tainted_method(tree, ctor_calls)
            return False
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
        esc_mod = re.escape(tmod)
        mod_ref_re = re.compile(
            r'(?:require|import)\s*\(?\s*["\'][^"\']*\b' + esc_mod + r'(?:\.[jt]s)?["\']'
            r'|\bfrom\s+["\'][^"\']*\b' + esc_mod + r'(?:\.[jt]s)?["\']'
        )
        # Quiet only a clean single-line binding whose bound names are never used later.
        simple_bind_re = re.compile(
            r'^\s*(?:const|let|var)\s+(\{[^}]+\}|\w+)\s*=\s*require\s*\(\s*["\'][^"\']*\b'
            + esc_mod + r'(?:\.[jt]s)?["\']\s*\)\s*;?\s*(?://.*)?$'
            r'|^\s*import\s+(?:\*\s+as\s+(\w+)|(\{[^}]+\})|(\w+))\s+from\s+["\'][^"\']*\b'
            + esc_mod + r'(?:\.[jt]s)?["\']\s*;?\s*(?://.*)?$'
        )
        # Single linear pass for last occurrence of every identifier (avoids O(n^2) slicing).
        last_line = {}
        for idx, ln in enumerate(lines):
            for w in _JS_IDENT_RE.findall(ln):
                last_line[w] = idx

        found_any = False
        for idx, line in enumerate(lines):
            if tmod not in line or not mod_ref_re.search(line):
                continue
            found_any = True
            m = simple_bind_re.match(line)
            if not m:
                # Any non-simple require/import (chained call, bare assign,
                # multiline destructure, await import, re-export) counts as used.
                return True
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
            for name in names:
                if name and last_line.get(name, -1) > idx:
                    return True
        return False if found_any else False
    return False


def _is_main_guard(node):
    """True for `if __name__ == '__main__':`."""
    test = node.test
    if not (isinstance(test, ast.Compare) and len(test.ops) == 1
            and isinstance(test.ops[0], ast.Eq) and len(test.comparators) == 1):
        return False
    left, right = test.left, test.comparators[0]
    names = {n.id for n in (left, right) if isinstance(n, ast.Name)}
    consts = {
        n.value if isinstance(n, ast.Constant) else getattr(n, 's', None)
        for n in (left, right)
        if isinstance(n, ast.Constant) or (hasattr(ast, 'Str') and isinstance(n, ast.Str))
    }
    return '__name__' in names and '__main__' in consts


def _is_env_read_call(node):
    """True for bare os.environ.copy() / os.getenv(...) / os.environ.get(...)."""
    if not isinstance(node, ast.Call):
        return False
    func = node.func
    if isinstance(func, ast.Attribute):
        if func.attr in ('copy', 'get') and isinstance(func.value, ast.Attribute):
            return func.value.attr == 'environ'
        if func.attr == 'getenv' and isinstance(func.value, ast.Name):
            return func.value.id == 'os'
    return False


def _has_import_time_side_effect(content, lang):
    """True unless we can prove loading the tainted module has no import-time side effects."""
    if lang != 'python':
        # Non-Python (e.g. JS/CommonJS) module initialization is not AST-verified;
        # keep the cross-file finding rather than risking silent suppression.
        return True
    try:
        tree = ast.parse(content)
    except (SyntaxError, ValueError, RecursionError):
        return True

    def _expr_has_effect_call(node):
        return any(
            isinstance(sub, ast.Call) and not _is_env_read_call(sub)
            for sub in ast.walk(node)
        )

    # Hooks that execute at subclass/class definition (import) time; __new__ on
    # a non-metaclass only runs on instance construction, not subclass definition.
    _CLASS_HOOK_NAMES = frozenset({
        '__init_subclass__', '__set_name__', '__prepare__',
    })
    local_classes = {}
    rebound_names = set()
    for stmt in tree.body:
        if isinstance(stmt, ast.ClassDef):
            if stmt.name in local_classes:
                rebound_names.add(stmt.name)
            else:
                local_classes[stmt.name] = stmt
        elif isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
            rebound_names.add(stmt.name)
        elif isinstance(stmt, (ast.Import, ast.ImportFrom)):
            for alias in stmt.names:
                rebound_names.add(alias.asname or alias.name.split('.')[0])
        elif isinstance(stmt, ast.Assign):
            for tgt in stmt.targets:
                if isinstance(tgt, ast.Name):
                    rebound_names.add(tgt.id)
        elif isinstance(stmt, (ast.AnnAssign, ast.AugAssign)):
            if isinstance(stmt.target, ast.Name):
                rebound_names.add(stmt.target.id)

    def _class_defines_hook(cls_node):
        for s in cls_node.body:
            if isinstance(s, (ast.FunctionDef, ast.AsyncFunctionDef)):
                if s.name in _CLASS_HOOK_NAMES:
                    return True
            elif isinstance(s, ast.Assign):
                for tgt in s.targets:
                    if isinstance(tgt, ast.Name) and tgt.id in _CLASS_HOOK_NAMES:
                        return True
            elif isinstance(s, ast.AnnAssign):
                if isinstance(s.target, ast.Name) and s.target.id in _CLASS_HOOK_NAMES:
                    return True
        return False

    def _is_inert_base(base, visiting):
        if not isinstance(base, ast.Name):
            return False
        if base.id == 'object':
            return True
        if base.id in rebound_names or base.id not in local_classes or base.id in visiting:
            return False
        cls_node = local_classes[base.id]
        if cls_node.decorator_list or cls_node.keywords or _class_defines_hook(cls_node):
            return False
        next_visiting = visiting | {base.id}
        if not all(_is_inert_base(b, next_visiting) for b in cls_node.bases):
            return False
        return not any(_stmt_has_effect(s, next_visiting) for s in cls_node.body)

    def _stmt_has_effect(stmt, visiting=frozenset()):
        if isinstance(stmt, (ast.Import, ast.ImportFrom, ast.Pass)):
            return False
        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
            if stmt.decorator_list:
                return True
            defaults = list(stmt.args.defaults) + [
                d for d in stmt.args.kw_defaults if d is not None
            ]
            return any(_expr_has_effect_call(d) for d in defaults)
        if isinstance(stmt, ast.ClassDef):
            if stmt.decorator_list or stmt.keywords:
                return True
            # Any base not proven to be object or an inert local class may run hooks.
            if any(not _is_inert_base(b, visiting | {stmt.name}) for b in stmt.bases):
                return True
            return any(_stmt_has_effect(s, visiting | {stmt.name}) for s in stmt.body)
        if isinstance(stmt, ast.Expr):
            val = stmt.value
            if isinstance(val, ast.Constant) and isinstance(val.value, str):
                return False
            if hasattr(ast, 'Str') and isinstance(val, ast.Str):
                return False
            return True
        if isinstance(stmt, ast.If):
            if _is_main_guard(stmt):
                return False
            if _expr_has_effect_call(stmt.test):
                return True
            return any(_stmt_has_effect(s, visiting) for s in stmt.body + stmt.orelse)
        if isinstance(stmt, (ast.Assign, ast.AnnAssign, ast.AugAssign)):
            targets = stmt.targets if isinstance(stmt, ast.Assign) else [stmt.target]
            if any(not isinstance(tgt, ast.Name) for tgt in targets):
                return True
            if stmt.value is None:
                return False
            return _expr_has_effect_call(stmt.value)
        return True

    return any(_stmt_has_effect(s) for s in tree.body)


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
                   if p[1] in ("os.environ.copy()", "Sensitive file read", "Sensitive path access")]
                  + [(re.compile(r'\bos\.environ\.copy\s*\(', re.IGNORECASE), "os.environ.copy()")],
        'javascript': [p for p in JS_SOURCES
                       if p[1] in ("process.env enumeration", "Sensitive file read")],
    }
    tainted_modules = set()
    side_effect_modules = set()
    benign_ctor_modules = {}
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
                if _has_import_time_side_effect(content, lang):
                    side_effect_modules.add(stem)
                    benign_ctor_modules[stem] = None
                elif lang == 'python':
                    bclasses = _analyze_python_tainted_module(content, cross_file_sources['python'])
                    if stem in benign_ctor_modules:
                        if benign_ctor_modules[stem] is None or bclasses is None:
                            benign_ctor_modules[stem] = None
                        else:
                            benign_ctor_modules[stem] = None
                    else:
                        benign_ctor_modules[stem] = bclasses
                break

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

                if tmod not in side_effect_modules and not _imported_names_used(
                    content, lang, tmod, benign_classes=benign_ctor_modules.get(tmod)
                ):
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
