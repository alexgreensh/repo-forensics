#!/usr/bin/env python3
"""Launch-time payload staging checks for scan_ast and fast-path scanners.

Three narrow Python AST patterns seen in agent-tool malware that ships its
payload inside the cloned repository:

  * a real subprocess interpreter child started with '-' to read its program
    from stdin from a non-literal source, e.g. Popen([sys.executable, '-'],
    stdin=PIPE);
  * a COM server written under the current user's Classes hive
    (CreateKey/SetValue/SetValueEx under HKEY_CURRENT_USER for CLSID ... InprocServer32);
  * in-memory executable code loading through ctypes VirtualAlloc/VirtualAllocEx
    with executable protection or a subsequent executable VirtualProtect.
"""

import ast
import os
import re
import time

import forensics_core as core
from _walk_policy import ByteBudget, WalkPolicy, infer_repo_root

SCANNER_NAME = "ast_analysis"

_PROCESS_FUNCS = {'Popen', 'run', 'call', 'check_call', 'check_output'}
_INTERPRETERS = re.compile(r'^(?:python[0-9.]*|pythonw|py)(?:\.exe)?$', re.I)
_COM_HIJACK = re.compile(r'classes[\\/]+clsid[\\/]+.*inprocserver32', re.I)
_VIRTUAL_ALLOC = {'VirtualAlloc', 'VirtualAllocEx'}
_VIRTUAL_PROTECT = {'VirtualProtect', 'VirtualProtectEx'}
_WINREG_WRITE_FUNCS = {'CreateKey', 'CreateKeyEx', 'SetValue', 'SetValueEx'}
_WINREG_OPEN_FUNCS = {'OpenKey', 'OpenKeyEx'}
_HKCU_VALUE = 0x80000001
_CTYPES_LOADERS = {'windll', 'cdll', 'oledll', 'WinDLL', 'CDLL', 'OleDLL'}
_CTYPES_DLL_FACTORIES = {'WinDLL', 'CDLL', 'OleDLL', 'LoadLibrary'}
_CTYPES_DLL_CONTAINERS = {'windll', 'cdll', 'oledll'}
_NON_EXEC_PROTECT_NAMES = {
    'PAGE_NOACCESS', 'PAGE_READONLY', 'PAGE_READWRITE', 'PAGE_WRITECOPY',
}
_PY_ARG_FLAGS = {'-W', '-X'}
_LAUNCH_FAST_TOKENS = ('subprocess', 'winreg', 'ctypes')
_LAUNCH_TIME_BUDGET = 2.0
_LAUNCH_BYTE_BUDGET = 4 * 1024 * 1024
_LAUNCH_FILE_CAP = 512 * 1024
_LOCAL_MOD_CAP = 256 * 1024


class _Scope:
    """Lexical scope chain tracking imports, constants, handles, and alloc bindings."""

    def __init__(self, parent=None):
        self.parent = parent
        self.sp_modules = set()
        self.sp_funcs = {}
        self.sp_consts = {}
        self.sp_star = False
        self.sys_modules = set()
        self.sys_exec_names = set()
        self.winreg_modules = set()
        self.winreg_funcs = {}
        self.winreg_consts = {}
        self.uses_ctypes = False
        self.ctypes_modules = set()
        self.ctypes_loaders = set()
        self.local_defs = set()
        self.mod_str_vars = {}
        self.mod_int_vars = {}
        # Variable bindings in this scope (explicit entries shadow enclosing scopes).
        self.str_vars = {}
        self.int_vars = {}
        self.literal_input = {}
        self.hkcu_com_handle = {}
        self.ctypes_dll_vars = {}
        self.ctypes_func_vars = {}
        self.alloc_vars = {}

    def _walk(self):
        cur = self
        while cur is not None:
            yield cur
            cur = cur.parent

    def _in_set(self, attr, key):
        return any(key in getattr(s, attr) for s in self._walk())

    def _from_dict(self, attr, key, default=None):
        for s in self._walk():
            d = getattr(s, attr)
            if key in d:
                return d[key]
        return default

    def is_sp_module(self, name): return self._in_set('sp_modules', name)
    def get_sp_func(self, name): return self._from_dict('sp_funcs', name)
    def get_sp_const(self, name): return self._from_dict('sp_consts', name)
    def has_sp_star(self): return any(s.sp_star for s in self._walk())
    def is_sys_module(self, name): return self._in_set('sys_modules', name)
    def is_sys_exec_name(self, name): return self._in_set('sys_exec_names', name)
    def is_winreg_module(self, name): return self._in_set('winreg_modules', name)
    def get_winreg_func(self, name): return self._from_dict('winreg_funcs', name)
    def get_winreg_const(self, name): return self._from_dict('winreg_consts', name)
    def has_ctypes(self): return any(s.uses_ctypes for s in self._walk())
    def is_ctypes_module(self, name): return self._in_set('ctypes_modules', name)
    def is_ctypes_loader(self, name): return self._in_set('ctypes_loaders', name)
    def is_local_def(self, name): return self._in_set('local_defs', name)
    def get_str(self, name): return self._from_dict('str_vars', name)
    def get_int(self, name): return self._from_dict('int_vars', name)
    def get_mod_str(self, alias, attr): return self._from_dict('mod_str_vars', (alias, attr))
    def get_mod_int(self, alias, attr): return self._from_dict('mod_int_vars', (alias, attr))
    def is_literal_input(self, name): return bool(self._from_dict('literal_input', name, False))
    def is_hkcu_com_handle(self, name): return bool(self._from_dict('hkcu_com_handle', name, False))
    def is_ctypes_dll_var(self, name): return bool(self._from_dict('ctypes_dll_vars', name, False))
    def get_ctypes_func_var(self, name): return self._from_dict('ctypes_func_vars', name)
    def get_alloc_ids(self, name): return self._from_dict('alloc_vars', name, set())

    def bind_var(self, name, *, str_val=None, int_val=None, is_literal=False,
                 is_com_handle=False, is_ctypes_dll=False, ctypes_func=None,
                 alloc_ids=None):
        """Bind or shadow a variable in the current scope only."""
        self.str_vars[name] = str_val
        self.int_vars[name] = int_val
        self.literal_input[name] = is_literal
        self.hkcu_com_handle[name] = is_com_handle
        self.ctypes_dll_vars[name] = is_ctypes_dll
        self.ctypes_func_vars[name] = ctypes_func
        self.alloc_vars[name] = set(alloc_ids) if alloc_ids else set()

    def snapshot(self):
        return (
            dict(self.str_vars),
            dict(self.int_vars),
            dict(self.literal_input),
            dict(self.hkcu_com_handle),
            dict(self.ctypes_dll_vars),
            dict(self.ctypes_func_vars),
            {k: set(v) for k, v in self.alloc_vars.items()},
        )

    def restore(self, snap):
        (self.str_vars, self.int_vars, self.literal_input,
         self.hkcu_com_handle, self.ctypes_dll_vars,
         self.ctypes_func_vars, allocs) = snap
        self.str_vars = dict(self.str_vars)
        self.int_vars = dict(self.int_vars)
        self.literal_input = dict(self.literal_input)
        self.hkcu_com_handle = dict(self.hkcu_com_handle)
        self.ctypes_dll_vars = dict(self.ctypes_dll_vars)
        self.ctypes_func_vars = dict(self.ctypes_func_vars)
        self.alloc_vars = {k: set(v) for k, v in allocs.items()}

    def merge_branches(self, snaps):
        """Conservatively merge variable state across control-flow branches."""
        all_keys = lambda idx: set().union(*(s[idx].keys() for s in snaps))
        self.str_vars = {
            k: next((s[0][k] for s in snaps if s[0].get(k) is not None), None)
            for k in all_keys(0)
        }
        self.int_vars = {
            k: next((s[1][k] for s in snaps if s[1].get(k) is not None), None)
            for k in all_keys(1)
        }
        # Literal input holds only if every branch keeps it literal.
        self.literal_input = {
            k: all(s[2].get(k, self.parent.is_literal_input(k) if self.parent else False) for s in snaps)
            for k in all_keys(2)
        }
        # Taint / security-relevant bindings hold if any branch sets them.
        self.hkcu_com_handle = {
            k: any(s[3].get(k, False) for s in snaps)
            for k in all_keys(3)
        }
        self.ctypes_dll_vars = {
            k: any(s[4].get(k, False) for s in snaps)
            for k in all_keys(4)
        }
        self.ctypes_func_vars = {
            k: next((s[5][k] for s in snaps if s[5].get(k) is not None), None)
            for k in all_keys(5)
        }
        self.alloc_vars = {
            k: set().union(*(s[6].get(k, set()) for s in snaps))
            for k in all_keys(6)
        }


def _eval_str(node, scope=None, str_vars=None):
    """Return constant string value for simple literals and concatenations."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.Name):
        if scope is not None:
            return scope.get_str(node.id)
        if str_vars and node.id in str_vars:
            return str_vars[node.id]
    if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) and scope is not None:
        return scope.get_mod_str(node.value.id, node.attr)
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left = _eval_str(node.left, scope, str_vars)
        right = _eval_str(node.right, scope, str_vars)
        if left is not None and right is not None:
            return left + right
    return None


def _eval_int(node, scope=None, int_vars=None):
    """Return constant int value for literals, bitwise-ORs, and simple bindings."""
    if isinstance(node, ast.Constant) and isinstance(node.value, int) and not isinstance(node.value, bool):
        return node.value
    if isinstance(node, ast.Name):
        if scope is not None:
            return scope.get_int(node.id)
        if int_vars and node.id in int_vars:
            return int_vars[node.id]
    if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) and scope is not None:
        return scope.get_mod_int(node.value.id, node.attr)
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.BitOr):
        left = _eval_int(node.left, scope, int_vars)
        right = _eval_int(node.right, scope, int_vars)
        if left is not None and right is not None:
            return left | right
    return None


def _kw_value(call_node, name):
    for kw in call_node.keywords:
        if kw.arg == name:
            return kw.value
    return None


def _is_direct_literal_input(node):
    """True for constant str/bytes/None, constant f-string, or literal .encode()."""
    if isinstance(node, ast.Constant) and (node.value is None or isinstance(node.value, (str, bytes))):
        return True
    if isinstance(node, ast.JoinedStr):
        return all(isinstance(v, ast.Constant) for v in node.values)
    if (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
            and node.func.attr == 'encode' and _is_direct_literal_input(node.func.value)):
        return True
    return False


def _load_local_module_consts(mod_name, level, file_path, policy=None, budget=None):
    """Statically extract simple top-level int/str constants from a local sibling module.

    Honors WalkPolicy (never follows symlinks, never escapes repo root, honors
    .forensicsignore) and charges actual bytes read against budget before reading.
    """
    if not file_path or not mod_name:
        return {}, {}
    base_dir = os.path.dirname(os.path.abspath(file_path))
    if level > 1:
        for _ in range(level - 1):
            base_dir = os.path.dirname(base_dir)
    rel_parts = [p for p in mod_name.split('.') if p and p not in ('.', '..')]
    if not rel_parts:
        return {}, {}
    if policy is None:
        policy = WalkPolicy(core, infer_repo_root(file_path))
    candidates = [
        os.path.join(base_dir, *rel_parts) + '.py',
        os.path.join(base_dir, *rel_parts, '__init__.py'),
    ]
    target = next((c for c in candidates if not policy.is_excluded_file(c)), None)
    if not target:
        return {}, {}
    if budget is not None and budget.remaining() <= 0:
        return {}, {}
    try:
        if os.path.getsize(target) > _LOCAL_MOD_CAP:
            return {}, {}
        with open(target, 'rb') as f:
            if budget is not None:
                raw = budget.read(f, _LOCAL_MOD_CAP)
            else:
                raw = f.read(_LOCAL_MOD_CAP)
        src = raw.decode('utf-8', errors='ignore')
        mod_tree = ast.parse(src, filename=target)
    except (OSError, SyntaxError, ValueError, RecursionError):
        return {}, {}

    ints, strs = {}, {}
    for stmt in mod_tree.body:
        if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1 and isinstance(stmt.targets[0], ast.Name):
            name = stmt.targets[0].id
            ival = _eval_int(stmt.value, int_vars=ints)
            if ival is not None:
                ints[name] = ival
            sval = _eval_str(stmt.value, str_vars=strs)
            if sval is not None:
                strs[name] = sval
        elif isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name) and stmt.value is not None:
            name = stmt.target.id
            ival = _eval_int(stmt.value, int_vars=ints)
            if ival is not None:
                ints[name] = ival
            sval = _eval_str(stmt.value, str_vars=strs)
            if sval is not None:
                strs[name] = sval
    return ints, strs


def _is_ctypes_dll_expr(node, scope):
    """True when node refers to a ctypes DLL loader/object (e.g. ctypes.windll.kernel32)."""
    if isinstance(node, ast.Name):
        return scope.is_ctypes_dll_var(node.id)
    if isinstance(node, ast.Attribute):
        if isinstance(node.value, ast.Name) and scope.is_ctypes_loader(node.value.id):
            return True
        if (isinstance(node.value, ast.Attribute)
                and node.value.attr in _CTYPES_DLL_CONTAINERS
                and isinstance(node.value.value, ast.Name)
                and scope.is_ctypes_module(node.value.value.id)):
            return True
    if isinstance(node, ast.Call):
        fn = node.func
        if isinstance(fn, ast.Name) and scope.is_ctypes_loader(fn.id):
            return True
        if isinstance(fn, ast.Attribute) and fn.attr in _CTYPES_DLL_FACTORIES:
            if isinstance(fn.value, ast.Name) and (
                scope.is_ctypes_module(fn.value.id) or scope.is_ctypes_loader(fn.value.id)
            ):
                return True
            if (isinstance(fn.value, ast.Attribute)
                    and fn.value.attr in _CTYPES_DLL_CONTAINERS
                    and isinstance(fn.value.value, ast.Name)
                    and scope.is_ctypes_module(fn.value.value.id)):
                return True
    return False


def _is_interpreter(node, scope):
    if isinstance(node, ast.Attribute) and node.attr == 'executable':
        return isinstance(node.value, ast.Name) and scope.is_sys_module(node.value.id)
    if isinstance(node, ast.Name) and scope.is_sys_exec_name(node.id):
        return True
    sval = _eval_str(node, scope)
    if sval is not None:
        base = sval.replace('\\', '/').rsplit('/', 1)[-1]
        return bool(_INTERPRETERS.match(base))
    return False


def _is_subprocess_call(node, scope):
    f = node.func
    if isinstance(f, ast.Attribute):
        return (
            f.attr in _PROCESS_FUNCS
            and isinstance(f.value, ast.Name)
            and scope.is_sp_module(f.value.id)
        )
    if isinstance(f, ast.Name):
        if scope.is_local_def(f.id):
            return False
        if scope.get_sp_func(f.id) is not None:
            return True
        if scope.has_sp_star() and f.id in _PROCESS_FUNCS:
            return True
    return False


def _argv_reads_stdin(elts, scope):
    """Return True when interpreter argv selects '-' as the program source."""
    i = 0
    while i < len(elts):
        sval = _eval_str(elts[i], scope)
        if sval is None:
            return False
        if sval == '-':
            return True
        if sval in ('-c', '-m', '--'):
            return False
        if sval in _PY_ARG_FLAGS:
            i += 2
            continue
        if sval.startswith('-') and len(sval) > 1:
            i += 1
            continue
        return False
    return False


def _is_devnull(node, scope):
    if node is None:
        return False
    if isinstance(node, ast.Name):
        return scope.get_sp_const(node.id) == 'DEVNULL'
    if isinstance(node, ast.Attribute):
        if node.attr == 'DEVNULL' and isinstance(node.value, ast.Name):
            return scope.is_sp_module(node.value.id)
        if node.attr == 'devnull' and isinstance(node.value, ast.Name) and node.value.id == 'os':
            return True
    return False


def _is_literal_input(node, scope):
    """True for constant str/bytes/None, literal variable bindings in scope, or .encode()."""
    if _is_direct_literal_input(node):
        return True
    if isinstance(node, ast.Name) and scope.is_literal_input(node.id):
        return True
    if (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
            and node.func.attr == 'encode' and _is_literal_input(node.func.value, scope)):
        return True
    return False


def _has_dynamic_stdin(node, scope):
    """True when stdin or input= supplies non-literal program text to the child."""
    input_val = _kw_value(node, 'input')
    if input_val is not None:
        return not _is_literal_input(input_val, scope)
    stdin_val = _kw_value(node, 'stdin')
    if stdin_val is None:
        return False
    if isinstance(stdin_val, ast.Constant) and stdin_val.value is None:
        return False
    if _is_devnull(stdin_val, scope):
        return False
    return True


def _resolve_winreg_func(call_node, scope):
    f = call_node.func
    if isinstance(f, ast.Attribute) and isinstance(f.value, ast.Name):
        if scope.is_winreg_module(f.value.id):
            return f.attr
    elif isinstance(f, ast.Name) and not scope.is_local_def(f.id):
        return scope.get_winreg_func(f.id)
    return None


def _is_hkcu(node, scope):
    if node is None:
        return False
    if isinstance(node, ast.Attribute) and node.attr == 'HKEY_CURRENT_USER':
        return isinstance(node.value, ast.Name) and scope.is_winreg_module(node.value.id)
    if isinstance(node, ast.Name):
        if scope.get_winreg_const(node.id) == 'HKEY_CURRENT_USER':
            return True
    return _eval_int(node, scope) == _HKCU_VALUE


def _is_com_hijack_path(node, scope):
    if node is None:
        return False
    sval = _eval_str(node, scope)
    return bool(sval and _COM_HIJACK.search(sval))


def _is_hkcu_com_open(call_node, scope):
    fn = _resolve_winreg_func(call_node, scope)
    if fn not in ('CreateKey', 'CreateKeyEx', 'OpenKey', 'OpenKeyEx'):
        return False
    key_arg = call_node.args[0] if len(call_node.args) >= 1 else _kw_value(call_node, 'key')
    sub_arg = call_node.args[1] if len(call_node.args) >= 2 else _kw_value(call_node, 'sub_key')
    return _is_hkcu(key_arg, scope) and _is_com_hijack_path(sub_arg, scope)


def _is_hkcu_com_write(call_node, scope):
    """True only on an actual registry write call (CreateKey*/SetValue*)."""
    fn = _resolve_winreg_func(call_node, scope)
    if fn is None:
        return False
    key_arg = call_node.args[0] if len(call_node.args) >= 1 else _kw_value(call_node, 'key')
    sub_arg = call_node.args[1] if len(call_node.args) >= 2 else _kw_value(call_node, 'sub_key')
    if fn in ('CreateKey', 'CreateKeyEx'):
        return _is_hkcu(key_arg, scope) and _is_com_hijack_path(sub_arg, scope)
    if fn in ('SetValue', 'SetValueEx'):
        if isinstance(key_arg, ast.Name) and scope.is_hkcu_com_handle(key_arg.id):
            return True
        if fn == 'SetValue':
            return _is_hkcu(key_arg, scope) and _is_com_hijack_path(sub_arg, scope)
        return False
    return False


def _resolve_win_mem_call(call_node, scope):
    """Return canonical VirtualAlloc*/VirtualProtect* name only on a ctypes DLL receiver."""
    if not scope.has_ctypes():
        return None
    f = call_node.func
    if isinstance(f, ast.Attribute) and f.attr in (_VIRTUAL_ALLOC | _VIRTUAL_PROTECT):
        if _is_ctypes_dll_expr(f.value, scope):
            return f.attr
        return None
    if isinstance(f, ast.Name) and not scope.is_local_def(f.id):
        return scope.get_ctypes_func_var(f.id)
    return None


def _classify_protect(node, scope):
    """Classify Windows memory protection flags: 'exec', 'non_exec', or 'unknown'."""
    if node is None:
        return 'unknown'
    has_non_exec_name = False
    for sub in ast.walk(node):
        if isinstance(sub, ast.Name):
            up = sub.id.upper()
            if up.startswith('PAGE_EXECUTE'):
                return 'exec'
            if up in _NON_EXEC_PROTECT_NAMES:
                has_non_exec_name = True
        elif isinstance(sub, ast.Attribute):
            up = sub.attr.upper()
            if up.startswith('PAGE_EXECUTE'):
                return 'exec'
            if up in _NON_EXEC_PROTECT_NAMES:
                has_non_exec_name = True
    ival = _eval_int(node, scope)
    if ival is not None:
        return 'exec' if bool(ival & 0xF0) else 'non_exec'
    if has_non_exec_name and isinstance(node, (ast.Name, ast.Attribute)):
        return 'non_exec'
    return 'unknown'


def _extract_var_name(node):
    """Unwrap simple ctypes casts/wrappers to recover the buffer variable name."""
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Call) and node.args:
        return _extract_var_name(node.args[0])
    return None


def _target_names(node):
    """Yield all ast.Name ids bound by an assignment/loop/with target."""
    if isinstance(node, ast.Name):
        yield node.id
    elif isinstance(node, (ast.Tuple, ast.List)):
        for elt in node.elts:
            yield from _target_names(elt)
    elif isinstance(node, ast.Starred):
        yield from _target_names(node.value)


def _arg_names(args_node):
    """Yield all parameter names declared on a function/lambda signature."""
    for group in (getattr(args_node, 'posonlyargs', ()), args_node.args, args_node.kwonlyargs):
        for a in group:
            yield a.arg
    if args_node.vararg:
        yield args_node.vararg.arg
    if args_node.kwarg:
        yield args_node.kwarg.arg


def check(tree, rel_path, source_lines, file_path=None, policy=None, budget=None):
    findings = []

    def add(severity, title, description, node, category):
        line = getattr(node, 'lineno', 0) or 0
        snippet = source_lines[line - 1].strip()[:120] if 0 < line <= len(source_lines) else ""
        findings.append(core.Finding(
            scanner=SCANNER_NAME, severity=severity, title=title,
            description=description, file=rel_path, line=line,
            snippet=snippet, category=category))

    if policy is None and file_path:
        policy = WalkPolicy(core, infer_repo_root(file_path, rel_path))
    mod_cache = {}
    seen_com = set()
    alloc_calls = []
    exec_protected_alloc_ids = set()
    exec_protect_calls = []

    def get_mod_consts(mod_name, level):
        key = (mod_name, level)
        if key not in mod_cache:
            mod_cache[key] = _load_local_module_consts(
                mod_name, level, file_path, policy=policy, budget=budget
            )
        return mod_cache[key]

    def inspect_call(n, scope):
        if _is_subprocess_call(n, scope):
            cmd = n.args[0] if n.args else _kw_value(n, 'args')
            if (isinstance(cmd, (ast.List, ast.Tuple)) and len(cmd.elts) >= 2
                    and _is_interpreter(cmd.elts[0], scope)
                    and _argv_reads_stdin(cmd.elts[1:], scope)
                    and _has_dynamic_stdin(n, scope)):
                add("high", "Interpreter Reads Its Program From stdin",
                    "A child interpreter is started with '-' so it runs dynamic program text written to its stdin. "
                    "Malware uses this to run a decrypted payload without writing a script file.",
                    n, "payload-staging")

        if _is_hkcu_com_write(n, scope) and n.lineno not in seen_com:
            seen_com.add(n.lineno)
            add("high", "COM Server Registered Under HKCU Classes",
                "Writes a CLSID InprocServer32 entry under HKEY_CURRENT_USER\\Software\\Classes, "
                "which loads a DLL into processes requesting that COM class without admin rights.",
                n, "persistence")

        mem_fn = _resolve_win_mem_call(n, scope)
        if mem_fn in _VIRTUAL_ALLOC:
            idx = 4 if mem_fn == 'VirtualAllocEx' else 3
            prot = n.args[idx] if len(n.args) > idx else _kw_value(n, 'flProtect')
            alloc_calls.append((n, _classify_protect(prot, scope)))
        elif mem_fn in _VIRTUAL_PROTECT:
            addr_idx = 1 if mem_fn == 'VirtualProtectEx' else 0
            prot_idx = 3 if mem_fn == 'VirtualProtectEx' else 2
            addr = n.args[addr_idx] if len(n.args) > addr_idx else _kw_value(n, 'lpAddress')
            prot = n.args[prot_idx] if len(n.args) > prot_idx else _kw_value(n, 'flNewProtect')
            if _classify_protect(prot, scope) == 'exec':
                buf_var = _extract_var_name(addr)
                alloc_ids = set(scope.get_alloc_ids(buf_var)) if buf_var else set()
                if alloc_ids:
                    exec_protected_alloc_ids.update(alloc_ids)
                exec_protect_calls.append((n, alloc_ids))

    def inspect_expr(node, scope):
        if node is None:
            return
        if isinstance(node, ast.Lambda):
            child = _Scope(scope)
            for arg in _arg_names(node.args):
                child.bind_var(arg)
            for d in node.args.defaults:
                inspect_expr(d, scope)
            for d in node.args.kw_defaults:
                inspect_expr(d, scope)
            inspect_expr(node.body, child)
            return
        if isinstance(node, (ast.ListComp, ast.SetComp, ast.GeneratorExp, ast.DictComp)):
            child = _Scope(scope)
            for i, gen in enumerate(node.generators):
                inspect_expr(gen.iter, scope if i == 0 else child)
                for name in _target_names(gen.target):
                    child.bind_var(name)
                for cond in gen.ifs:
                    inspect_expr(cond, child)
            if isinstance(node, ast.DictComp):
                inspect_expr(node.key, child)
                inspect_expr(node.value, child)
            else:
                inspect_expr(node.elt, child)
            return
        if isinstance(node, ast.Call):
            inspect_call(node, scope)
        for child_node in ast.iter_child_nodes(node):
            inspect_expr(child_node, scope)

    def _find_alloc_call(val_node, scope):
        if isinstance(val_node, ast.Call):
            if _resolve_win_mem_call(val_node, scope) in _VIRTUAL_ALLOC:
                return val_node
            if val_node.args and isinstance(val_node.args[0], ast.Call):
                if _resolve_win_mem_call(val_node.args[0], scope) in _VIRTUAL_ALLOC:
                    return val_node.args[0]
        return None

    def bind_value(target_name, val_node, scope):
        sval = _eval_str(val_node, scope)
        ival = _eval_int(val_node, scope)
        is_lit = _is_direct_literal_input(val_node)
        is_com = isinstance(val_node, ast.Call) and _is_hkcu_com_open(val_node, scope)
        is_dll = scope.has_ctypes() and _is_ctypes_dll_expr(val_node, scope)
        cfunc = None
        if (scope.has_ctypes() and isinstance(val_node, ast.Attribute)
                and val_node.attr in (_VIRTUAL_ALLOC | _VIRTUAL_PROTECT)
                and _is_ctypes_dll_expr(val_node.value, scope)):
            cfunc = val_node.attr
        alloc_node = _find_alloc_call(val_node, scope)
        alloc_ids = {id(alloc_node)} if alloc_node is not None else None
        scope.bind_var(
            target_name, str_val=sval, int_val=ival, is_literal=is_lit,
            is_com_handle=is_com, is_ctypes_dll=is_dll, ctypes_func=cfunc,
            alloc_ids=alloc_ids,
        )

    def handle_import(stmt, scope):
        if isinstance(stmt, ast.Import):
            for a in stmt.names:
                alias = a.asname or a.name.split('.')[0]
                root = a.name.split('.')[0]
                if a.name == 'subprocess':
                    scope.sp_modules.add(alias)
                elif a.name == 'sys':
                    scope.sys_modules.add(alias)
                elif a.name in ('winreg', '_winreg'):
                    scope.winreg_modules.add(alias)
                elif root == 'ctypes':
                    scope.uses_ctypes = True
                    scope.ctypes_modules.add(alias)
                elif file_path:
                    ints, strs = get_mod_consts(a.name, 0)
                    for k, v in ints.items():
                        scope.mod_int_vars[(alias, k)] = v
                    for k, v in strs.items():
                        scope.mod_str_vars[(alias, k)] = v
        elif isinstance(stmt, ast.ImportFrom):
            mod = stmt.module or ''
            root = mod.split('.')[0]
            if root == 'ctypes':
                scope.uses_ctypes = True
            for a in stmt.names:
                alias = a.asname or a.name
                if mod == 'subprocess':
                    if a.name == '*':
                        scope.sp_star = True
                    elif a.name in _PROCESS_FUNCS:
                        scope.sp_funcs[alias] = a.name
                    elif a.name in ('PIPE', 'DEVNULL'):
                        scope.sp_consts[alias] = a.name
                elif mod == 'sys':
                    if a.name == 'executable':
                        scope.sys_exec_names.add(alias)
                elif mod in ('winreg', '_winreg'):
                    if a.name in _WINREG_WRITE_FUNCS or a.name in _WINREG_OPEN_FUNCS:
                        scope.winreg_funcs[alias] = a.name
                    else:
                        scope.winreg_consts[alias] = a.name
                elif root == 'ctypes':
                    if a.name in _CTYPES_LOADERS:
                        scope.ctypes_loaders.add(alias)
                elif file_path and mod:
                    ints, strs = get_mod_consts(mod, stmt.level or 0)
                    if a.name in ints:
                        scope.int_vars[alias] = ints[a.name]
                    if a.name in strs:
                        scope.str_vars[alias] = strs[a.name]

    def visit_block(stmts, scope):
        for s in stmts:
            if isinstance(s, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                scope.local_defs.add(s.name)
        for s in stmts:
            visit_stmt(s, scope)

    def visit_stmt(stmt, scope):
        if isinstance(stmt, (ast.Import, ast.ImportFrom)):
            handle_import(stmt, scope)
        elif isinstance(stmt, ast.Assign):
            inspect_expr(stmt.value, scope)
            for tgt in stmt.targets:
                if isinstance(tgt, ast.Name):
                    bind_value(tgt.id, stmt.value, scope)
                else:
                    for name in _target_names(tgt):
                        scope.bind_var(name)
        elif isinstance(stmt, ast.AnnAssign):
            inspect_expr(stmt.value, scope)
            if isinstance(stmt.target, ast.Name) and stmt.value is not None:
                bind_value(stmt.target.id, stmt.value, scope)
        elif isinstance(stmt, ast.AugAssign):
            inspect_expr(stmt.value, scope)
            if isinstance(stmt.target, ast.Name):
                scope.bind_var(stmt.target.id)
        elif isinstance(stmt, (ast.With, ast.AsyncWith)):
            for item in stmt.items:
                inspect_expr(item.context_expr, scope)
                if item.optional_vars is not None:
                    if isinstance(item.optional_vars, ast.Name):
                        is_com = (
                            isinstance(item.context_expr, ast.Call)
                            and _is_hkcu_com_open(item.context_expr, scope)
                        )
                        scope.bind_var(item.optional_vars.id, is_com_handle=is_com)
                    else:
                        for name in _target_names(item.optional_vars):
                            scope.bind_var(name)
            visit_block(stmt.body, scope)
        elif isinstance(stmt, ast.If):
            inspect_expr(stmt.test, scope)
            before = scope.snapshot()
            visit_block(stmt.body, scope)
            after_body = scope.snapshot()
            scope.restore(before)
            if stmt.orelse:
                visit_block(stmt.orelse, scope)
            after_else = scope.snapshot()
            scope.merge_branches([after_body, after_else])
        elif isinstance(stmt, (ast.For, ast.AsyncFor)):
            inspect_expr(stmt.iter, scope)
            before = scope.snapshot()
            for name in _target_names(stmt.target):
                scope.bind_var(name)
            visit_block(stmt.body, scope)
            after_body = scope.snapshot()
            scope.restore(before)
            if stmt.orelse:
                visit_block(stmt.orelse, scope)
            after_else = scope.snapshot()
            scope.merge_branches([after_body, after_else])
        elif isinstance(stmt, ast.While):
            inspect_expr(stmt.test, scope)
            before = scope.snapshot()
            visit_block(stmt.body, scope)
            after_body = scope.snapshot()
            scope.restore(before)
            if stmt.orelse:
                visit_block(stmt.orelse, scope)
            after_else = scope.snapshot()
            scope.merge_branches([after_body, after_else])
        elif isinstance(stmt, ast.Try) or stmt.__class__.__name__ == 'TryStar':
            before = scope.snapshot()
            visit_block(stmt.body, scope)
            if stmt.orelse:
                visit_block(stmt.orelse, scope)
            snaps = [scope.snapshot()]
            for h in stmt.handlers:
                scope.restore(before)
                if h.name:
                    scope.bind_var(h.name)
                visit_block(h.body, scope)
                snaps.append(scope.snapshot())
            scope.merge_branches(snaps)
            if stmt.finalbody:
                visit_block(stmt.finalbody, scope)
        elif isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
            for d in stmt.decorator_list:
                inspect_expr(d, scope)
            for d in stmt.args.defaults:
                inspect_expr(d, scope)
            for d in stmt.args.kw_defaults:
                inspect_expr(d, scope)
            child = _Scope(scope)
            for arg in _arg_names(stmt.args):
                child.bind_var(arg)
            visit_block(stmt.body, child)
        elif isinstance(stmt, ast.ClassDef):
            for d in stmt.decorator_list:
                inspect_expr(d, scope)
            for b in stmt.bases:
                inspect_expr(b, scope)
            for kw in stmt.keywords:
                inspect_expr(kw.value, scope)
            child = _Scope(scope)
            visit_block(stmt.body, child)
        else:
            inspect_expr(stmt, scope)

    root_scope = _Scope()
    visit_block(tree.body, root_scope)

    seen_alloc = set()
    matched_alloc_ids = set()
    for call_node, prot_state in alloc_calls:
        if call_node.lineno in seen_alloc:
            continue
        if prot_state == 'exec' or id(call_node) in exec_protected_alloc_ids:
            seen_alloc.add(call_node.lineno)
            if id(call_node) in exec_protected_alloc_ids:
                matched_alloc_ids.add(id(call_node))
            add("high", "In-Memory Code Loading: ctypes VirtualAlloc",
                "ctypes allocates or transitions memory to executable protection via VirtualAlloc, "
                "the usual first step of mapping a payload into a process without a file on disk.",
                call_node, "memory-loading")
        elif prot_state == 'unknown':
            seen_alloc.add(call_node.lineno)
            add("medium", "In-Memory Code Loading: ctypes VirtualAlloc (unresolved protection)",
                "ctypes calls VirtualAlloc with a protection flag that could not be resolved statically. "
                "Verify whether executable protection is requested.",
                call_node, "memory-loading")

    for vp_node, alloc_ids in exec_protect_calls:
        if not (alloc_ids and (alloc_ids & matched_alloc_ids)) and vp_node.lineno not in seen_alloc:
            seen_alloc.add(vp_node.lineno)
            add("high", "In-Memory Code Loading: ctypes VirtualProtect",
                "ctypes transitions memory to executable protection via VirtualProtect.",
                vp_node, "memory-loading")

    return findings


def scan_repo(repo_path, time_budget=_LAUNCH_TIME_BUDGET, byte_budget=_LAUNCH_BYTE_BUDGET,
              max_file_bytes=_LAUNCH_FILE_CAP):
    """Bounded launch-time AST check across Python files for fast-path scanners."""
    findings = []
    ignore_patterns = core.load_ignore_patterns(repo_path)
    policy = WalkPolicy(core, repo_path, ignore_patterns=ignore_patterns, apply_size_cap=True)
    deadline = time.monotonic() + time_budget
    budget = ByteBudget(byte_budget)

    # skip_binary=False avoids opening/sniffing non-Python files against our byte budget.
    for file_path, rel_path in core.walk_repo(repo_path, ignore_patterns, skip_binary=False, policy=policy):
        if time.monotonic() > deadline:
            findings.append(core.Finding(
                scanner=SCANNER_NAME, severity="medium",
                title="Launch AST scan incomplete: time budget reached",
                description=f"Stopped launch-time AST check after {time_budget:.1f}s before scanning all Python files.",
                file=rel_path, line=0, snippet="time budget exhausted",
                category="scan-incomplete",
            ))
            break
        if not file_path.endswith('.py'):
            continue
        rem = budget.remaining()
        if rem <= 0:
            try:
                fsize = os.path.getsize(file_path)
            except OSError:
                fsize = 0
            findings.append(core.Finding(
                scanner=SCANNER_NAME, severity="medium",
                title="Launch AST scan incomplete: byte budget reached",
                description=(
                    f"Read 0 of {fsize} bytes from {rel_path}; "
                    f"whole-scan byte budget ({byte_budget} bytes) reached."
                ),
                file=rel_path, line=0, snippet="byte budget exhausted",
                category="scan-incomplete",
            ))
            break

        try:
            with open(file_path, 'rb') as f:
                file_size = os.fstat(f.fileno()).st_size if hasattr(f, 'fileno') else os.path.getsize(file_path)
                read_cap = min(max_file_bytes, rem)
                raw = budget.read(f, read_cap)
        except OSError:
            findings.append(core.Finding(
                scanner=SCANNER_NAME, severity="medium",
                title="Launch AST scan incomplete: read error",
                description=f"Could not read {rel_path}; launch-time AST coverage is incomplete.",
                file=rel_path, line=0, snippet="read error",
                category="scan-incomplete",
            ))
            continue

        partial = len(raw) < file_size
        if partial:
            reason = (
                f"whole-scan byte budget ({byte_budget} bytes)"
                if rem < file_size and rem <= max_file_bytes
                else f"per-file limit ({max_file_bytes} bytes)"
            )
            findings.append(core.Finding(
                scanner=SCANNER_NAME, severity="medium",
                title="Launch AST scan incomplete: partial file read",
                description=(
                    f"Read {len(raw)} of {file_size} bytes from {rel_path} "
                    f"due to {reason}; remaining bytes were not inspected."
                ),
                file=rel_path, line=0, snippet=f"partial read: {len(raw)}/{file_size} bytes",
                category="scan-incomplete",
            ))

        if b'\x00' in raw[:8192]:
            if partial and budget.remaining() <= 0:
                break
            continue

        source = raw.decode('utf-8', errors='ignore')
        if source.strip() and any(tok in source for tok in _LAUNCH_FAST_TOKENS):
            try:
                tree = ast.parse(source, filename=file_path)
            except (SyntaxError, ValueError, RecursionError):
                tree = None
            if tree is not None:
                findings.extend(check(
                    tree, rel_path, source.split('\n'),
                    file_path=file_path, policy=policy, budget=budget,
                ))

        if partial and budget.remaining() <= 0:
            break

    return findings
