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


def _eval_str(node, str_vars=None, mod_str_vars=None):
    """Return constant string value for simple literals and concatenations."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.Name) and str_vars and node.id in str_vars:
        return str_vars[node.id]
    if (isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name)
            and mod_str_vars and (node.value.id, node.attr) in mod_str_vars):
        return mod_str_vars[(node.value.id, node.attr)]
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left = _eval_str(node.left, str_vars, mod_str_vars)
        right = _eval_str(node.right, str_vars, mod_str_vars)
        if left is not None and right is not None:
            return left + right
    return None


def _eval_int(node, int_vars=None, mod_int_vars=None):
    """Return constant int value for literals, bitwise-ORs, and simple bindings."""
    if isinstance(node, ast.Constant) and isinstance(node.value, int) and not isinstance(node.value, bool):
        return node.value
    if isinstance(node, ast.Name) and int_vars and node.id in int_vars:
        return int_vars[node.id]
    if (isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name)
            and mod_int_vars and (node.value.id, node.attr) in mod_int_vars):
        return mod_int_vars[(node.value.id, node.attr)]
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.BitOr):
        left = _eval_int(node.left, int_vars, mod_int_vars)
        right = _eval_int(node.right, int_vars, mod_int_vars)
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


def _load_local_module_consts(mod_name, level, file_path):
    """Statically extract simple top-level int/str constants from a local sibling module."""
    if not file_path or not mod_name:
        return {}, {}
    base_dir = os.path.dirname(os.path.abspath(file_path))
    if level > 1:
        for _ in range(level - 1):
            base_dir = os.path.dirname(base_dir)
    rel_parts = [p for p in mod_name.split('.') if p and p not in ('.', '..')]
    if not rel_parts:
        return {}, {}
    candidates = [
        os.path.join(base_dir, *rel_parts) + '.py',
        os.path.join(base_dir, *rel_parts, '__init__.py'),
    ]
    target = next((c for c in candidates if os.path.isfile(c)), None)
    if not target:
        return {}, {}
    try:
        if os.path.getsize(target) > _LOCAL_MOD_CAP:
            return {}, {}
        with open(target, 'r', encoding='utf-8', errors='ignore') as f:
            src = f.read(_LOCAL_MOD_CAP)
        mod_tree = ast.parse(src, filename=target)
    except (OSError, SyntaxError, ValueError, RecursionError):
        return {}, {}

    ints, strs = {}, {}
    for stmt in mod_tree.body:
        if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1 and isinstance(stmt.targets[0], ast.Name):
            name = stmt.targets[0].id
            ival = _eval_int(stmt.value, ints)
            if ival is not None:
                ints[name] = ival
            sval = _eval_str(stmt.value, strs)
            if sval is not None:
                strs[name] = sval
        elif isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name) and stmt.value is not None:
            name = stmt.target.id
            ival = _eval_int(stmt.value, ints)
            if ival is not None:
                ints[name] = ival
            sval = _eval_str(stmt.value, strs)
            if sval is not None:
                strs[name] = sval
    return ints, strs


def _is_ctypes_dll_expr(node, env):
    """True when node refers to a ctypes DLL loader/object (e.g. ctypes.windll.kernel32)."""
    if isinstance(node, ast.Name):
        return node.id in env['ctypes_dll_vars']
    if isinstance(node, ast.Attribute):
        if isinstance(node.value, ast.Name) and node.value.id in env['ctypes_loaders']:
            return True
        if (isinstance(node.value, ast.Attribute)
                and node.value.attr in _CTYPES_DLL_CONTAINERS
                and isinstance(node.value.value, ast.Name)
                and node.value.value.id in env['ctypes_modules']):
            return True
    if isinstance(node, ast.Call):
        fn = node.func
        if isinstance(fn, ast.Name) and fn.id in env['ctypes_loaders']:
            return True
        if isinstance(fn, ast.Attribute) and fn.attr in _CTYPES_DLL_FACTORIES:
            if isinstance(fn.value, ast.Name) and (
                fn.value.id in env['ctypes_modules'] or fn.value.id in env['ctypes_loaders']
            ):
                return True
            if (isinstance(fn.value, ast.Attribute)
                    and fn.value.attr in _CTYPES_DLL_CONTAINERS
                    and isinstance(fn.value.value, ast.Name)
                    and fn.value.value.id in env['ctypes_modules']):
                return True
    return False


def _collect_env(tree, file_path=None):
    """Collect module imports, aliases, local defs, and simple constant bindings."""
    env = {
        'sp_modules': set(),
        'sp_funcs': {},
        'sp_consts': {},
        'sp_star': False,
        'sys_modules': set(),
        'sys_exec_names': set(),
        'winreg_modules': set(),
        'winreg_funcs': {},
        'winreg_consts': {},
        'uses_ctypes': False,
        'ctypes_modules': set(),
        'ctypes_loaders': set(),
        'ctypes_dll_vars': set(),
        'ctypes_func_vars': {},
        'local_defs': set(),
        'str_vars': {},
        'int_vars': {},
        'mod_str_vars': {},
        'mod_int_vars': {},
        'literal_input_vars': set(),
        'hkcu_com_handles': set(),
    }
    non_literal_vars = set()
    mod_cache = {}

    def get_mod_consts(mod_name, level):
        key = (mod_name, level)
        if key not in mod_cache:
            mod_cache[key] = _load_local_module_consts(mod_name, level, file_path)
        return mod_cache[key]

    for n in ast.walk(tree):
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            env['local_defs'].add(n.name)
        elif isinstance(n, ast.Import):
            for a in n.names:
                alias = a.asname or a.name.split('.')[0]
                root = a.name.split('.')[0]
                if a.name == 'subprocess':
                    env['sp_modules'].add(alias)
                elif a.name == 'sys':
                    env['sys_modules'].add(alias)
                elif a.name in ('winreg', '_winreg'):
                    env['winreg_modules'].add(alias)
                elif root == 'ctypes':
                    env['uses_ctypes'] = True
                    env['ctypes_modules'].add(alias)
                elif file_path:
                    ints, strs = get_mod_consts(a.name, 0)
                    for k, v in ints.items():
                        env['mod_int_vars'][(alias, k)] = v
                    for k, v in strs.items():
                        env['mod_str_vars'][(alias, k)] = v
        elif isinstance(n, ast.ImportFrom):
            mod = n.module or ''
            root = mod.split('.')[0]
            if root == 'ctypes':
                env['uses_ctypes'] = True
            for a in n.names:
                alias = a.asname or a.name
                if mod == 'subprocess':
                    if a.name == '*':
                        env['sp_star'] = True
                    elif a.name in _PROCESS_FUNCS:
                        env['sp_funcs'][alias] = a.name
                    elif a.name in ('PIPE', 'DEVNULL'):
                        env['sp_consts'][alias] = a.name
                elif mod == 'sys':
                    if a.name == 'executable':
                        env['sys_exec_names'].add(alias)
                elif mod in ('winreg', '_winreg'):
                    if a.name in _WINREG_WRITE_FUNCS or a.name in _WINREG_OPEN_FUNCS:
                        env['winreg_funcs'][alias] = a.name
                    else:
                        env['winreg_consts'][alias] = a.name
                elif root == 'ctypes':
                    if a.name in _CTYPES_LOADERS:
                        env['ctypes_loaders'].add(alias)
                elif file_path and mod:
                    ints, strs = get_mod_consts(mod, n.level or 0)
                    if a.name in ints:
                        env['int_vars'][alias] = ints[a.name]
                    if a.name in strs:
                        env['str_vars'][alias] = strs[a.name]
        elif isinstance(n, (ast.Assign, ast.AnnAssign)):
            if isinstance(n, ast.Assign):
                target_node = n.targets[0] if len(n.targets) == 1 else None
                val_node = n.value
            else:
                target_node = n.target
                val_node = n.value
            if isinstance(target_node, ast.Name) and val_node is not None:
                target = target_node.id
                sval = _eval_str(val_node, env['str_vars'], env['mod_str_vars'])
                if sval is not None:
                    env['str_vars'][target] = sval
                ival = _eval_int(val_node, env['int_vars'], env['mod_int_vars'])
                if ival is not None:
                    env['int_vars'][target] = ival
                if _is_direct_literal_input(val_node):
                    if target not in non_literal_vars:
                        env['literal_input_vars'].add(target)
                else:
                    non_literal_vars.add(target)
                    env['literal_input_vars'].discard(target)

    # Second pass: track ctypes DLL/function bindings and HKCU COM registry handles
    # (including both direct assignments and `with ... as handle:` context managers).
    def _record_reg_handle(call_node, var_name):
        fn = _resolve_winreg_func(call_node, env)
        if fn in ('CreateKey', 'CreateKeyEx', 'OpenKey', 'OpenKeyEx'):
            key_arg = call_node.args[0] if len(call_node.args) >= 1 else _kw_value(call_node, 'key')
            sub_arg = call_node.args[1] if len(call_node.args) >= 2 else _kw_value(call_node, 'sub_key')
            if _is_hkcu(key_arg, env) and _is_com_hijack_path(sub_arg, env):
                env['hkcu_com_handles'].add(var_name)

    for n in ast.walk(tree):
        if isinstance(n, ast.Assign) and len(n.targets) == 1 and isinstance(n.targets[0], ast.Name):
            target = n.targets[0].id
            if isinstance(n.value, ast.Call):
                _record_reg_handle(n.value, target)
            if env['uses_ctypes']:
                if _is_ctypes_dll_expr(n.value, env):
                    env['ctypes_dll_vars'].add(target)
                elif (isinstance(n.value, ast.Attribute)
                      and n.value.attr in (_VIRTUAL_ALLOC | _VIRTUAL_PROTECT)
                      and _is_ctypes_dll_expr(n.value.value, env)):
                    env['ctypes_func_vars'][target] = n.value.attr
        elif isinstance(n, ast.With):
            for item in n.items:
                if isinstance(item.context_expr, ast.Call) and isinstance(item.optional_vars, ast.Name):
                    _record_reg_handle(item.context_expr, item.optional_vars.id)
    return env


def _is_interpreter(node, env):
    if isinstance(node, ast.Attribute) and node.attr == 'executable':
        return isinstance(node.value, ast.Name) and node.value.id in env['sys_modules']
    if isinstance(node, ast.Name) and node.id in env['sys_exec_names']:
        return True
    sval = _eval_str(node, env['str_vars'], env['mod_str_vars'])
    if sval is not None:
        base = sval.replace('\\', '/').rsplit('/', 1)[-1]
        return bool(_INTERPRETERS.match(base))
    return False


def _is_subprocess_call(node, env):
    f = node.func
    if isinstance(f, ast.Attribute):
        return (
            f.attr in _PROCESS_FUNCS
            and isinstance(f.value, ast.Name)
            and f.value.id in env['sp_modules']
        )
    if isinstance(f, ast.Name):
        if f.id in env['local_defs']:
            return False
        if f.id in env['sp_funcs']:
            return True
        if env['sp_star'] and f.id in _PROCESS_FUNCS:
            return True
    return False


def _argv_reads_stdin(elts, env):
    """Return True when interpreter argv selects '-' as the program source."""
    i = 0
    while i < len(elts):
        sval = _eval_str(elts[i], env['str_vars'], env['mod_str_vars'])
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


def _is_devnull(node, env):
    if node is None:
        return False
    if isinstance(node, ast.Name):
        return env['sp_consts'].get(node.id) == 'DEVNULL'
    if isinstance(node, ast.Attribute):
        if node.attr == 'DEVNULL' and isinstance(node.value, ast.Name):
            return node.value.id in env['sp_modules']
        if node.attr == 'devnull' and isinstance(node.value, ast.Name) and node.value.id == 'os':
            return True
    return False


def _is_literal_input(node, env=None):
    """True for constant str/bytes/None, simple literal variable bindings, or .encode()."""
    if _is_direct_literal_input(node):
        return True
    if env and isinstance(node, ast.Name) and node.id in env['literal_input_vars']:
        return True
    if (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
            and node.func.attr == 'encode' and _is_literal_input(node.func.value, env)):
        return True
    return False


def _has_dynamic_stdin(node, env):
    """True when stdin or input= supplies non-literal program text to the child."""
    input_val = _kw_value(node, 'input')
    if input_val is not None:
        return not _is_literal_input(input_val, env)
    stdin_val = _kw_value(node, 'stdin')
    if stdin_val is None:
        return False
    if isinstance(stdin_val, ast.Constant) and stdin_val.value is None:
        return False
    if _is_devnull(stdin_val, env):
        return False
    return True


def _resolve_winreg_func(call_node, env):
    f = call_node.func
    if isinstance(f, ast.Attribute) and isinstance(f.value, ast.Name):
        if f.value.id in env['winreg_modules']:
            return f.attr
    elif isinstance(f, ast.Name) and f.id not in env['local_defs']:
        return env['winreg_funcs'].get(f.id)
    return None


def _is_hkcu(node, env):
    if node is None:
        return False
    if isinstance(node, ast.Attribute) and node.attr == 'HKEY_CURRENT_USER':
        return isinstance(node.value, ast.Name) and node.value.id in env['winreg_modules']
    if isinstance(node, ast.Name):
        if env['winreg_consts'].get(node.id) == 'HKEY_CURRENT_USER':
            return True
    return _eval_int(node, env['int_vars'], env['mod_int_vars']) == _HKCU_VALUE


def _is_com_hijack_path(node, env):
    if node is None:
        return False
    sval = _eval_str(node, env['str_vars'], env['mod_str_vars'])
    return bool(sval and _COM_HIJACK.search(sval))


def _is_hkcu_com_write(call_node, env):
    """True only on an actual registry write call (CreateKey*/SetValue*)."""
    fn = _resolve_winreg_func(call_node, env)
    if fn is None:
        return False
    key_arg = call_node.args[0] if len(call_node.args) >= 1 else _kw_value(call_node, 'key')
    sub_arg = call_node.args[1] if len(call_node.args) >= 2 else _kw_value(call_node, 'sub_key')
    if fn in ('CreateKey', 'CreateKeyEx'):
        return _is_hkcu(key_arg, env) and _is_com_hijack_path(sub_arg, env)
    if fn in ('SetValue', 'SetValueEx'):
        if isinstance(key_arg, ast.Name) and key_arg.id in env['hkcu_com_handles']:
            return True
        if fn == 'SetValue':
            return _is_hkcu(key_arg, env) and _is_com_hijack_path(sub_arg, env)
        return False
    return False


def _resolve_win_mem_call(call_node, env):
    """Return canonical VirtualAlloc*/VirtualProtect* name only on a ctypes DLL receiver."""
    if not env['uses_ctypes']:
        return None
    f = call_node.func
    if isinstance(f, ast.Attribute) and f.attr in (_VIRTUAL_ALLOC | _VIRTUAL_PROTECT):
        if _is_ctypes_dll_expr(f.value, env):
            return f.attr
        return None
    if isinstance(f, ast.Name) and f.id not in env['local_defs']:
        return env['ctypes_func_vars'].get(f.id)
    return None


def _classify_protect(node, env):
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
    ival = _eval_int(node, env['int_vars'], env['mod_int_vars'])
    if ival is not None:
        # PAGE_EXECUTE=0x10, PAGE_EXECUTE_READ=0x20, PAGE_EXECUTE_READWRITE=0x40,
        # PAGE_EXECUTE_WRITECOPY=0x80 all sit in the 0xF0 nibble.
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


def _collect_call_targets(tree):
    """Map Call nodes to the variable name they are assigned to (if any)."""
    targets = {}
    for n in ast.walk(tree):
        if isinstance(n, ast.Assign) and len(n.targets) == 1 and isinstance(n.targets[0], ast.Name):
            var = n.targets[0].id
            if isinstance(n.value, ast.Call):
                targets[id(n.value)] = var
                if n.value.args and isinstance(n.value.args[0], ast.Call):
                    targets[id(n.value.args[0])] = var
        elif isinstance(n, ast.AnnAssign) and isinstance(n.target, ast.Name) and isinstance(n.value, ast.Call):
            targets[id(n.value)] = n.target.id
    return targets


def check(tree, rel_path, source_lines, file_path=None):
    findings = []

    def add(severity, title, description, node, category):
        line = getattr(node, 'lineno', 0) or 0
        snippet = source_lines[line - 1].strip()[:120] if 0 < line <= len(source_lines) else ""
        findings.append(core.Finding(
            scanner=SCANNER_NAME, severity=severity, title=title,
            description=description, file=rel_path, line=line,
            snippet=snippet, category=category))

    env = _collect_env(tree, file_path=file_path)
    call_targets = _collect_call_targets(tree)
    seen_com = set()
    alloc_calls = []
    exec_protected_vars = set()
    exec_protect_calls = []

    for n in ast.walk(tree):
        if not isinstance(n, ast.Call):
            continue

        # 1. Interpreter reading dynamic program text from stdin.
        if _is_subprocess_call(n, env):
            cmd = n.args[0] if n.args else _kw_value(n, 'args')
            if (isinstance(cmd, (ast.List, ast.Tuple)) and len(cmd.elts) >= 2
                    and _is_interpreter(cmd.elts[0], env)
                    and _argv_reads_stdin(cmd.elts[1:], env)
                    and _has_dynamic_stdin(n, env)):
                add("high", "Interpreter Reads Its Program From stdin",
                    "A child interpreter is started with '-' so it runs dynamic program text written to its stdin. "
                    "Malware uses this to run a decrypted payload without writing a script file.",
                    n, "payload-staging")

        # 2. COM server registration write under HKCU Classes.
        if _is_hkcu_com_write(n, env) and n.lineno not in seen_com:
            seen_com.add(n.lineno)
            add("high", "COM Server Registered Under HKCU Classes",
                "Writes a CLSID InprocServer32 entry under HKEY_CURRENT_USER\\Software\\Classes, "
                "which loads a DLL into processes requesting that COM class without admin rights.",
                n, "persistence")

        # 3. ctypes VirtualAlloc / VirtualProtect tracking.
        mem_fn = _resolve_win_mem_call(n, env)
        if mem_fn in _VIRTUAL_ALLOC:
            idx = 4 if mem_fn == 'VirtualAllocEx' else 3
            prot = n.args[idx] if len(n.args) > idx else _kw_value(n, 'flProtect')
            alloc_calls.append((n, call_targets.get(id(n)), _classify_protect(prot, env)))
        elif mem_fn in _VIRTUAL_PROTECT:
            addr_idx = 1 if mem_fn == 'VirtualProtectEx' else 0
            prot_idx = 3 if mem_fn == 'VirtualProtectEx' else 2
            addr = n.args[addr_idx] if len(n.args) > addr_idx else _kw_value(n, 'lpAddress')
            prot = n.args[prot_idx] if len(n.args) > prot_idx else _kw_value(n, 'flNewProtect')
            if _classify_protect(prot, env) == 'exec':
                buf_var = _extract_var_name(addr)
                if buf_var:
                    exec_protected_vars.add(buf_var)
                exec_protect_calls.append((n, buf_var))

    seen_alloc = set()
    matched_protect_vars = set()
    for call_node, target_var, prot_state in alloc_calls:
        if call_node.lineno in seen_alloc:
            continue
        if prot_state == 'exec' or (target_var and target_var in exec_protected_vars):
            seen_alloc.add(call_node.lineno)
            if target_var and target_var in exec_protected_vars:
                matched_protect_vars.add(target_var)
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

    for vp_node, buf_var in exec_protect_calls:
        if buf_var not in matched_protect_vars and vp_node.lineno not in seen_alloc:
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
    deadline = time.monotonic() + time_budget
    bytes_read = 0

    for file_path, rel_path in core.walk_repo(repo_path, ignore_patterns, skip_binary=True):
        if not file_path.endswith('.py'):
            continue
        if time.monotonic() > deadline:
            findings.append(core.Finding(
                scanner=SCANNER_NAME, severity="medium",
                title="Launch AST scan incomplete: time budget reached",
                description=f"Stopped launch-time AST check after {time_budget:.1f}s before scanning all Python files.",
                file=rel_path, line=0, snippet="time budget exhausted",
                category="scan-incomplete",
            ))
            break
        remaining = byte_budget - bytes_read
        if remaining <= 0:
            findings.append(core.Finding(
                scanner=SCANNER_NAME, severity="medium",
                title="Launch AST scan incomplete: byte budget reached",
                description=f"Stopped launch-time AST check after reading {bytes_read} bytes (budget {byte_budget}).",
                file=rel_path, line=0, snippet="byte budget exhausted",
                category="scan-incomplete",
            ))
            break

        try:
            read_cap = min(max_file_bytes, remaining)
            with open(file_path, 'rb') as f:
                raw = f.read(read_cap)
            bytes_read += len(raw)
        except OSError:
            findings.append(core.Finding(
                scanner=SCANNER_NAME, severity="medium",
                title="Launch AST scan incomplete: read error",
                description=f"Could not read {rel_path}; launch-time AST coverage is incomplete.",
                file=rel_path, line=0, snippet="read error",
                category="scan-incomplete",
            ))
            continue

        source = raw.decode('utf-8', errors='ignore')
        if not source.strip() or not any(tok in source for tok in _LAUNCH_FAST_TOKENS):
            continue
        try:
            tree = ast.parse(source, filename=file_path)
        except (SyntaxError, ValueError, RecursionError):
            continue
        findings.extend(check(tree, rel_path, source.split('\n'), file_path=file_path))

    return findings
