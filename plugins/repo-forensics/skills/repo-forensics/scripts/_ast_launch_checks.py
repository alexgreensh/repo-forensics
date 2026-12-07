#!/usr/bin/env python3
"""Launch-time payload staging checks for scan_ast.

Three narrow Python AST patterns seen in agent-tool malware that ships its
payload inside the cloned repository:

  * a real subprocess interpreter child started with '-' to read its program
    from stdin from a non-literal source, e.g. Popen([sys.executable, '-'],
    stdin=PIPE);
  * a COM server written under the current user's Classes hive
    (CreateKey/SetValue under HKEY_CURRENT_USER for CLSID ... InprocServer32);
  * in-memory executable code loading through ctypes VirtualAlloc/VirtualAllocEx
    with executable protection or a subsequent executable VirtualProtect.
"""

import ast
import re

import forensics_core as core

SCANNER_NAME = "ast_analysis"

_PROCESS_FUNCS = {'Popen', 'run', 'call', 'check_call', 'check_output'}
_INTERPRETERS = re.compile(r'^(?:python[0-9.]*|pythonw|py)(?:\.exe)?$', re.I)
_COM_HIJACK = re.compile(r'classes[\\/]+clsid[\\/]+.*inprocserver32', re.I)
_VIRTUAL_ALLOC = {'VirtualAlloc', 'VirtualAllocEx'}
_VIRTUAL_PROTECT = {'VirtualProtect', 'VirtualProtectEx'}
_WINREG_WRITE_FUNCS = {'CreateKey', 'CreateKeyEx', 'SetValue', 'SetValueEx'}
_WINREG_OPEN_FUNCS = {'OpenKey', 'OpenKeyEx'}
_WINREG_WRITE_ACCESS_NAMES = {
    'KEY_SET_VALUE', 'KEY_CREATE_SUB_KEY', 'KEY_WRITE', 'KEY_ALL_ACCESS',
}
_WINREG_WRITE_ACCESS_MASK = 0x0002 | 0x0004  # KEY_SET_VALUE | KEY_CREATE_SUB_KEY
_HKCU_VALUE = 0x80000001
_CTYPES_LOADERS = {'windll', 'cdll', 'oledll', 'WinDLL', 'CDLL', 'OleDLL'}
_PY_ARG_FLAGS = {'-W', '-X'}


def _eval_str(node, str_vars=None):
    """Return constant string value for simple literals and concatenations."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.Name) and str_vars and node.id in str_vars:
        return str_vars[node.id]
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left = _eval_str(node.left, str_vars)
        right = _eval_str(node.right, str_vars)
        if left is not None and right is not None:
            return left + right
    return None


def _eval_int(node, int_vars=None):
    """Return constant int value for literals, bitwise-ORs, and simple bindings."""
    if isinstance(node, ast.Constant) and isinstance(node.value, int) and not isinstance(node.value, bool):
        return node.value
    if isinstance(node, ast.Name) and int_vars and node.id in int_vars:
        return int_vars[node.id]
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.BitOr):
        left = _eval_int(node.left, int_vars)
        right = _eval_int(node.right, int_vars)
        if left is not None and right is not None:
            return left | right
    return None


def _kw_value(call_node, name):
    for kw in call_node.keywords:
        if kw.arg == name:
            return kw.value
    return None


def _collect_env(tree):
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
        'local_defs': set(),
        'str_vars': {},
        'int_vars': {},
        'hkcu_com_handles': set(),
    }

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
        elif isinstance(n, ast.Assign) and len(n.targets) == 1 and isinstance(n.targets[0], ast.Name):
            target = n.targets[0].id
            sval = _eval_str(n.value, env['str_vars'])
            if sval is not None:
                env['str_vars'][target] = sval
            ival = _eval_int(n.value, env['int_vars'])
            if ival is not None:
                env['int_vars'][target] = ival

    # Second pass: track registry handles opened/created on HKCU CLSID InprocServer32.
    for n in ast.walk(tree):
        if isinstance(n, ast.Assign) and len(n.targets) == 1 and isinstance(n.targets[0], ast.Name):
            if isinstance(n.value, ast.Call):
                fn = _resolve_winreg_func(n.value, env)
                if fn in ('CreateKey', 'CreateKeyEx', 'OpenKey', 'OpenKeyEx'):
                    key_arg = n.value.args[0] if len(n.value.args) >= 1 else _kw_value(n.value, 'key')
                    sub_arg = n.value.args[1] if len(n.value.args) >= 2 else _kw_value(n.value, 'sub_key')
                    if _is_hkcu(key_arg, env) and _is_com_hijack_path(sub_arg, env):
                        env['hkcu_com_handles'].add(n.targets[0].id)
    return env


def _is_interpreter(node, env):
    if isinstance(node, ast.Attribute) and node.attr == 'executable':
        return isinstance(node.value, ast.Name) and node.value.id in env['sys_modules']
    if isinstance(node, ast.Name) and node.id in env['sys_exec_names']:
        return True
    sval = _eval_str(node, env['str_vars'])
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
        sval = _eval_str(elts[i], env['str_vars'])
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


def _is_literal_input(node):
    """True for constant str/bytes/None or literal string .encode() calls."""
    if isinstance(node, ast.Constant) and (node.value is None or isinstance(node.value, (str, bytes))):
        return True
    if isinstance(node, ast.JoinedStr):
        return all(isinstance(v, ast.Constant) for v in node.values)
    if (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
            and node.func.attr == 'encode' and _is_literal_input(node.func.value)):
        return True
    return False


def _has_dynamic_stdin(node, env):
    """True when stdin or input= supplies non-literal program text to the child."""
    input_val = _kw_value(node, 'input')
    if input_val is not None:
        return not _is_literal_input(input_val)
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
    return _eval_int(node, env['int_vars']) == _HKCU_VALUE


def _is_com_hijack_path(node, env):
    if node is None:
        return False
    sval = _eval_str(node, env['str_vars'])
    return bool(sval and _COM_HIJACK.search(sval))


def _has_write_access(node, env):
    if node is None:
        return False
    for sub in ast.walk(node):
        if isinstance(sub, ast.Attribute) and sub.attr in _WINREG_WRITE_ACCESS_NAMES:
            return True
        if isinstance(sub, ast.Name) and env['winreg_consts'].get(sub.id) in _WINREG_WRITE_ACCESS_NAMES:
            return True
    ival = _eval_int(node, env['int_vars'])
    return ival is not None and bool(ival & _WINREG_WRITE_ACCESS_MASK)


def _is_hkcu_com_write(call_node, env):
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
    if fn in _WINREG_OPEN_FUNCS:
        access_arg = call_node.args[3] if len(call_node.args) >= 4 else _kw_value(call_node, 'access')
        return (
            _is_hkcu(key_arg, env)
            and _is_com_hijack_path(sub_arg, env)
            and _has_write_access(access_arg, env)
        )
    return False


def _resolve_win_mem_call(call_node, env):
    """Return canonical VirtualAlloc*/VirtualProtect* name if call_node invokes one."""
    if not env['uses_ctypes']:
        return None
    f = call_node.func
    if isinstance(f, ast.Attribute) and f.attr in (_VIRTUAL_ALLOC | _VIRTUAL_PROTECT):
        return f.attr
    if isinstance(f, ast.Name) and f.id in (_VIRTUAL_ALLOC | _VIRTUAL_PROTECT):
        if f.id not in env['local_defs']:
            return f.id
    return None


def _is_exec_protect(node, env):
    """True when Windows memory protection flags include execute permission."""
    if node is None:
        return False
    for sub in ast.walk(node):
        if isinstance(sub, ast.Name) and sub.id.upper().startswith('PAGE_EXECUTE'):
            return True
        if isinstance(sub, ast.Attribute) and sub.attr.upper().startswith('PAGE_EXECUTE'):
            return True
    ival = _eval_int(node, env['int_vars'])
    # PAGE_EXECUTE=0x10, PAGE_EXECUTE_READ=0x20, PAGE_EXECUTE_READWRITE=0x40,
    # PAGE_EXECUTE_WRITECOPY=0x80 all sit in the 0xF0 nibble.
    return ival is not None and bool(ival & 0xF0)


def check(tree, rel_path, source_lines):
    findings = []

    def add(severity, title, description, node, category):
        line = getattr(node, 'lineno', 0) or 0
        snippet = source_lines[line - 1].strip()[:120] if 0 < line <= len(source_lines) else ""
        findings.append(core.Finding(
            scanner=SCANNER_NAME, severity=severity, title=title,
            description=description, file=rel_path, line=line,
            snippet=snippet, category=category))

    env = _collect_env(tree)
    seen_com = set()
    alloc_calls = []
    has_exec_protect = False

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
            alloc_calls.append((n, _is_exec_protect(prot, env)))
        elif mem_fn in _VIRTUAL_PROTECT:
            idx = 3 if mem_fn == 'VirtualProtectEx' else 2
            prot = n.args[idx] if len(n.args) > idx else _kw_value(n, 'flNewProtect')
            if _is_exec_protect(prot, env):
                has_exec_protect = True

    seen_alloc = set()
    for call_node, is_exec in alloc_calls:
        if (is_exec or has_exec_protect) and call_node.lineno not in seen_alloc:
            seen_alloc.add(call_node.lineno)
            add("high", "In-Memory Code Loading: ctypes VirtualAlloc",
                "ctypes allocates or transitions memory to executable protection via VirtualAlloc, "
                "the usual first step of mapping a payload into a process without a file on disk.",
                call_node, "memory-loading")

    return findings
