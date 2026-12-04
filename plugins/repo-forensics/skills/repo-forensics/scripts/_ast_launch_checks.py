#!/usr/bin/env python3
"""Launch-time payload staging checks for scan_ast.

Three narrow Python AST patterns seen in agent-tool malware that ships its
payload inside the cloned repository:

  * an interpreter started to read its program from stdin,
    e.g. Popen([sys.executable, "-"], stdin=PIPE), the way a decrypted
    in-repo blob is handed to a hidden child process;
  * a COM server registered under the current user's Classes hive
    (CLSID ... InprocServer32), which is DLL-hijack persistence;
  * in-memory code loading through ctypes VirtualAlloc/VirtualAllocEx.

Each is rare in ordinary code and cheap to match, so there is no scoring.
"""

import ast
import re

import forensics_core as core

SCANNER_NAME = "ast_analysis"

_PROCESS_FUNCS = {'Popen', 'run', 'call', 'check_call', 'check_output'}
_INTERPRETERS = re.compile(r'^(?:python[0-9.]*|pythonw|py)(?:\.exe)?$', re.I)
_COM_HIJACK = re.compile(r'classes\\+clsid\\+.*inprocserver32', re.I)
_VIRTUAL_ALLOC = {'VirtualAlloc', 'VirtualAllocEx'}


def _is_interpreter(node):
    if isinstance(node, ast.Attribute) and node.attr == 'executable':
        return isinstance(node.value, ast.Name) and node.value.id == 'sys'
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        base = node.value.replace('\\', '/').rsplit('/', 1)[-1]
        return bool(_INTERPRETERS.match(base))
    return False


def _process_call(node):
    f = node.func
    if isinstance(f, ast.Attribute):
        return f.attr in _PROCESS_FUNCS and isinstance(f.value, ast.Name) and f.value.id == 'subprocess'
    return isinstance(f, ast.Name) and f.id in _PROCESS_FUNCS


def check(tree, rel_path, source_lines):
    findings = []

    def add(severity, title, description, node, category):
        line = getattr(node, 'lineno', 0) or 0
        snippet = source_lines[line - 1].strip()[:120] if 0 < line <= len(source_lines) else ""
        findings.append(core.Finding(
            scanner=SCANNER_NAME, severity=severity, title=title,
            description=description, file=rel_path, line=line,
            snippet=snippet, category=category))

    uses_ctypes = False
    for n in ast.walk(tree):
        if isinstance(n, ast.Import) and any(a.name.split('.')[0] == 'ctypes' for a in n.names):
            uses_ctypes = True
        elif isinstance(n, ast.ImportFrom) and (n.module or '').split('.')[0] == 'ctypes':
            uses_ctypes = True
    seen = set()
    for n in ast.walk(tree):
        if isinstance(n, ast.Call) and _process_call(n) and n.args:
            a0 = n.args[0]
            if (isinstance(a0, (ast.List, ast.Tuple)) and len(a0.elts) == 2
                    and _is_interpreter(a0.elts[0])
                    and isinstance(a0.elts[1], ast.Constant) and a0.elts[1].value == '-'):
                add("high", "Interpreter Reads Its Program From stdin",
                    "A child interpreter is started with '-' so it runs whatever is written to its stdin. "
                    "Malware uses this to run a decrypted payload without writing a script file.",
                    n, "payload-staging")
        elif (isinstance(n, ast.Constant) and isinstance(n.value, str)
              and _COM_HIJACK.search(n.value) and n.lineno not in seen):
            seen.add(n.lineno)
            add("high", "COM Server Registered Under HKCU Classes",
                "A CLSID InprocServer32 path under the user's Classes hive loads a DLL into any process "
                "that asks for that COM class. It is a common persistence trick that needs no admin rights.",
                n, "persistence")
        elif (uses_ctypes and isinstance(n, ast.Attribute) and n.attr in _VIRTUAL_ALLOC
              and n.lineno not in seen):
            seen.add(n.lineno)
            add("high", "In-Memory Code Loading: ctypes VirtualAlloc",
                "ctypes allocates executable memory with VirtualAlloc, the usual first step of mapping a "
                "payload into a process without a file on disk.",
                n, "memory-loading")
    return findings
