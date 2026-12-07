"""Precision filters for SAST findings (SA-PY-033, SA-PY-034, SA-SH-027)."""

import ast
import re

_TEMP_SO_RE = re.compile(r"^/(?:tmp|var/tmp|dev/shm)/[^\n]*\.so(?:\.\d+)*$")
_LOADER_NAMES = {"CDLL", "LoadLibrary", "LoadLibraryA", "LoadLibraryW",
                 "LoadLibraryExA", "LoadLibraryExW", "dlopen"}
_PATH_CTORS = {"Path", "PurePath", "PosixPath", "PurePosixPath"}
_PATH_META_ATTRS = {"exists", "is_file", "is_dir", "is_symlink", "stat",
                    "lstat", "unlink", "name", "stem", "suffix", "suffixes",
                    "parent", "parts", "as_posix"}
_OS_PATH_META_FUNCS = {"exists", "isfile", "islink", "lexists", "isdir",
                       "stat", "lstat", "unlink", "remove", "getsize", "getmtime"}
_LD_PRELOAD_TEMP_RE = re.compile(
    r"(?:export\s+)?LD_PRELOAD=[\"']?/(?:tmp|var/tmp|dev/shm)/"
)
_SHELL_CMD_PREFIXES = {"env", "sudo", "nohup", "exec", "command", "time",
                       "then", "do", "else", "elif"}
_ENV_ASSIGN_RE = re.compile(r"^[A-Za-z_]\w*=")


def _is_temp_so_const(node):
    return (isinstance(node, ast.Constant) and isinstance(node.value, str)
            and bool(_TEMP_SO_RE.match(node.value)))


def _subtree_has_temp_so(node):
    return any(_is_temp_so_const(sub) for sub in ast.walk(node))


def _call_name(call):
    func = call.func
    if isinstance(func, ast.Name):
        return func.id
    if isinstance(func, ast.Attribute):
        return func.attr
    return ""


def _node_on_line(node, lineno):
    start = getattr(node, "lineno", None)
    end = getattr(node, "end_lineno", start)
    return start is not None and start <= lineno <= (end or start)


def _line_binds_temp_so_to_loader(tree, lineno):
    for node in ast.walk(tree):
        if not _node_on_line(node, lineno):
            continue
        if isinstance(node, ast.Call):
            if _call_name(node) in _LOADER_NAMES:
                if any(_subtree_has_temp_so(a) for a in node.args):
                    return True
                if any(_subtree_has_temp_so(kw.value) for kw in node.keywords):
                    return True
            for kw in node.keywords:
                if kw.arg == "LD_PRELOAD" and _subtree_has_temp_so(kw.value):
                    return True
        elif isinstance(node, ast.Dict):
            for k, v in zip(node.keys, node.values):
                if (isinstance(k, ast.Constant) and k.value == "LD_PRELOAD"
                        and v is not None and _subtree_has_temp_so(v)):
                    return True
        elif isinstance(node, ast.Assign):
            if not _subtree_has_temp_so(node.value):
                continue
            for tgt in node.targets:
                if isinstance(tgt, ast.Name) and tgt.id == "LD_PRELOAD":
                    return True
                if isinstance(tgt, ast.Subscript):
                    sl = tgt.slice
                    # Python 3.8 wraps subscript slices in ast.Index
                    if hasattr(ast, "Index") and isinstance(sl, ast.Index):
                        sl = sl.value
                    if isinstance(sl, ast.Constant) and sl.value == "LD_PRELOAD":
                        return True
    return False


def _build_parents(tree):
    parents = {}
    for parent in ast.walk(tree):
        for child in ast.iter_child_nodes(parent):
            parents[child] = parent
    return parents


def _is_metadata_only_const(const_node, parents):
    parent = parents.get(const_node)
    if not isinstance(parent, ast.Call):
        return False
    cname = _call_name(parent)
    if cname in _OS_PATH_META_FUNCS:
        return True
    if cname in _PATH_CTORS:
        gp = parents.get(parent)
        if isinstance(gp, ast.Attribute) and gp.value is parent and gp.attr in _PATH_META_ATTRS:
            return True
    return False


def _line_temp_so_metadata_only(tree, parents, lineno):
    consts = [n for n in ast.walk(tree)
              if _node_on_line(n, lineno) and _is_temp_so_const(n)]
    if not consts:
        return False
    return all(_is_metadata_only_const(c, parents) for c in consts)


def _shell_ld_preload_in_command_position(line):
    """True if LD_PRELOAD=/tmp/... appears unquoted in shell command position."""
    n = len(line)
    i = 0
    in_single = False
    in_double = False
    at_cmd_pos = True
    while i < n:
        ch = line[i]
        if in_single:
            if ch == "'":
                in_single = False
            i += 1
            continue
        if in_double:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == '"':
                in_double = False
            i += 1
            continue
        if ch == "#":
            break
        if ch == "'":
            in_single = True
            at_cmd_pos = False
            i += 1
            continue
        if ch == '"':
            in_double = True
            at_cmd_pos = False
            i += 1
            continue
        if ch in " \t":
            i += 1
            continue
        if ch in ";&|({":
            at_cmd_pos = True
            i += 1
            continue
        # Read unquoted word token
        j = i
        while j < n and line[j] not in " \t;&|({#'\"":
            if line[j] == "\\" and j + 1 < n:
                j += 2
                continue
            j += 1
        word = line[i:j]
        if at_cmd_pos:
            if _LD_PRELOAD_TEMP_RE.match(line[i:]):
                return True
            if word in _SHELL_CMD_PREFIXES or word == "export" or _ENV_ASSIGN_RE.match(word):
                at_cmd_pos = True
            else:
                at_cmd_pos = False
        i = j
    return False


def filter_findings(findings, source, ext):
    """Apply precision filters for SA-PY-033, SA-PY-034, and SA-SH-027."""
    if not findings:
        return findings
    has_py = ext == ".py" and any(f.rule_id in ("SA-PY-033", "SA-PY-034") for f in findings)
    has_sh = ext == ".sh" and any(f.rule_id == "SA-SH-027" for f in findings)
    if not has_py and not has_sh:
        return findings

    tree = None
    parents = None
    if has_py:
        try:
            tree = ast.parse(source)
            parents = _build_parents(tree)
        except SyntaxError:
            tree = None

    lines = source.split("\n") if has_sh else ()
    kept = []
    for f in findings:
        if f.rule_id == "SA-PY-033" and tree is not None:
            if not _line_binds_temp_so_to_loader(tree, f.line):
                continue
        elif f.rule_id == "SA-PY-034" and tree is not None:
            if _line_temp_so_metadata_only(tree, parents, f.line):
                f.severity = "low"
        elif f.rule_id == "SA-SH-027" and 1 <= f.line <= len(lines):
            if not _shell_ld_preload_in_command_position(lines[f.line - 1]):
                continue
        kept.append(f)
    return kept
