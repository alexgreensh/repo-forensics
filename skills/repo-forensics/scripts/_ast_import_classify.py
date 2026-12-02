"""Strict module-level allowlist classifier for importlib.import_module() in scan_ast.py."""

import ast

_PATTERN_TYPE = getattr(ast, "pattern", None)
_COMP_TYPES = (ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)


class SuspiciousContext(set):
    """Set of non-literal/inner-bound names plus module-level literal allowlist."""

    def __init__(self, iterable=()):
        super().__init__(iterable)
        self.safe_names = set()
        self.all_unsafe = False


def is_plain_str_literal(node):
    """True when node is a plain string literal (Python 3.8+ compatible)."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return True
    if hasattr(ast, "Str") and isinstance(node, ast.Str):
        return True
    return False


def _str_literal_value(node):
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if hasattr(ast, "Str") and isinstance(node, ast.Str):
        return node.s
    return None


def _is_dots_literal(node):
    val = _str_literal_value(node)
    return bool(val) and set(val) == {"."}


def import_module_arg(call_node):
    """Return the module name expression from positional arg 0 or keyword 'name'."""
    if call_node.args:
        return call_node.args[0]
    for kw in call_node.keywords:
        if kw.arg == "name":
            return kw.value
    return None


def _add_param_names(func_node, target_set):
    args = func_node.args
    for a in getattr(args, "posonlyargs", ()):
        target_set.add(a.arg)
    for a in args.args:
        target_set.add(a.arg)
    for a in args.kwonlyargs:
        target_set.add(a.arg)
    if args.vararg:
        target_set.add(args.vararg.arg)
    if args.kwarg:
        target_set.add(args.kwarg.arg)


def _is_scope_dict_call(node, name):
    return (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and node.func.id == name
        and not node.args
        and not node.keywords
    )


def _is_sys_modules_expr(node):
    if isinstance(node, ast.Subscript):
        val = node.value
        return (
            isinstance(val, ast.Attribute)
            and val.attr == "modules"
            and isinstance(val.value, ast.Name)
            and val.value.id == "sys"
        )
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
        if node.func.attr == "get":
            val = node.func.value
            return (
                isinstance(val, ast.Attribute)
                and val.attr == "modules"
                and isinstance(val.value, ast.Name)
                and val.value.id == "sys"
            )
    return False


def _subscript_slice(node):
    sl = node.slice
    if hasattr(ast, "Index") and isinstance(sl, ast.Index):
        return sl.value
    return sl


def _is_pure_dotted_attr(node):
    """True when node is a pure Name.a.b chain (no embedded calls or subscripts)."""
    cur = node
    while isinstance(cur, ast.Attribute):
        cur = cur.value
    return isinstance(cur, ast.Name)


def collect_suspicious_names(tree):
    """Linear-time single-pass collector for the strict module-level str-literal allowlist.

    A name is safe ONLY when:
    (a) it has no binding in any class body, function, comprehension, or lambda,
    (b) no global/nonlocal declaration of it exists anywhere in the file, and
    (c) every module-level binding of it is a plain str-literal assignment.
    """
    mod_literal = set()
    mod_unsafe = set()
    inner_bound = set()
    declared_global_nonlocal = set()
    mod_aliases = set()
    all_unsafe = False

    def _taint_mod_key(key_node):
        nonlocal all_unsafe
        key_val = _str_literal_value(key_node)
        if key_val is not None:
            mod_unsafe.add(key_val)
        else:
            all_unsafe = True

    def _push_expr(expr, in_inner):
        if expr is None or isinstance(expr, ast.Constant):
            return
        if isinstance(expr, ast.Name):
            if isinstance(expr.ctx, (ast.Store, ast.Del)):
                (inner_bound if in_inner else mod_unsafe).add(expr.id)
            return
        if isinstance(expr, ast.Attribute) and _is_pure_dotted_attr(expr):
            return
        stack.append((expr, in_inner))

    stack = [(tree, False)]
    while stack:
        node, in_inner = stack.pop()
        ntype = type(node)
        if ntype is ast.Constant:
            continue
        if ntype is ast.Name:
            if isinstance(node.ctx, (ast.Store, ast.Del)):
                (inner_bound if in_inner else mod_unsafe).add(node.id)
            continue
        if ntype is ast.Module:
            for stmt in node.body:
                stack.append((stmt, False))
            continue
        if ntype is ast.Expr:
            _push_expr(node.value, in_inner)
            continue
        if ntype is ast.Return:
            _push_expr(node.value, in_inner)
            continue
        if ntype is ast.Global or ntype is ast.Nonlocal:
            declared_global_nonlocal.update(node.names)
            continue
        if ntype is ast.Call:
            func = node.func
            if isinstance(func, ast.Attribute) and func.attr in (
                "update", "__setitem__", "setdefault", "pop",
            ):
                if _is_scope_dict_call(func.value, "globals"):
                    if func.attr != "update" and node.args:
                        _taint_mod_key(node.args[0])
                    else:
                        all_unsafe = True
            elif isinstance(func, ast.Name) and func.id == "setattr" and len(node.args) >= 2:
                tgt_arg = node.args[0]
                if (
                    _is_sys_modules_expr(tgt_arg)
                    or _is_scope_dict_call(tgt_arg, "globals")
                    or (isinstance(tgt_arg, ast.Name) and tgt_arg.id in mod_aliases)
                ):
                    _taint_mod_key(node.args[1])
            _push_expr(func, in_inner)
            for arg in node.args:
                _push_expr(arg, in_inner)
            for kw in node.keywords:
                _push_expr(kw.value, in_inner)
            continue
        if ntype is ast.Subscript and isinstance(node.ctx, (ast.Store, ast.Del)):
            if _is_scope_dict_call(node.value, "globals") or (
                isinstance(node.value, ast.Name) and node.value.id in mod_aliases
            ):
                _taint_mod_key(_subscript_slice(node))
            for child in ast.iter_child_nodes(node):
                _push_expr(child, in_inner)
            continue
        if ntype is ast.Assign:
            val = node.value
            if val is not None:
                is_alias = _is_sys_modules_expr(val) or _is_scope_dict_call(val, "globals")
                is_lit = is_plain_str_literal(val)
                for tgt in node.targets:
                    if isinstance(tgt, ast.Name):
                        if is_alias:
                            mod_aliases.add(tgt.id)
                        if in_inner:
                            inner_bound.add(tgt.id)
                        elif is_lit:
                            mod_literal.add(tgt.id)
                        else:
                            mod_unsafe.add(tgt.id)
                    elif isinstance(tgt, ast.Attribute):
                        if not _is_pure_dotted_attr(tgt):
                            stack.append((tgt, in_inner))
                    else:
                        stack.append((tgt, in_inner))
                _push_expr(val, in_inner)
            continue
        if ntype is ast.AnnAssign:
            val = node.value
            tgt = node.target
            if val is None:
                if in_inner:
                    if isinstance(tgt, ast.Name):
                        inner_bound.add(tgt.id)
                    else:
                        stack.append((tgt, in_inner))
            else:
                if isinstance(tgt, ast.Name):
                    if _is_sys_modules_expr(val) or _is_scope_dict_call(val, "globals"):
                        mod_aliases.add(tgt.id)
                    if in_inner:
                        inner_bound.add(tgt.id)
                    elif is_plain_str_literal(val):
                        mod_literal.add(tgt.id)
                    else:
                        mod_unsafe.add(tgt.id)
                elif isinstance(tgt, ast.Attribute):
                    if not _is_pure_dotted_attr(tgt):
                        stack.append((tgt, in_inner))
                else:
                    stack.append((tgt, in_inner))
                _push_expr(val, in_inner)
            continue
        if ntype is ast.Import:
            tset = inner_bound if in_inner else mod_unsafe
            for alias in node.names:
                tset.add(alias.asname or alias.name.split(".")[0])
            continue
        if ntype is ast.ImportFrom:
            tset = inner_bound if in_inner else mod_unsafe
            for alias in node.names:
                if alias.name == "*":
                    all_unsafe = True
                else:
                    tset.add(alias.asname or alias.name)
            continue
        if ntype is ast.ExceptHandler:
            if isinstance(node.name, str):
                (inner_bound if in_inner else mod_unsafe).add(node.name)
            _push_expr(node.type, in_inner)
            for stmt in node.body:
                stack.append((stmt, in_inner))
            continue
        if _PATTERN_TYPE is not None and isinstance(node, _PATTERN_TYPE):
            tset = inner_bound if in_inner else mod_unsafe
            for attr in ("name", "rest"):
                pname = getattr(node, attr, None)
                if isinstance(pname, str):
                    tset.add(pname)
            for child in ast.iter_child_nodes(node):
                stack.append((child, in_inner))
            continue
        if ntype is ast.ClassDef:
            (inner_bound if in_inner else mod_unsafe).add(node.name)
            for dec in node.decorator_list:
                _push_expr(dec, in_inner)
            for base in node.bases:
                _push_expr(base, in_inner)
            for kw in node.keywords:
                _push_expr(kw.value, in_inner)
            for stmt in node.body:
                stack.append((stmt, True))
            continue
        if ntype is ast.FunctionDef or ntype is ast.AsyncFunctionDef:
            (inner_bound if in_inner else mod_unsafe).add(node.name)
            _add_param_names(node, inner_bound)
            for dec in node.decorator_list:
                _push_expr(dec, in_inner)
            for d in node.args.defaults:
                _push_expr(d, in_inner)
            for d in node.args.kw_defaults:
                _push_expr(d, in_inner)
            for stmt in node.body:
                stack.append((stmt, True))
            continue
        if ntype is ast.Lambda:
            _add_param_names(node, inner_bound)
            for d in node.args.defaults:
                _push_expr(d, in_inner)
            for d in node.args.kw_defaults:
                _push_expr(d, in_inner)
            _push_expr(node.body, True)
            continue
        if ntype in _COMP_TYPES:
            if node.generators:
                _push_expr(node.generators[0].iter, in_inner)
                for idx, gen in enumerate(node.generators):
                    if idx > 0:
                        _push_expr(gen.iter, True)
                    stack.append((gen.target, True))
                    for if_expr in gen.ifs:
                        _push_expr(if_expr, True)
            if ntype is ast.DictComp:
                _push_expr(node.key, True)
                _push_expr(node.value, True)
            else:
                _push_expr(node.elt, True)
            continue

        for child in ast.iter_child_nodes(node):
            _push_expr(child, in_inner)

    ctx = SuspiciousContext(mod_unsafe | inner_bound | declared_global_nonlocal)
    ctx.all_unsafe = all_unsafe
    if not all_unsafe:
        ctx.safe_names = mod_literal - ctx
    return ctx


def is_relative_package_import(call_node, suspicious_names, extra_names=None):
    """True for importlib.import_module('.' + plain_name, package=__package__)."""
    arg = import_module_arg(call_node)
    if arg is None:
        return False
    if not (isinstance(arg, ast.BinOp) and isinstance(arg.op, ast.Add)):
        return False
    if not (_is_dots_literal(arg.left) and isinstance(arg.right, ast.Name)):
        return False
    if getattr(suspicious_names, "all_unsafe", False):
        return False
    if arg.right.id in suspicious_names or (extra_names and arg.right.id in extra_names):
        return False
    for kw in call_node.keywords:
        if (
            kw.arg == "package"
            and isinstance(kw.value, ast.Name)
            and kw.value.id == "__package__"
        ):
            return True
    return False


def import_module_severity(call_node, suspicious_names):
    """Return 'high' only for a safe module-level literal Name or relative package import."""
    if is_relative_package_import(call_node, suspicious_names):
        return "high"
    arg = import_module_arg(call_node)
    if arg is None:
        return "critical"
    if is_plain_str_literal(arg):
        return "high"
    if isinstance(arg, ast.Name) and isinstance(suspicious_names, SuspiciousContext):
        if arg.id in suspicious_names.safe_names:
            return "high"
    return "critical"
