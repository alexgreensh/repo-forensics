"""Helper functions for importlib.import_module() argument inspection in scan_ast.py."""

import ast


def is_plain_str_literal(node):
    """True when node is a plain string literal (Python 3.8+ compatible)."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return True
    if hasattr(ast, "Str") and isinstance(node, ast.Str):
        return True
    return False


def import_module_arg(call_node):
    """Return the module name expression from positional arg 0 or keyword 'name'."""
    if call_node.args:
        return call_node.args[0]
    for kw in call_node.keywords:
        if kw.arg == "name":
            return kw.value
    return None
