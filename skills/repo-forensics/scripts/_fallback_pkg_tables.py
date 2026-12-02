#!/usr/bin/env python3
"""Package-manager fallback tables and conservative JS action policy.

Kept separate from hook_adapter.py so the adapter stays compact. Pure stdlib,
Python 3.8 compatible, zero I/O on import.
"""


def _fs(words):
    return frozenset(words.split())


JS_PKG_MANAGERS = frozenset(("npm", "yarn", "pnpm", "bun"))
JS_READONLY_ACTIONS = _fs("ls list view info outdated why explain help")
JS_STANDALONE_INFO_FLAGS = _fs("--version --versions -v -h --help")
JS_IGNORE_LITERALS = _fs("true false null")


def fallback_js_pkg_deny(tokens, start, stop, eq_glued, read_glued):
    """Conservative npm/yarn/pnpm/bun policy when pre_scan_extras is absent.

    Skips '-' option tokens and bare true/false/null literals. Allows ONLY when
    the first remaining token is an exact read-only action (or standalone info
    flags with no positional tokens; audit without fix; config with get/list).
    Denies when an unglued pre-action option could consume the first token as
    its value and another positional token follows.
    """
    rem, flags, k = [], [], start
    pending_unglued, unglued_pre_flag = False, False
    while k < stop:
        w, k = read_glued(tokens, k, stop, eq_glued)
        lw = w.lower()
        if lw.startswith("-"):
            flags.append(lw)
            if not rem:
                if pending_unglued:
                    unglued_pre_flag = True
                pending_unglued = "=" not in lw
            continue
        if lw in JS_IGNORE_LITERALS:
            if not rem and pending_unglued:
                pending_unglued = False
            continue
        if not rem and pending_unglued:
            unglued_pre_flag = True
            pending_unglued = False
        rem.append(lw)
    if not rem:
        return not (flags and all(f in JS_STANDALONE_INFO_FLAGS for f in flags))
    if unglued_pre_flag and len(rem) > 1:
        return True
    action = rem[0]
    if action in JS_READONLY_ACTIONS:
        return False
    if action == "audit":
        if "fix" in rem[1:]:
            return True
        return any(f == "--fix" or f.startswith("--fix=") for f in flags)
    if action == "config":
        return not (len(rem) >= 2 and rem[1] in ("get", "list"))
    return True


# Non-JS package-manager table for missing-helper mode:
#   tool -> (val_flags, bool_flags, deny_sub1_or_None, deny_sub2_pairs)
# val_flags consume the next word; bool_flags do not. Unknown options fail closed.
FALLBACK_PKG_TABLE = {
    "npx": (frozenset(), frozenset(), None, ()),
    "bunx": (frozenset(), frozenset(), None, ()),
    "uvx": (frozenset(), frozenset(), None, ()),
    "pip": (
        _fs(
            "--python --log --log-file --proxy --retries --timeout --default-timeout "
            "--exists-action --trusted-host --cert --client-cert --cache-dir --keyring-provider "
            "--use-feature --use-deprecated --resume-retries"
        ),
        _fs(
            "-h --help --debug --isolated --require-virtualenv -v -vv -vvv --verbose -V --version "
            "-q -qq -qqq --quiet --no-input --no-proxy-env --no-cache-dir "
            "--disable-pip-version-check --no-color --no-python-version-warning"
        ),
        _fs("install"),
        (),
    ),
    "pipx": (
        frozenset(),
        _fs("-h --help --version -q --quiet -v --verbose --global"),
        _fs("install run"),
        (),
    ),
    "uv": (
        _fs("--directory --project --config-file --cache-dir -p --python --color"),
        _fs("-h --help -V --version -q --quiet -v --verbose -n --no-cache --offline --no-config --no-progress"),
        _fs("add run"),
        frozenset((("pip", "install"), ("tool", "install"), ("tool", "run"))),
    ),
    "gem": (
        _fs("--config-file -s --source"),
        _fs("-h --help -v --version -q --quiet -V --verbose --debug"),
        _fs("install update"),
        (),
    ),
    "cargo": (
        _fs("-C --config --color -Z"),
        _fs("-h --help -V --version -q --quiet -v -vv --verbose --offline --frozen --locked --list"),
        _fs("install"),
        (),
    ),
    "go": (_fs("-C"), _fs("-h --help"), _fs("get install"), ()),
    "brew": (frozenset(), _fs("-h --help -v --version -q --quiet -d --debug"), _fs("install upgrade"), ()),
    "clawhub": (_fs("--registry --dir"), _fs("-h --help -v --version -q --quiet"), _fs("install publish"), ()),
    "openclaw": (
        _fs("--config --profile"),
        _fs("-h --help -v --version -q --quiet"),
        frozenset(),
        frozenset((("skills", "install"), ("skills", "update"), ("plugins", "install"), ("plugins", "update"))),
    ),
    "composer": (
        _fs("-d --working-dir"),
        _fs(
            "-h --help -q --quiet -V --version --ansi --no-ansi -n --no-interaction --profile "
            "--no-plugins --no-scripts --no-cache -v -vv -vvv --verbose"
        ),
        frozenset(),
        (),
    ),
}
