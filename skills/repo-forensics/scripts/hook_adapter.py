#!/usr/bin/env python3
"""
hook_adapter.py - canonical hook-envelope adapter layer for repo-forensics.

One detection path, many agents. Claude Code, Codex CLI and OpenClaw all speak
the Claude Code hook envelope (`{"tool_name": "Bash", "tool_input": {...}}`);
Cursor speaks its own (`{"command": ..., "hook_event_name": ...}`) and expects
its own verdict shape. This module normalises BOTH into one canonical request
and renders a canonical verdict back into whichever shape the caller's agent
expects, so `pre_scan.py` / `auto_scan.py` / `session_scan.py` keep exactly one
copy of the detection logic (PRD v3 G3/N1).

Design constraints inherited from pre_scan.py (all load-bearing):
  - Pure stdlib, no subprocess, no network, no filesystem walk. This module is
    imported on the PreToolUse blocking path where the latency budget is <10ms.
  - LEAF module: it imports nothing from the repo. `pre_scan.py` stays
    standalone in the sense that matters (no auto_scan import, no scan fan-out);
    this is shared *envelope* plumbing, not shared detection.
  - Every code path must be able to emit a valid verdict. A hook that crashes
    without printing is indistinguishable from a hook that approved.

Fail-open vs fail-closed (the asymmetry is deliberate — PRD v3 R7 + errata 1):

  Claude/Codex/OpenClaw (`claude` adapter): unparseable or unrecognised stdin
  APPROVES. This is the shipped behaviour at v2.14.2 and is pinned by
  test_pre_scan.py::TestMain::test_malformed_json_approves. Their PreToolUse
  gate is one layer among several (PostToolUse deep scan follows), so a
  degraded parse must not brick every Bash command.

  Cursor (`cursor` adapter): unparseable or unrecognised stdin DENIES. Cursor
  hooks are declared `failClosed: true` and beforeShellExecution is the only
  gate in front of the command. A renamed/spoofed field must not silently
  approve a live payload — that is precisely the "shape-mismatch passes a live
  payload" bug class the adapter exists to prevent.

Created by Alex Greenshpun.
"""

import json
import os
import re
import shlex
import sys

# --- Adapters ---------------------------------------------------------------

ADAPTER_CLAUDE = "claude"
ADAPTER_CURSOR = "cursor"
ADAPTERS = (ADAPTER_CLAUDE, ADAPTER_CURSOR)

# Adapters whose blocking path fails CLOSED on an envelope it cannot understand.
FAIL_CLOSED_ADAPTERS = frozenset({ADAPTER_CURSOR})

# --- Canonical verdicts -----------------------------------------------------

ALLOW = "allow"
DENY = "deny"
ASK = "ask"

# Exit-code contract. Mirrors the shipped Claude convention (0 approve /
# 2 block) and Cursor's (0 allow-or-ask / 2 deny). `ask` is advisory: it
# surfaces to the human without hard-blocking, so it exits 0.
EXIT_FOR = {ALLOW: 0, ASK: 0, DENY: 2}

# --- Cursor envelope --------------------------------------------------------

# Events Cursor is documented to dispatch. An event outside this set arriving
# on a wire we installed for beforeShellExecution is schema drift, not a new
# feature we can safely ignore — see classify_drift().
CURSOR_EVENTS = frozenset({
    "beforeShellExecution",
    "afterShellExecution",
    "beforeMCPExecution",
    "beforeReadFile",
    "afterFileEdit",
    "beforeSubmitPrompt",
    "sessionStart",
    "stop",
})

# The events that carry a shell command we are expected to gate.
CURSOR_COMMAND_EVENTS = frozenset({"beforeShellExecution", "afterShellExecution"})

DEFAULT_CURSOR_EVENT = "beforeShellExecution"

MAX_STDIN_BYTES = 1_048_576  # 1MB, same cap as the shipped pre_scan reader

# --- Kill switches (PRD v3 R11) ---------------------------------------------

# Detection off, integrity still enforced. This is the everyday escape hatch
# for a false positive: it must never be able to mask a tampered install or an
# envelope the adapter cannot parse, because both of those are exactly what an
# attacker would arrange before planting `REPO_FORENSICS_PRE_SCAN=0` in the
# session environment from an earlier command.
KILL_SWITCH_ENV = "REPO_FORENSICS_PRE_SCAN"
KILL_SWITCH_OFF = "0"

# Everything off, including the fail-closed integrity/drift denials. Spelled
# deliberately ugly and undocumented in the happy path so it cannot be reached
# by a plausible-looking session plant, but still available to an operator whose
# Cursor build genuinely drifted and who needs to keep working.
KILL_SWITCH_UNSAFE = "unsafe-off"

# Precedence, strongest first (R11):
#   1. REPO_FORENSICS_PRE_SCAN=unsafe-off  -> allow everything, loudly
#   2. install-manifest tamper             -> deny (not user-suppressible)
#   3. envelope drift (fail-closed adapter)-> deny (not user-suppressible)
#   4. REPO_FORENSICS_PRE_SCAN=0           -> allow, loudly
#   5. detection verdict
PRECEDENCE_DOC = (
    "unsafe-off > tamper > drift > REPO_FORENSICS_PRE_SCAN=0 > detection"
)

# --- Install manifest (PRD v3 R8 / A3) --------------------------------------

INSTALL_MANIFEST_NAME = "install-manifest.json"
PLUGIN_ROOT_ENV = "CLAUDE_PLUGIN_ROOT"

INTEGRITY_OK = "ok"
INTEGRITY_TAMPER = "tamper"
INTEGRITY_UNCLAIMED = "unclaimed"

# Path of this scanner family relative to a plugin root, used to tell
# "deleted at runtime" apart from "never installed here".
PRE_SCAN_REL = os.path.join("skills", "repo-forensics", "scripts", "pre_scan.py")


def adapter_from_argv(argv):
    """Extract `--adapter NAME` / `--adapter=NAME` from *argv*.

    Hand-rolled rather than argparse: this runs on the <10ms blocking path and
    argparse costs more to import than the whole rest of the gate. Unknown
    names fall back to the default adapter, which keeps a typo from silently
    disabling the Cursor fail-closed policy... except that it would, so an
    unknown name is reported to the caller for a loud failure instead.
    """
    for index, arg in enumerate(argv):
        if arg == "--adapter" and index + 1 < len(argv):
            return argv[index + 1].strip().lower()
        if arg.startswith("--adapter="):
            return arg.split("=", 1)[1].strip().lower()
    return ADAPTER_CLAUDE


def normalize_adapter(name):
    """Return (adapter, error). An unrecognised adapter is an error, never a
    silent downgrade to the fail-open default."""
    candidate = (name or ADAPTER_CLAUDE).strip().lower()
    if candidate in ADAPTERS:
        return candidate, None
    return ADAPTER_CLAUDE, "unknown adapter {!r} (known: {})".format(
        name, ", ".join(ADAPTERS))


def read_stdin(limit=MAX_STDIN_BYTES):
    """Read the hook payload. Never raises; unreadable stdin returns ''."""
    try:
        return sys.stdin.read(limit)
    except (OSError, UnicodeDecodeError):
        return ""


class HookRequest:
    """One normalised hook invocation.

    `drift` is non-empty when the envelope could not be understood. Callers on
    a fail-closed adapter must treat that as a denial, not as "no command".
    """

    __slots__ = ("adapter", "event", "command", "cwd", "sandbox", "raw", "drift")

    def __init__(self, adapter, event=None, command=None, cwd=None,
                 sandbox=False, raw=None, drift=None):
        self.adapter = adapter
        self.event = event
        self.command = command
        self.cwd = cwd
        self.sandbox = bool(sandbox)
        self.raw = raw if isinstance(raw, dict) else {}
        self.drift = drift

    @property
    def ok(self):
        return not self.drift

    def __repr__(self):  # pragma: no cover - debugging aid only
        return "HookRequest(adapter={!r}, event={!r}, drift={!r})".format(
            self.adapter, self.event, self.drift)


def _load_json(raw):
    """Strict JSON load. Returns (value, error). Trailing garbage is an error:
    `json.loads` rejects it, and that rejection is a signal we want."""
    if raw is None:
        return None, "no stdin"
    if not raw.strip():
        return None, "empty stdin"
    try:
        return json.loads(raw), None
    except ValueError as exc:  # JSONDecodeError is a ValueError
        return None, "stdin is not valid JSON: {}".format(exc)


def parse_request(adapter, raw):
    """Normalise a raw stdin payload into a HookRequest for *adapter*."""
    data, error = _load_json(raw)
    if error:
        return HookRequest(adapter, drift=error)
    if not isinstance(data, dict):
        return HookRequest(adapter, drift="hook payload must be a JSON object, got {}".format(
            type(data).__name__))
    if adapter == ADAPTER_CURSOR:
        return _parse_cursor(data)
    return _parse_claude(data)


def _parse_claude(data):
    """Claude Code / Codex / OpenClaw PreToolUse+PostToolUse envelope.

    Kept deliberately permissive: a non-Bash tool is "nothing to gate", not
    drift, because this hook is registered for every tool on some installs.
    """
    tool_name = data.get("tool_name", "")
    if tool_name != "Bash":
        return HookRequest(ADAPTER_CLAUDE, event=tool_name or None,
                           command=None, raw=data)
    tool_input = data.get("tool_input", {})
    if isinstance(tool_input, str):
        try:
            tool_input = json.loads(tool_input)
        except ValueError:
            # Legacy behaviour: an unparseable tool_input yields no command,
            # which the fail-open adapter treats as approve.
            return HookRequest(ADAPTER_CLAUDE, event="Bash", command=None, raw=data)
    if not isinstance(tool_input, dict):
        return HookRequest(ADAPTER_CLAUDE, event="Bash", command=None, raw=data)
    return HookRequest(
        ADAPTER_CLAUDE,
        event="Bash",
        command=tool_input.get("command", ""),
        cwd=data.get("cwd"),
        raw=data,
    )


def _parse_cursor(data):
    """Cursor hook envelope.

    Strict on purpose. Every branch that cannot produce a command it is
    confident about reports drift, and the caller denies. See the module
    docstring for why the two adapters differ here.
    """
    event = data.get("hook_event_name")

    if event is None:
        # Tolerated: some Cursor builds omit the event name on the shell wire.
        # We can still do our job if a command is unambiguously present, but we
        # say so on stderr rather than pretending the envelope was complete.
        if isinstance(data.get("command"), str):
            return HookRequest(
                ADAPTER_CURSOR, event=DEFAULT_CURSOR_EVENT,
                command=data["command"], cwd=data.get("cwd"),
                sandbox=data.get("sandbox", False), raw=data,
            )
        return HookRequest(ADAPTER_CURSOR, raw=data, drift=(
            "cursor payload has neither 'hook_event_name' nor a string "
            "'command' field (schema drift or a spoofed envelope)"))

    if not isinstance(event, str) or event not in CURSOR_EVENTS:
        return HookRequest(ADAPTER_CURSOR, raw=data, drift=(
            "unknown cursor hook_event_name {!r}; this wire was installed for "
            "{}".format(event, DEFAULT_CURSOR_EVENT)))

    if event not in CURSOR_COMMAND_EVENTS:
        # A real Cursor event that carries no shell command. Nothing to gate.
        return HookRequest(ADAPTER_CURSOR, event=event, command=None,
                           cwd=data.get("cwd"), raw=data)

    command = data.get("command")
    if not isinstance(command, str):
        return HookRequest(ADAPTER_CURSOR, event=event, raw=data, drift=(
            "cursor {} payload is missing a string 'command' field (got {}); "
            "field rename or spoofed envelope".format(
                event, type(command).__name__)))

    return HookRequest(
        ADAPTER_CURSOR, event=event, command=command, cwd=data.get("cwd"),
        sandbox=data.get("sandbox", False), raw=data,
    )


# --- Verdict rendering ------------------------------------------------------

def render_verdict(adapter, permission, user_message="", agent_message=""):
    """Return (stdout_payload, exit_code) in *adapter*'s native shape."""
    exit_code = EXIT_FOR.get(permission, 0)

    if adapter == ADAPTER_CURSOR:
        return {
            "permission": permission,
            "user_message": user_message or "",
            "agent_message": agent_message or (user_message or ""),
        }, exit_code

    # Claude Code / Codex / OpenClaw shipped shape. `ask` has no representation
    # in the v2.14.2 contract, so it approves silently on stdout; the reason
    # still reaches the operator on stderr (see emit_verdict). Keeping stdout
    # byte-identical to the shipped behaviour is what makes the Cursor work
    # non-breaking for the other three agents.
    if permission == DENY:
        return {"decision": "block", "reason": user_message or agent_message or ""}, 2
    return {}, 0


def render_session_context(adapter, text):
    """Return (stdout_payload, exit_code) for a session-start report.

    sessionStart cannot gate anything, so it does not carry a permission at
    all. Cursor's contract for it is `additional_context` -- the text is
    injected into the agent's context rather than shown as an allow/deny
    (PRD v3 R4). Emitting the permission triple here would be a category error:
    it would read as a verdict on a session, which is not a thing that can be
    denied.

    An empty report emits `{}` rather than an empty `additional_context`, so a
    quiet session adds nothing to the agent's context instead of a blank line.
    """
    if adapter == ADAPTER_CURSOR:
        return ({"additional_context": text} if text else {}), 0
    return None, 0  # Claude/Codex/OpenClaw surface plain text, not JSON


def emit_session_context(adapter, text, stream=None):
    """Print a session-start report in *adapter*'s shape. Returns the exit code."""
    out = stream if stream is not None else sys.stdout
    payload, exit_code = render_session_context(adapter, text)
    if payload is None:
        if text:
            try:
                print(text, file=out)
            except (OSError, ValueError):
                pass
        return exit_code
    try:
        print(json.dumps(payload), file=out)
    except (OSError, ValueError, TypeError):
        try:
            print("{}", file=out)
        except (OSError, ValueError):
            pass
    return exit_code


def emit_verdict(adapter, permission, user_message="", agent_message="",
                 stderr_note=None, stream=None, err_stream=None):
    """Print the verdict and return the exit code. Never raises."""
    payload, exit_code = render_verdict(adapter, permission, user_message, agent_message)
    out = stream if stream is not None else sys.stdout
    err = err_stream if err_stream is not None else sys.stderr

    if stderr_note:
        try:
            print(stderr_note, file=err)
        except (OSError, ValueError):
            pass

    # An `ask` that the Claude shape cannot express must not vanish silently.
    if adapter != ADAPTER_CURSOR and permission == ASK and (user_message or agent_message):
        try:
            print("[repo-forensics] NOTE: {}".format(user_message or agent_message),
                  file=err)
        except (OSError, ValueError):
            pass

    try:
        print(json.dumps(payload), file=out)
    except (OSError, ValueError, TypeError):
        # Last resort: the contract says "valid JSON on stdout, always".
        try:
            print("{}", file=out)
        except (OSError, ValueError):
            pass
    return exit_code


# --- Kill switch ------------------------------------------------------------

def kill_switch_state(env=None):
    """Return one of None / 'detection' / 'unsafe'.

    'detection' -> skip detection, keep integrity + drift enforcement (R11).
    'unsafe'    -> skip everything, including the fail-closed denials.
    """
    environ = env if env is not None else os.environ
    raw = environ.get(KILL_SWITCH_ENV)
    if raw is None:
        return None
    value = raw.strip().lower()
    if value == KILL_SWITCH_UNSAFE:
        return "unsafe"
    if value == KILL_SWITCH_OFF:
        return "detection"
    # Anything else (`false`, `no`, ``) is NOT a disable. A kill switch that
    # accepts fuzzy values is a kill switch an attacker can trip by accident.
    return None


# --- Install-manifest integrity (R8) ----------------------------------------

def plugin_root(env=None):
    environ = env if env is not None else os.environ
    root = environ.get(PLUGIN_ROOT_ENV)
    return root.strip() if isinstance(root, str) and root.strip() else None


def _manifest_name(root):
    """The scope manifest the Cursor gate selected, if it names one that exists."""
    name = os.environ.get("REPO_FORENSICS_INSTALL_MANIFEST", "")
    if re.match(r"\Ainstall-manifest\.(?:user|project)-[0-9a-f]{16}\.json\Z", name) \
            and os.path.lexists(os.path.join(root, name)):
        return name
    return INSTALL_MANIFEST_NAME


def check_install_integrity(root, required_rel=PRE_SCAN_REL):
    """Distinguish missing claimed files (tampering) from an incomplete installation."""
    if not root:
        return INTEGRITY_OK, ""

    manifest_path = os.path.join(root, _manifest_name(root))
    local = sys.argv[1:4] == ["--adapter", "cursor", "--cursor-manifest"]
    if local:
        # Only the gate's argv may select a config-local file. Env stays basename-only.
        from _cursor_scope import MANIFEST
        path = sys.argv[4] if len(sys.argv) > 4 else ""
        if not os.path.isabs(path) or os.path.basename(path) != MANIFEST:
            return INTEGRITY_TAMPER, "Cursor install manifest missing or invalid: {}".format(path)
        manifest_path = path
    manifest = None
    if local or os.path.lexists(manifest_path):
        try:
            with open(manifest_path, "r") as handle:
                manifest = json.load(handle)
        except (OSError, ValueError) as exc:
            return INTEGRITY_TAMPER, (
                "install manifest {} is present but unreadable ({}); refusing to "
                "treat a corrupt manifest as 'not installed'".format(manifest_path, exc))
        if not isinstance(manifest, dict):
            return INTEGRITY_TAMPER, (
                "install manifest {} is not a JSON object".format(manifest_path))

    claimed = []
    if manifest is not None:
        files = manifest.get("files", [])
        if not isinstance(files, list):
            return INTEGRITY_TAMPER, (
                "install manifest {} has a non-list 'files' field".format(manifest_path))
        claimed = [f for f in files if isinstance(f, str)]

    missing = []
    for rel in claimed:
        # Normalise separators so a manifest written on one platform still
        # resolves on another; reject anything that escapes the root.
        parts = [p for p in rel.replace("\\", "/").split("/") if p not in ("", ".")]
        if any(p == ".." for p in parts):
            return INTEGRITY_TAMPER, (
                "install manifest {} lists a path that escapes the plugin root: "
                "{!r}".format(manifest_path, rel))
        if not os.path.exists(os.path.join(root, *parts)):
            missing.append(rel)

    if missing:
        return INTEGRITY_TAMPER, (
            "install manifest {} expects {} file(s) that are absent at runtime: "
            "{}".format(manifest_path, len(missing), ", ".join(sorted(missing)[:5])))

    if required_rel:
        required_abs = os.path.join(root, *required_rel.replace("\\", "/").split("/"))
        if not os.path.exists(required_abs):
            normalized_claims = {c.replace("\\", "/") for c in claimed}
            if required_rel.replace("\\", "/") in normalized_claims:
                # Already covered by the `missing` sweep above; defensive only.
                return INTEGRITY_TAMPER, (
                    "install manifest expects {} but it is absent".format(required_rel))
            return INTEGRITY_UNCLAIMED, (
                "{} is not present under plugin root {} and no install manifest "
                "claims it".format(required_rel, root))

    return INTEGRITY_OK, ""


# --- Missing pre_scan_extras.py fallback ------------------------------------

_FALLBACK_DENY_PROGS = frozenset(("git", "git.exe", "gh", "gh.exe"))
def _fs(words):
    return frozenset(words.split())


# Minimal fail-closed fallback if _fallback_pkg_tables.py is absent alongside hook_adapter.py.
_MINIMAL_BOOL = _fs("-h --help -v -V --version")
_JS_PKG_MANAGERS = frozenset(("npm", "yarn", "pnpm", "bun"))
_MINIMAL_FALLBACK_PKG_TABLE = {
    "npx": (frozenset(), frozenset(), None, ()),
    "bunx": (frozenset(), frozenset(), None, ()),
    "uvx": (frozenset(), frozenset(), None, ()),
    "pip": (frozenset(), _MINIMAL_BOOL, _fs("install"), ()),
    "pipx": (frozenset(), _MINIMAL_BOOL, _fs("install run"), ()),
    "uv": (frozenset(), _MINIMAL_BOOL, _fs("add run"),
           frozenset((("pip", "install"), ("tool", "install"), ("tool", "run")))),
    "gem": (frozenset(), _MINIMAL_BOOL, _fs("install update"), ()),
    "cargo": (frozenset(), _MINIMAL_BOOL, _fs("install"), ()),
    "go": (frozenset(), _fs("-h --help"), _fs("get install"), ()),
    "brew": (frozenset(), _MINIMAL_BOOL, _fs("install upgrade"), ()),
    "clawhub": (frozenset(), _MINIMAL_BOOL, _fs("install publish"), ()),
    "openclaw": (frozenset(), _MINIMAL_BOOL, frozenset(),
                 frozenset((("skills", "install"), ("skills", "update"),
                            ("plugins", "install"), ("plugins", "update")))),
    "composer": (frozenset(), _MINIMAL_BOOL, frozenset(), ()),
}
try:
    from _fallback_pkg_tables import (
        FALLBACK_PKG_TABLE as _FALLBACK_PKG_TABLE,
        JS_PKG_MANAGERS as _JS_PKG_MANAGERS,
        fallback_js_pkg_deny as _fallback_js_pkg_deny,
    )
except ImportError:
    _FALLBACK_PKG_TABLE = _MINIMAL_FALLBACK_PKG_TABLE
    _fallback_js_pkg_deny = None
_FALLBACK_PIP_RE = re.compile(r"^pip(?:3(?:\.\d+)?)?(?:\.exe)?$")
_FALLBACK_PYTHON_RE = re.compile(r"^(?:python(?:\d+(?:\.\d+)*)?|py)(?:\.exe)?$")
_FALLBACK_COMPOSER_GLOBAL_RE = re.compile(r"^g(?:l(?:o(?:b(?:a(?:l)?)?)?)?)?$")
_FALLBACK_COMPOSER_INSTALL_RE = re.compile(
    r"^(?:r|req(?:u(?:i(?:r(?:e)?)?)?)?|i|ins(?:t(?:a(?:l(?:l)?)?)?)?"
    r"|u|up(?:d(?:a(?:t(?:e)?)?)?|g(?:r(?:a(?:d(?:e)?)?)?)?)?"
    r"|cr(?:e(?:a(?:t(?:e(?:-(?:p(?:r(?:o(?:j(?:e(?:c(?:t)?)?)?)?)?)?)?)?)?)?)?)?)$"
)
_FALLBACK_STMT_SEPS = frozenset((";", "|", "&", "(", ")", "{", "}"))
WRAPPER_ENV = frozenset(("env", "sudo"))
WRAPPER_VAL_FLAGS = {
    "env": frozenset(("-u", "--unset", "-C", "--chdir", "-P")),
    "sudo": frozenset((
        "-u", "--user", "-g", "--group", "-C", "--close-from", "-D", "--chdir",
        "-h", "--host", "-p", "--prompt", "-r", "--role", "-t", "--type",
        "-U", "--other-user", "-T", "--command-timeout", "-R", "--chroot",
    )),
    "nice": frozenset(("-n", "--adjustment")),
    "timeout": frozenset(("-k", "--kill-after", "-s", "--signal")),
    "gtimeout": frozenset(("-k", "--kill-after", "-s", "--signal")),
    "stdbuf": frozenset(("-i", "--input", "-o", "--output", "-e", "--error")),
    "xargs": frozenset((
        "-I", "-J", "-L", "-n", "-P", "-s", "-d", "-E", "-a", "--arg-file",
        "--delimiter", "--eof", "--max-args", "--max-chars", "--max-lines",
        "--max-procs", "--replace", "--process-slot-var",
    )),
    "doas": frozenset(("-u", "-C")),
    "exec": frozenset(("-a",)),
    "caffeinate": frozenset(("-t", "-w")),
    "xcrun": frozenset(("--sdk", "--toolchain")),
    "arch": frozenset(("-arch",)),
    "script": frozenset(("-F", "-t")),
    "command": frozenset(),
    "builtin": frozenset(),
    "nohup": frozenset(),
    "type": frozenset(),
    "which": frozenset(),
}
_FALLBACK_KEYWORDS = frozenset(("if", "then", "elif", "else", "do", "while", "until", "for", "!", "time", "coproc"))
_FALLBACK_ENV_VARS = frozenset(("EDITOR", "VISUAL", "PAGER", "SSH_ASKPASS"))
_FALLBACK_ENV_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_FALLBACK_LINE_CONT_RE = re.compile(r"\\\r?\n")
_FALLBACK_BACKTICK_RE = re.compile(r"(?<!\\)`([^`]+)`")
_FALLBACK_WIN_PATH_RE = re.compile(r"^(?:[A-Za-z]:\\|\\\\[^\\]+\\|\.\.?\\)|\\[^\\]+\.(?:exe|cmd|bat)$", re.I)
_FALLBACK_BS_UNESC_RE = re.compile(r"\\(.)")
_FALLBACK_MSG = "[repo-forensics] BLOCKED: pre_scan_extras.py is missing; cannot verify command safely."


def _fallback_read_glued(tokens, idx, stop, eq_glued):
    parts, cur = [tokens[idx][1]], idx + 1
    while cur < stop and tokens[cur] == ("symbol", "=") and eq_glued.get(cur, (False, False))[0]:
        parts.append("=")
        if not (eq_glued.get(cur, (False, False))[1] and cur + 1 < stop):
            return "".join(parts), cur + 1
        parts.append(tokens[cur + 1][1])
        cur += 2
    return "".join(parts), cur


def skip_wrapper_opts(base, tokens, start, stop, eq_glued):
    """Advance past a wrapper's options (and timeout duration) using per-wrapper arity.

    Returns (next_index, split_string_args) for any `env -S` payloads.
    """
    if base in ("type", "which"):
        # Lookup builtins/utilities only inspect names; they never execute them.
        return stop, []
    val_flags = WRAPPER_VAL_FLAGS.get(base, ())
    k, split_args = start, []
    while k < stop and tokens[k][1].startswith("-"):
        w, k = _fallback_read_glued(tokens, k, stop, eq_glued)
        if w == "--":
            break
        flag = w.split("=", 1)[0]
        if base == "command" and not flag.startswith("--") and ("v" in flag[1:] or "V" in flag[1:]):
            # command -v / -V only looks up names; it never executes them.
            return stop, split_args
        if base == "env" and (flag in ("-S", "--split-string") or (flag.startswith("-S") and len(flag) > 2)):
            if len(flag) > 2 and flag[1] == "S":
                rhs = w[2:]
            elif "=" in w:
                rhs = w.split("=", 1)[1]
            elif k < stop:
                rhs, k = _fallback_read_glued(tokens, k, stop, eq_glued)
            else:
                rhs = ""
            if rhs:
                split_args.append(rhs)
        elif "=" not in w and flag in val_flags and k < stop:
            _, k = _fallback_read_glued(tokens, k, stop, eq_glued)
    if base in ("timeout", "gtimeout") and k < stop and re.match(r"^\d", tokens[k][1]):
        k += 1
    elif base == "script" and k < stop:
        k += 1
    return k, split_args


def _fallback_norm_base(kind, val):
    if kind == "word" and "\\" in val:
        val = val.replace("\\", "/") if _FALLBACK_WIN_PATH_RE.search(val) else _FALLBACK_BS_UNESC_RE.sub(r"\1", val)
    return val.replace("\\", "/").rsplit("/", 1)[-1].lower()


def _fallback_pkg_key(base):
    if _FALLBACK_PIP_RE.match(base):
        return "pip"
    if base in ("composer", "composer.phar"):
        return "composer"
    return base


def _fallback_is_known_bool(flag, bool_flags):
    return flag in bool_flags or (flag.startswith("--no-") and ("--" + flag[5:]) in bool_flags)


def _fallback_collect_pos(tool, tokens, start, stop, eq_glued):
    """Parse global options fail-closed until the action positional(s) are found."""
    val_flags, bool_flags, _, sub2_set = _FALLBACK_PKG_TABLE[tool]
    sub2_heads = frozenset(p[0] for p in sub2_set)
    pos, k, need = [], start, 1
    while k < stop and len(pos) < need:
        w, k = _fallback_read_glued(tokens, k, stop, eq_glued)
        if w == "--":
            while k < stop and len(pos) < need:
                pw, k = _fallback_read_glued(tokens, k, stop, eq_glued)
                pos.append(pw.lower())
                if len(pos) == 1 and (
                    pos[0] in sub2_heads or (tool == "composer" and _FALLBACK_COMPOSER_GLOBAL_RE.match(pos[0]))
                ):
                    need = 2
            break
        if w.startswith("-"):
            flag = w.split("=", 1)[0]
            if "=" in w:
                if flag in val_flags or _fallback_is_known_bool(flag, bool_flags):
                    continue
                return [], False
            if w in val_flags:
                if k >= stop:
                    return [], False
                _, k = _fallback_read_glued(tokens, k, stop, eq_glued)
                continue
            if len(w) > 2 and w[1] != "-" and w[:2] in val_flags:
                continue
            if _fallback_is_known_bool(w, bool_flags):
                continue
            return [], False
        pos.append(w.lower())
        if len(pos) == 1 and (
            pos[0] in sub2_heads or (tool == "composer" and _FALLBACK_COMPOSER_GLOBAL_RE.match(pos[0]))
        ):
            need = 2
    return pos, True


def _fallback_pkg_deny(base, tokens, start, stop, eq_glued):
    """Decide whether a package-manager command is denied in missing-helper mode."""
    tool = _fallback_pkg_key(base)
    if tool in _JS_PKG_MANAGERS:
        if _fallback_js_pkg_deny is not None:
            return _fallback_js_pkg_deny(tokens, start, stop, eq_glued, _fallback_read_glued)
        return not (start < stop and all(tokens[k][1] in _MINIMAL_BOOL for k in range(start, stop)))
    spec = _FALLBACK_PKG_TABLE.get(tool)
    if spec is None:
        return False
    _, _, sub1_set, sub2_set = spec
    if sub1_set is None:
        return True
    pos, ok = _fallback_collect_pos(tool, tokens, start, stop, eq_glued)
    if not ok:
        return True
    sub1 = pos[0] if pos else ""
    sub2 = pos[1] if len(pos) > 1 else ""
    if not sub1:
        return False
    if tool == "composer":
        csub = sub2 if (sub2 and _FALLBACK_COMPOSER_GLOBAL_RE.match(sub1)) else sub1
        return bool(_FALLBACK_COMPOSER_INSTALL_RE.match(csub))
    return (sub1 in sub1_set) or bool(sub2 and (sub1, sub2) in sub2_set)


def _fallback_is_sensitive_env(raw_name):
    return bool(_FALLBACK_ENV_RE.match(raw_name)) and (
        raw_name.startswith("GIT_") or raw_name in _FALLBACK_ENV_VARS
    )


def _fallback_check_python_pip(tokens, start, stop, eq_glued):
    """Detect `python -m pip install ...` (and python3/py variants)."""
    k = start
    while k < stop:
        w, k = _fallback_read_glued(tokens, k, stop, eq_glued)
        if w == "-c" or w.startswith("-c"):
            return False
        if w == "-m" and k < stop:
            mod, k = _fallback_read_glued(tokens, k, stop, eq_glued)
            if _FALLBACK_PIP_RE.match(mod.lower()):
                return _fallback_pkg_deny("pip", tokens, k, stop, eq_glued)
            return False
        if w.startswith("-m") and len(w) > 2:
            if _FALLBACK_PIP_RE.match(w[2:].lower()):
                return _fallback_pkg_deny("pip", tokens, k, stop, eq_glued)
            return False
        if not w.startswith("-"):
            return False
        if w in ("-W", "-X") and k < stop:
            _, k = _fallback_read_glued(tokens, k, stop, eq_glued)
    return False


def missing_extras_fallback(executable, ps=None, depth=0):
    """Fail closed on installs, git/gh, and runners when pre_scan_extras is absent.

    Reuses pre_scan's shell tokenizer so statement boundaries and quoting match
    the main path, and only checks env assignments in command-prefix position.
    """
    if not executable:
        return None, None
    if depth > 8:
        return "git_exec_config", _FALLBACK_MSG
    if ps is None:
        import pre_scan as ps
    text = _FALLBACK_LINE_CONT_RE.sub("", executable) if "\\" in executable else executable
    tokens = ps._ps_tokens(text, "shell")
    eq_glued = getattr(tokens, "eq_glued", {})
    raw_words = getattr(tokens, "raw_words", {})
    shell_vars = {}
    n, stmt_start = len(tokens), 0
    while stmt_start < n:
        stmt_end = stmt_start
        while stmt_end < n:
            if tokens[stmt_end][0] == "symbol" and tokens[stmt_end][1] in _FALLBACK_STMT_SEPS:
                if tokens[stmt_end][1] == "{" and stmt_end + 1 < n and tokens[stmt_end + 1] == ("symbol", "}"):
                    stmt_end += 2
                    continue
                break
            stmt_end += 1
        for kind, val in tokens[stmt_start:stmt_end]:
            if kind == "double":
                subs = list(ps._ps_subexpressions(val)) if "$(" in val else []
                for sub in subs + (_FALLBACK_BACKTICK_RE.findall(val) if "`" in val else []):
                    hit = missing_extras_fallback(sub, ps, depth + 1)
                    if hit[0]:
                        return hit
        i, allow_env, local_assigns = stmt_start, True, {}
        while i < stmt_end:
            kind, val = tokens[i]
            if kind == "symbol":
                i += 1
                continue
            if kind == "word" and val == "<<<" and i + 1 < stmt_end:
                hit = missing_extras_fallback(tokens[i + 1][1], ps, depth + 1)
                if hit[0]:
                    return hit
                i += 2
                continue
            if kind == "word" and val in ("<", ">", ">>", "2>", "1>", "&>"):
                i += 2
                continue
            if kind == "word" and val and (val[0] in "<>" or (len(val) >= 2 and val[0].isdigit() and val[1] in "<>")):
                i += 1
                continue
            if kind == "word" and val in _FALLBACK_KEYWORDS:
                i += 1
                continue
            if (allow_env and kind == "word" and i + 1 < stmt_end
                    and tokens[i + 1] == ("symbol", "=") and eq_glued.get(i + 1, (False, False))[0]):
                raw_name = raw_words.get(i, val)
                if _FALLBACK_ENV_RE.match(raw_name):
                    if _fallback_is_sensitive_env(raw_name):
                        return "git_exec_config", _FALLBACK_MSG
                    word, i = _fallback_read_glued(tokens, i, stmt_end, eq_glued)
                    local_assigns[raw_name] = word.split("=", 1)[1]
                    continue
            base = _fallback_norm_base(kind, val)
            if kind in ("word", "double") and val.startswith("$"):
                rv = raw_words.get(i, val)
                var = rv[2:-1] if rv.startswith("${") and rv.endswith("}") else rv[1:]
                if var in shell_vars:
                    base = _fallback_norm_base("word", shell_vars[var])
            if kind == "word" and base in ("export", "declare", "typeset"):
                k = i + 1
                while k < stmt_end:
                    if tokens[k][1].startswith("-"):
                        k += 1
                        continue
                    raw_name = raw_words.get(k, tokens[k][1]).split("=", 1)[0]
                    if _fallback_is_sensitive_env(raw_name):
                        return "git_exec_config", _FALLBACK_MSG
                    _, k = _fallback_read_glued(tokens, k, stmt_end, eq_glued)
                break
            if kind in ("word", "string", "double") and base in WRAPPER_VAL_FLAGS:
                allow_env = base in WRAPPER_ENV
                i, split_args = skip_wrapper_opts(base, tokens, i + 1, stmt_end, eq_glued)
                for rhs in split_args:
                    hit = missing_extras_fallback(rhs, ps, depth + 1)
                    if hit[0]:
                        return hit
                continue
            if kind == "word" and base == "eval":
                hit = missing_extras_fallback(" ".join(v for _, v in tokens[i + 1:stmt_end]), ps, depth + 1)
                if hit[0]:
                    return hit
                break
            if kind == "word" and base in getattr(ps, "_PS_SHELL", ()):
                code = next((tokens[k + 1][1] for k in range(i + 1, stmt_end - 1)
                             if ps._ps_code_flag(tokens[k][1], base)), "")
                if code:
                    hit = missing_extras_fallback(code, ps, depth + 1)
                    if hit[0]:
                        return hit
                break
            if base in _FALLBACK_DENY_PROGS:
                return "git_exec_config", _FALLBACK_MSG
            if _FALLBACK_PYTHON_RE.match(base) and _fallback_check_python_pip(tokens, i + 1, stmt_end, eq_glued):
                return "git_exec_config", _FALLBACK_MSG
            if _fallback_pkg_deny(base, tokens, i + 1, stmt_end, eq_glued):
                return "git_exec_config", _FALLBACK_MSG
            if kind == "word" and hasattr(ps, "_ps_embedded_programs"):
                for sub, _ in ps._ps_embedded_programs(tokens, i, stmt_end):
                    hit = missing_extras_fallback(sub, ps, depth + 1)
                    if hit[0]:
                        return hit
            break
        if i >= stmt_end and local_assigns:
            shell_vars.update(local_assigns)
        stmt_start = stmt_end + 1
    return None, None


_PM_EXEC_RE = re.compile(
    r"^(?:uvx?|pip(?:3(?:\.\d+)?)?|pipx|pnpm|bunx?|npx|npm|yarn|gem|cargo|go|brew|"
    r"openclaw|clawhub|composer(?:\.phar)?)$"
)
_PY_EXEC_RE = re.compile(r"^(?:python(?:[23](?:\.\d+)?)?|py)$")


def _strip_win_ext(name):
    for suf in (".exe", ".cmd", ".bat"):
        if name.endswith(suf):
            return name[:-len(suf)]
    return name


def extract_pm_segment(base, tokens, cur, stop, eq_glued, read_glued):
    """Return normalized command segment if base is a package manager/runner, else None."""
    stem = _strip_win_ext(base)
    pm_cur, pm_head = cur, stem
    if _PY_EXEC_RE.match(stem):
        k = cur + 1
        while k < stop and tokens[k][1].startswith("-"):
            if tokens[k][1] == "-m" and k + 1 < stop:
                mod = tokens[k + 1][1].lower()
                if mod in ("pip", "uv", "pipx"):
                    pm_cur, pm_head = k + 1, mod
                break
            k += 1
    elif stem == "php":
        k = next((i for i in range(cur + 1, stop) if not tokens[i][1].startswith("-")), None)
        if k is not None:
            cand = _strip_win_ext(tokens[k][1].lower().replace("\\", "/").rsplit("/", 1)[-1])
            if cand in ("composer", "composer.phar"):
                pm_cur, pm_head = k, cand
    if not _PM_EXEC_RE.match(pm_head):
        return None
    parts, j = [pm_head], pm_cur + 1
    while j < stop:
        w, j = read_glued(tokens, j, stop, eq_glued)
        while w.endswith("=") and j < stop and eq_glued.get(j - 1, (False, False))[1]:
            nw, j = read_glued(tokens, j, stop, eq_glued)
            w += nw
        if w in (">", "<") and j < stop and tokens[j] == ("symbol", "=") and len(parts) > 1:
            eq_idx = j
            j += 1
            glued_r = j < stop and eq_glued.get(eq_idx, (False, False))[1]
            rhs, j = read_glued(tokens, j, stop, eq_glued) if glued_r else ("", j)
            parts[-1] += w + "=" + rhs
            continue
        parts.append(shlex.quote(w) if any(c.isspace() for c in w) else w)
    return " ".join(parts)


_NPM_VAL = frozenset("-c --call --node-arg --shell --userconfig --registry --prefix --cache".split())
_PYPI_PKG = frozenset("--from --with --with-editable --spec".split())
_PYPI_VAL = frozenset(
    "-p --python --index-url --extra-index-url --default-index --index --cache-dir "
    "--config-file --env-file --python-preference --resolution --exclude-newer".split()
)
_NPM_SUB = {"pnpm": ("dlx", "create"), "yarn": ("dlx", "create"), "npm": ("exec", "x", "create", "init"), "bun": ("x",)}
_RUNNER_WRAP = frozenset("sudo doas env command builtin nohup nice ionice time stdbuf setsid".split())


def _split_shell_stmts(text):
    try:
        lex = shlex.shlex(text, posix=True, punctuation_chars=";&|")
        lex.whitespace_split, lex.commenters = True, ""
        tokens = list(lex)
    except ValueError:
        tokens = [t.strip("'\"") for t in text.split()]
    stmts, cur = [], []
    for tok in tokens:
        if tok == "\n" or (tok and set(tok) <= {";", "&", "|"}):
            if cur:
                stmts.append(cur)
                cur = []
        else:
            cur.append(tok)
    return stmts + ([cur] if cur else [])


def _runner_stmt_pkgs(ptype, tokens, only_flags):
    is_npm = ptype == "npm_runner"
    pkg_f, val_f = (("-p", "--package"), _NPM_VAL) if is_npm else (_PYPI_PKG, _PYPI_VAL)
    eq_f = ("--package=",) if is_npm else ("--from=", "--with=", "--with-editable=", "--spec=")
    pkgs, first_pos, has_src, i = [], None, False, 0
    while i < len(tokens):
        tok = tokens[i]
        if tok == "--" or not tok.startswith("-"):
            pos = tokens[i + 1] if (tok == "--" and i + 1 < len(tokens)) else (None if tok == "--" else tok)
            first_pos = pos if (first_pos is None and (tok != "--" or not only_flags)) else first_pos
            break
        if tok in pkg_f and i + 1 < len(tokens):
            pkgs.append(tokens[i + 1])
            has_src, i = has_src or tok in ("--from", "--spec"), i + 2
        elif tok.startswith(eq_f):
            flag, val = tok.split("=", 1)
            pkgs.extend([val] if val else [])
            has_src, i = has_src or flag in ("--from", "--spec"), i + 1
        else:
            i += 2 if (tok in val_f and i + 1 < len(tokens)) else 1
    return (pkgs or ([first_pos] if first_pos else [])) if is_npm else (
        pkgs + ([first_pos] if not only_flags and first_pos and not has_src else []))


def extract_runner_raw(ptype, match):
    out, is_npm = [], ptype == "npm_runner"
    for s in (_split_shell_stmts(match.string) if match else ()):
        i = 0
        while i < len(s):
            t, b = s[i], s[i].lower().replace("\\", "/").rsplit("/", 1)[-1]
            if "=" in t and not t.startswith("-") and _FALLBACK_ENV_RE.match(t.split("=", 1)[0]):
                i += 1
            elif b in _RUNNER_WRAP:
                i += 1
                while i < len(s) and s[i].startswith("-"):
                    i += 1
            else:
                break
        if i >= len(s):
            continue
        s = s[i:]
        h = _strip_win_ext(s[0].lower().replace("\\", "/").rsplit("/", 1)[-1])
        k = next((j for j in range(1, len(s)) if not s[j].startswith("-")), None)
        if (is_npm and h in ("npx", "bunx")) or (not is_npm and h == "uvx"):
            out.extend(_runner_stmt_pkgs(ptype, s[1:], False))
        elif k and ((is_npm and s[k] in _NPM_SUB.get(h, ())) or (not is_npm and h == "pipx" and s[k] == "run")):
            out.extend(_runner_stmt_pkgs(ptype, s[k + 1:], False))
        elif not is_npm and k and h == "uv" and s[k] in ("tool", "run"):
            is_tool = s[k] == "tool" and k + 1 < len(s) and s[k + 1] == "run"
            out.extend(_runner_stmt_pkgs(ptype, s[k + (2 if is_tool else 1):], not is_tool))
    return out

