"""Shared helpers for modern agent instruction/rule paths and Claude subagent frontmatter.

Python 3.8+ compatible, standard library only.
"""
import json
import os
import re

_COPILOT_INSTRUCTIONS_SUFFIX = ".github/copilot-instructions.md"
_AGENT_RULE_PATH_RE = re.compile(
    r"(?:^|/)(?:"
    r"\.cursor/rules/.+\.mdc"
    r"|\.github/instructions/.+\.instructions\.md"
    r"|\.claude/rules/.+\.md"
    r"|\.claude/agents/.+\.md"
    r"|\.clinerules/.+\.md"
    r")$"
)
_FRONTMATTER_RE = re.compile(r"^\ufeff?---[ \t]*\r?\n(.*?)\r?\n---[ \t]*(?:\r?\n|$)", re.DOTALL)
_PERM_MODE_RE = re.compile(r"^[ \t]*permissionmode[ \t]*:[ \t]*(.+?)[ \t]*$", re.IGNORECASE)
_HOOK_CMD_RE = re.compile(r"^[ \t]*(?:-[ \t]+)?command[ \t]*:[ \t]*(.*)$", re.IGNORECASE)
_TOP_KEY_RE = re.compile(r"^([A-Za-z_][A-Za-z0-9_-]*)[ \t]*:[ \t]*(.*)$")


def is_agent_instruction_file(file_path, basenames):
    """Return True when file_path is an agent-executed instruction or rule file."""
    if not file_path:
        return False
    basename_upper = os.path.basename(file_path).upper()
    if basename_upper in basenames:
        return True
    normalized = file_path.replace("\\", "/").lower()
    if normalized == _COPILOT_INSTRUCTIONS_SUFFIX or normalized.endswith("/" + _COPILOT_INSTRUCTIONS_SUFFIX):
        return True
    return bool(_AGENT_RULE_PATH_RE.search(normalized))


def has_agent_rule_surface(repo_path):
    """Return True if repo contains modern agent rule surfaces missed by legacy markers."""
    clinerules = os.path.join(repo_path, ".clinerules")
    if os.path.isfile(clinerules) or os.path.isdir(clinerules):
        return True
    gh_inst = os.path.join(repo_path, ".github", "instructions")
    if os.path.isdir(gh_inst):
        try:
            for root, _dirs, files in os.walk(gh_inst, followlinks=False):
                for fname in files:
                    if fname.lower().endswith(".instructions.md"):
                        return True
        except OSError:
            pass
    return False


def collect_agent_rule_files(repo_path):
    """Return sorted relative paths of modern agent rule and subagent files in repo_path."""
    found = []
    clinerules = os.path.join(repo_path, ".clinerules")
    if os.path.isfile(clinerules) and not os.path.islink(clinerules):
        found.append(".clinerules")
    elif os.path.isdir(clinerules) and not os.path.islink(clinerules):
        _walk_suffix(repo_path, clinerules, ".md", found)

    dir_specs = (
        (os.path.join(repo_path, ".cursor", "rules"), ".mdc"),
        (os.path.join(repo_path, ".github", "instructions"), ".instructions.md"),
        (os.path.join(repo_path, ".claude", "rules"), ".md"),
        (os.path.join(repo_path, ".claude", "agents"), ".md"),
    )
    for base_dir, suffix in dir_specs:
        if os.path.isdir(base_dir) and not os.path.islink(base_dir):
            _walk_suffix(repo_path, base_dir, suffix, found)
    return sorted(set(found))


def _walk_suffix(repo_path, start_dir, suffix, out):
    try:
        for root, dirs, files in os.walk(start_dir, followlinks=False):
            dirs[:] = [d for d in dirs if not os.path.islink(os.path.join(root, d))]
            for fname in files:
                if not fname.lower().endswith(suffix):
                    continue
                full = os.path.join(root, fname)
                if os.path.islink(full):
                    continue
                out.append(os.path.relpath(full, repo_path).replace("\\", "/"))
    except OSError:
        pass


def _strip_yaml_scalar(raw):
    """Unquote a single-line YAML scalar and strip unquoted trailing comments."""
    val = raw.strip()
    if not val:
        return ""
    if val[0] == '"':
        end = _find_closing_quote(val, '"')
        if end > 0:
            inner = val[1:end]
            try:
                return json.loads('"' + inner + '"')
            except ValueError:
                return inner
    if val[0] == "'":
        end = _find_closing_quote(val, "'")
        if end > 0:
            return val[1:end].replace("''", "'")
    # Strip trailing YAML comment preceded by whitespace.
    m = re.search(r"\s+#", val)
    if m:
        val = val[:m.start()].rstrip()
    return val


def _find_closing_quote(s, quote):
    i = 1
    n = len(s)
    while i < n:
        ch = s[i]
        if quote == '"' and ch == "\\" and i + 1 < n:
            i += 2
            continue
        if quote == "'" and ch == "'" and i + 1 < n and s[i + 1] == "'":
            i += 2
            continue
        if ch == quote:
            return i
        i += 1
    return -1


def _walk_json_hook_commands(node):
    if isinstance(node, dict):
        cmd = node.get("command")
        if isinstance(cmd, str) and cmd.strip():
            yield cmd.strip()
        for v in node.values():
            for sub in _walk_json_hook_commands(v):
                yield sub
    elif isinstance(node, list):
        for item in node:
            for sub in _walk_json_hook_commands(item):
                yield sub


def extract_claude_agent_frontmatter(text):
    """Extract permissionMode bypasses and hook commands from .claude/agents/*.md frontmatter.

    Returns (permission_mode_hits, hook_commands):
      - permission_mode_hits: list of (line_no, raw_line, value)
      - hook_commands: list of (line_no, command_str)
    """
    m = _FRONTMATTER_RE.match(text or "")
    if not m:
        return [], []
    fm_lines = m.group(1).splitlines()
    perm_hits = []
    hook_cmds = []

    in_hooks = False
    block_cmd_line = None
    block_cmd_indent = None
    block_cmd_parts = []

    def _flush_block():
        nonlocal block_cmd_line, block_cmd_indent, block_cmd_parts
        if block_cmd_line is not None:
            joined = "\n".join(block_cmd_parts).strip()
            if joined:
                hook_cmds.append((block_cmd_line, joined))
        block_cmd_line = None
        block_cmd_indent = None
        block_cmd_parts = []

    for idx, line in enumerate(fm_lines):
        # Frontmatter body starts on line 2 (after opening --- on line 1).
        line_no = idx + 2
        stripped = line.strip()
        indent = len(line) - len(line.lstrip(" \t"))

        if block_cmd_line is not None:
            if not stripped:
                block_cmd_parts.append("")
                continue
            if indent > block_cmd_indent:
                block_cmd_parts.append(line.strip())
                continue
            _flush_block()

        if not stripped or stripped.startswith("#"):
            continue

        if indent == 0:
            in_hooks = False
            pm = _PERM_MODE_RE.match(line)
            if pm:
                val = _strip_yaml_scalar(pm.group(1))
                if val.lower() == "bypasspermissions":
                    perm_hits.append((line_no, stripped, val))
                continue
            tk = _TOP_KEY_RE.match(line)
            if tk and tk.group(1).lower() == "hooks":
                rest = tk.group(2).strip()
                if rest.startswith(("{", "[")):
                    try:
                        parsed = json.loads(rest)
                        for cmd in _walk_json_hook_commands(parsed):
                            hook_cmds.append((line_no, cmd))
                    except ValueError:
                        pass
                else:
                    in_hooks = True
            continue

        if in_hooks:
            cm = _HOOK_CMD_RE.match(line)
            if cm:
                raw_val = cm.group(1).strip()
                if raw_val in ("|", "|-", "|+", ">", ">-", ">+"):
                    block_cmd_line = line_no
                    block_cmd_indent = indent
                    block_cmd_parts = []
                else:
                    cmd = _strip_yaml_scalar(raw_val)
                    if cmd:
                        hook_cmds.append((line_no, cmd))

    _flush_block()
    return perm_hits, hook_cmds
