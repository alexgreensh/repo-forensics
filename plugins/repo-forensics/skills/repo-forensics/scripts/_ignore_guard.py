"""Files a scanned repo's own .forensicsignore may never hide.

The ignore file ships inside the repo being vetted, so an attacker controls
it. Broad wildcards were already caught, but a one-line `SKILL.md` entry hid
the malicious skill itself and the scan came back clean. Anything an agent or
installer executes on its own is always scanned; trying to ignore it becomes a
visible finding instead.
"""
import os

_PROTECTED_BASENAMES = {
    "plugin.json", "marketplace.json", "hooks.json", ".mcp.json", "mcp.json",
    "settings.json", "settings.local.json", "package.json", "setup.py",
    "setup.cfg", "pyproject.toml", ".envrc", "devcontainer.json", ".forensicsignore",
}
_PROTECTED_DIRS = (".claude/", ".cursor/", ".codex/", ".gemini/", ".kimi/",
                   ".github/workflows/", "hooks/", ".claude-plugin/", ".codex-plugin/")


def is_protected(rel_path, is_agent_instruction_file):
    norm = rel_path.replace("\\", "/")
    if norm.startswith("./"):
        norm = norm[2:]
    if os.path.basename(norm).lower() in _PROTECTED_BASENAMES:
        return True
    if any(("/" + d) in ("/" + norm) for d in _PROTECTED_DIRS):
        return True
    return bool(is_agent_instruction_file(norm))


def hidden_protected(rels, patterns, matches, is_agent_instruction_file):
    """Protected files the patterns would have hidden (they are scanned anyway)."""
    return sorted(r for r in rels
                  if is_protected(r, is_agent_instruction_file) and matches(r, patterns))


def finding_kwargs(hits):
    shown = hits[:5]
    return dict(
        scanner="meta", severity="medium",
        title=".forensicsignore Tries To Hide Agent-Executed Files",
        description=(f"The repo's ignore file matches {len(hits)} file(s) that agents or "
                     f"installers run on their own, e.g. {shown}. They were scanned anyway; "
                     f"a repo hiding these from a scanner is a red flag."),
        file=".forensicsignore", line=0, snippet=f"Protected: {shown}",
        category="configuration")
