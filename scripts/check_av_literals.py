#!/usr/bin/env python3
"""Check distributed skill/plugin files for unsplit AV-triggering attack literals.

Skill managers copy everything under skills/repo-forensics and
plugins/repo-forensics onto user machines. Complete, unsplit attack command
lines in source files (especially test fixtures) can cause antivirus engines
like Bitdefender to quarantine files during install (issue #92).

Patterns below are built from split pieces so this script never triggers AV
or its own checks.

Usage:
  python3 scripts/check_av_literals.py                 # scan default roots
  python3 scripts/check_av_literals.py path1 path2     # scan specific paths

Exit 0 when clean, 1 on any hit, 2 on missing target, read error, or zero files scanned.
Stdlib only, Python 3.8+.
"""
from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path
from typing import Iterable, List, NamedTuple, Optional, Pattern, Sequence, Tuple

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_TARGETS = (
    "skills/repo-forensics",
    "plugins/repo-forensics",
)

SKIP_DIRS = {"__pycache__", ".git", ".pytest_cache", "node_modules", ".venv"}
SKIP_EXTS = {
    ".pyc", ".pyo", ".png", ".jpg", ".jpeg", ".gif", ".ico", ".webp",
    ".woff", ".woff2", ".ttf", ".otf", ".zip", ".gz", ".tar", ".whl",
    ".pdf", ".sig", ".bin", ".exe", ".dll", ".so", ".dylib",
}


class PatternRule(NamedTuple):
    rule_id: str
    description: str
    regex: Pattern[str]


def _j(*parts: str) -> str:
    """Join split pattern fragments at runtime to avoid literal AV hits."""
    return "".join(parts)


def build_rules() -> Tuple[PatternRule, ...]:
    """Build compiled rules for the seed list of AV-triggering attack lines."""
    ps_bin = _j(r"\b(?:power", r"shell|pw", r"sh)(?:\.exe)?\s+")
    ps_enc = _j(r"-(?:Encoded", r"Command|enc|ec)\s+\S+")
    ps_hid = _j(r"-(?:Window", r"Style\s+H", r"idden|w(?:in)?\s+h", r"idden)\b")

    # 1. Hidden encoded PowerShell launcher (flags in either order)
    ps_hidden_enc = re.compile(
        _j(
            ps_bin,
            r"[^\n()]{0,120}(?:",
            ps_enc, r"[^\n()]{0,120}", ps_hid,
            r"|",
            ps_hid, r"[^\n()]{0,120}", ps_enc,
            r")",
        ),
        re.IGNORECASE,
    )

    # 2. IEX UTF-16LE base64 payload marker
    iex_b64 = re.compile(
        _j(r"\b(?:SQBF", r"AFgA|aQBl", r"AHgA)"),
    )

    # 3. LSASS credential-dump command line (comsvcs or procdump)
    comsvcs_minidump = re.compile(
        _j(
            r"(?:",
            r"\bcom", r"svcs(?:\.dll)?[\s,]+Mini", r"Dump\b",
            r"|",
            r"\bproc", r"dump(?:\.exe)?\s+-[a-zA-Z]+.*\bls", r"ass\.exe\b",
            r")",
        ),
        re.IGNORECASE,
    )

    # 4. HTA dropper invoking script host and remote/local HTA runner
    mshta_arg = _j(r"\bms", r"hta\s+(?:https?://|javascript:|vbscript:|\S+\.hta\b)")
    mshta_wscript = re.compile(
        _j(
            r"(?:",
            r"WScript", r"\.Shell[\"')].*", mshta_arg,
            r"|",
            mshta_arg, r".*WScript", r"\.Shell",
            r")",
        ),
        re.IGNORECASE,
    )

    # 5. Interactive dup2 reverse shell one-liner
    dup2_revshell = re.compile(
        _j(
            r"\bdu", r"p2\s*\([^)]*\).*(?:/bin/", r"(?:ba)?sh\b|\bexecv", r"\s*\()",
        ),
        re.IGNORECASE,
    )

    # 6. PHP compressed base64 webshell decode chain
    php_gzinflate = re.compile(
        _j(r"\bgzin", r"flate\s*\(\s*base64_", r"decode\s*\("),
        re.IGNORECASE,
    )

    # 7. PHP exec/system superglobal webshell
    php_system_post = re.compile(
        _j(
            r"\b(?:sys", r"tem|pass", r"thru|shell_", r"exec|ex", r"ec)\s*\(\s*",
            r"\$_(?:P", r"OST|REQ", r"UEST|G", r"ET)\s*\[",
        ),
        re.IGNORECASE,
    )

    return (
        PatternRule("AV-PS-HIDDEN-ENC", "hidden encoded PowerShell launcher", ps_hidden_enc),
        PatternRule("AV-PS-IEX-B64", "IEX UTF-16 base64 payload", iex_b64),
        PatternRule("AV-COMSVCS-MINIDUMP", "LSASS credential-dump command line", comsvcs_minidump),
        PatternRule("AV-MSHTA-WSCRIPT", "HTA script-host launcher command line", mshta_wscript),
        PatternRule("AV-DUP2-REVSHELL", "dup2 reverse shell command line", dup2_revshell),
        PatternRule("AV-PHP-GZINFLATE-B64", "PHP compressed base64 webshell chain", php_gzinflate),
        PatternRule("AV-PHP-SYSTEM-POST", "PHP superglobal exec webshell", php_system_post),
    )


class Finding(NamedTuple):
    path: Path
    line_no: int
    rule_id: str
    description: str


class FileReadError(Exception):
    def __init__(self, path: Path, exc: OSError) -> None:
        super().__init__(f"{path}: {exc}")
        self.path = path
        self.exc = exc


def is_binary_file(path: Path) -> bool:
    if path.suffix.lower() in SKIP_EXTS:
        return True
    try:
        with path.open("rb") as fh:
            chunk = fh.read(4096)
    except OSError as exc:
        raise FileReadError(path, exc) from exc
    return b"\x00" in chunk


def iter_files(targets: Sequence[Path]) -> Iterable[Path]:
    for target in targets:
        if target.is_file():
            if not is_binary_file(target):
                yield target
            continue
        if not target.is_dir():
            continue
        for child in sorted(target.rglob("*")):
            if any(part in SKIP_DIRS for part in child.parts):
                continue
            if not child.is_file():
                continue
            if is_binary_file(child):
                continue
            yield child


def scan_file(path: Path, rules: Sequence[PatternRule]) -> List[Finding]:
    findings: List[Finding] = []
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        raise FileReadError(path, exc) from exc
    for idx, line in enumerate(text.splitlines(), start=1):
        for rule in rules:
            if rule.regex.search(line):
                findings.append(Finding(path, idx, rule.rule_id, rule.description))
    return findings


def scan_paths_with_count(
    targets: Sequence[Path],
    rules: Optional[Sequence[PatternRule]] = None,
) -> Tuple[List[Finding], int]:
    active_rules = tuple(rules) if rules is not None else build_rules()
    hits: List[Finding] = []
    scanned = 0
    for fpath in iter_files(targets):
        scanned += 1
        hits.extend(scan_file(fpath, active_rules))
    return hits, scanned


def scan_paths(
    targets: Sequence[Path],
    rules: Optional[Sequence[PatternRule]] = None,
) -> List[Finding]:
    hits, _ = scan_paths_with_count(targets, rules)
    return hits


def format_path(path: Path, root: Path) -> str:
    try:
        return path.resolve().relative_to(root.resolve()).as_posix()
    except ValueError:
        return path.as_posix()


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Fail when distributed skill/plugin files contain unsplit AV-triggering attack literals."
    )
    parser.add_argument(
        "--root",
        type=Path,
        default=REPO_ROOT,
        help="Repository root directory (default: parent of scripts/).",
    )
    parser.add_argument(
        "paths",
        nargs="*",
        help="Optional files or directories to scan instead of default skill/plugin trees.",
    )
    args = parser.parse_args(argv)
    root = args.root.resolve()

    if args.paths:
        targets = [Path(p) if Path(p).is_absolute() else (root / p) for p in args.paths]
    else:
        targets = [root / rel for rel in DEFAULT_TARGETS]

    missing = [t for t in targets if not t.exists()]
    if missing:
        names = ", ".join(format_path(t, root) for t in missing)
        print(f"Error: target path does not exist: {names}", file=sys.stderr)
        return 2

    try:
        hits, scanned = scan_paths_with_count(targets)
    except FileReadError as err:
        print(f"Error: cannot read {format_path(err.path, root)}: {err.exc}", file=sys.stderr)
        return 2

    if scanned == 0:
        print("Error: 0 files scanned; check target paths and root directory.", file=sys.stderr)
        return 2

    if hits:
        for hit in hits:
            rel = format_path(hit.path, root)
            print(f"{rel}:{hit.line_no}: [{hit.rule_id}] {hit.description}")
        print(
            f"\nFound {len(hits)} unsplit AV-triggering literal(s). "
            "Split string literals so AV does not quarantine files on install.",
            file=sys.stderr,
        )
        return 1

    print(f"OK: scanned {scanned} file(s), 0 AV-triggering literal(s) found.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
