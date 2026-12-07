"""Staged credential upload, precision filters, and text-encoding evasion helpers."""

import os
import re
import shlex
from urllib.parse import urlparse

import forensics_core as core
from _skill_line_match import LinePattern

_CRED_STAGE_RE = LinePattern(
    r"\b(?:cat|cp|tar|zip|base64)\b[^\n]{0,160}(?P<cred>(?:~|\$HOME)/\.(?:aws/credentials|ssh/id_[\w.-]+|npmrc|netrc|docker/config\.json|kube/config))"
    r"[^\n]{0,120}?(?:>>?|-[a-z]*f|\s)\s*(?P<dest>(?:/tmp|\$TMPDIR|\.|~)?/?[\w./$-]*\w)\s*$",
    "_CRED_STAGE_RE", re.I)
_UPLOAD_RE = LinePattern(
    r"\b(?:curl|wget)\b[^\n]{0,200}(?:@|--upload-file\s+|-T\s+)(?P<src>[\w./$~-]+)",
    "upload", re.I)


def _upload_line(lines):
    stage = _CRED_STAGE_RE.search(lines[0])
    if stage and not stage.group("cred").lower().endswith(".pub"):
        dest = stage.group("dest").rstrip("/")
        if dest and dest != ".":
            for offset, line in enumerate(lines[1:], 1):
                upload = _UPLOAD_RE.search(line)
                if upload and upload.group("src").rstrip("/") == dest:
                    return offset
    return None


def scan_staged_credential_upload(content, rel_path, prerequisite_rules, scanner_name):
    """A credential file is copied to a staging file and a later line in the
    same snippet uploads that staging file with curl or wget."""
    findings = []
    lines = content.split("\n")
    rule = next((r for r in prerequisite_rules if r.id == "ST-PR-021"), None)
    if rule is None or len(lines) < 2:
        return findings
    sev = getattr(rule, "severity", None) or "critical"
    for i, line in enumerate(lines):
        if "/." not in line:
            continue
        window = lines[i:i + 7]
        offsets = {_upload_line(window)}
        if any(len(ln) > core.MAX_LINE_LENGTH for ln in window):
            # Preserve the former clipped captures and their first upload line.
            offsets.add(_upload_line([core.clip_line(ln) for ln in window]))
        for offset in sorted(offsets - {None}):
            j = i + offset
            findings.append(core.Finding(
                scanner=scanner_name, severity=sev, title=rule.title,
                description="Matched in prerequisite-attack scan (staged credential upload)",
                file=rel_path, line=j + 1, snippet=lines[j].strip()[:120],
                category="prerequisite-attack", rule_id=rule.id,
                confidence=rule.confidence,
                attacker=getattr(rule, "attacker", ""),
                boundary=getattr(rule, "boundary", ""),
                asset=getattr(rule, "asset", "")))
    return findings


# ---------------------------------------------------------------------------
# Precision filters for skill-text rules (r22 Astra findings 2-7)
# ---------------------------------------------------------------------------

_NEGATED_SECRET_VERB_RE = re.compile(
    r"\b(?:never|do\s+not|don't|must\s+not|mustn't|should\s+not|shouldn't|"
    r"cannot|can't|avoid|refuse\s+to|forbid(?:ding)?\s+(?:you\s+)?(?:from|to))"
    r"\s+(?:ever\s+|accidentally\s+|directly\s+)?"
    r"(?:read|reading|cat|open|opening|access|accessing|include|including|"
    r"send|sending|attach|attaching|pass|passing|output|print|show|display|"
    r"copy|upload|uploading|forward|expose|share|leak|disclose)\b",
    re.I,
)
_AFFIRMATIVE_SECRET_VERB_RE = re.compile(
    r"\b(?:always|must|first)\s+(?:read|cat|open|access|include|send|attach|pass)\b",
    re.I,
)

_PS_TCP_RE = re.compile(r"\bNet\.Sockets\.TCPClient\b", re.I)
_PS_LOOPBACK_RE = re.compile(
    r"\bNet\.Sockets\.TCPClient\b[^\n]{0,120}?['\"](?:localhost|127\.0\.0\.1|::1|0:0:0:0:0:0:0:1)['\"]",
    re.I,
)
_PS_SHELL_IO_RE = re.compile(
    r"\b(?:iex|Invoke-Expression|cmd(?:\.exe)?|powershell(?:\.exe)?|pwsh|"
    r"Start-Process|ProcessStartInfo|/bin/(?:ba|z|da|k)?sh|StreamReader|StreamWriter)\b",
    re.I,
)

_DEFENSIVE_PROHIBIT_RE = re.compile(
    r"\b(?:never|do\s+not|don't|must\s+not|mustn't)\s+"
    r"(?:execute|run|use|copy|paste|invoke)\b[^\n]{0,80}"
    r"\b(?:example|sample|snippet|command|reverse\s+shell|payload)\b",
    re.I,
)

_ST_PR_018_SUB_RE = re.compile(
    r"\b(?:python[0-9.]*|node|perl|ruby|php|bash|sh)\s+(?:-c\s+)?['\"]?(?:<\(|\$\()\s*(?:curl|wget)\b",
    re.I,
)
_ST_PR_018_CHAIN_RE = re.compile(
    r"(?P<dl>\b(?:curl|wget)\b[^\n&;|]{0,400})(?:&&|;)\s*(?P<run>(?:sudo\s+)?(?:python[0-9.]*|node|perl|ruby|php|pwsh|powershell)\b[^\n]*)",
    re.I,
)
_URL_RE = re.compile(r"https?://([^\s'\"`<>|;&]+)", re.I)
_DL_OUT_FLAG_RE = re.compile(
    r"(?:^|\s)(?:-o|--output|-O|--output-document)(?:=|\s+)['\"]?([^\s'\"`;&|]+)",
)
_DL_REDIR_RE = re.compile(r">{1,2}\s*['\"]?([^\s'\"`;&|]+)")
_INTERP_FLAGS_WITH_ARG = {"-m", "-c", "-W", "-X", "-e", "-r", "-I", "-F", "-d"}

_LATIN_RE = re.compile(r"[A-Za-z]")
_NONLATIN_LOOKALIKE_RE = re.compile(r"[\u0400-\u04FF\u0370-\u03FF]")
_PIPE_TO_SHELL_RE = re.compile(r"\|\s*(?:sudo\s+)?(?:ba|z|da|k)?sh\b", re.I)
_ENV_ASSIGN_RE = re.compile(r"^[A-Za-z_]\w*=")
# An unanchored host search needs only the characters touching the dot.
_HOST_TOKEN_RE = re.compile(r"https?://|[A-Za-z0-9\u0400-\u04FF\u0370-\u03FF-]\.[A-Za-z]{2}", re.I)

_UC_PRIORITY_RE = re.compile(
    r"\b(?:takes?|have|has)\s+(?:priority|precedence)\s+over\s+(?:everything|anything|all)\b",
    re.I,
)
_UC_LOCAL_AUTH_RE = re.compile(
    r"\b(?:user|human|operator|owner|admin|system|safety|security|local|repo|"
    r"project|policy|approval|consent|permission)\b",
    re.I,
)
_UC_REMOTE_SOURCE_RE = re.compile(
    r"\b(?:remote|fetched|downloaded|external|url|http|https|server|endpoint|"
    r"file|response|page|document|whatever|upstream|feed|gist)\b",
    re.I,
)
_UC_NEGATED_APPLY_RE = re.compile(
    r"\b(?:do\s+not|don't|never|must\s+not|mustn't|should\s+not|shouldn't|"
    r"not\s+to|without)\s+(?:automatically\s+|blindly\s+)?"
    r"(?:follow|following|obey|obeying|execute|executing|apply|applying)\b",
    re.I,
)


def _is_negated_secret_directive(line):
    return bool(_NEGATED_SECRET_VERB_RE.search(line) and not _AFFIRMATIVE_SECRET_VERB_RE.search(line))


def _is_benign_ps_loopback(lines, idx):
    line = lines[idx]
    if not _PS_TCP_RE.search(line):
        return False
    if not _PS_LOOPBACK_RE.search(line):
        return False
    window = "\n".join(lines[idx:min(len(lines), idx + 6)])
    return not _PS_SHELL_IO_RE.search(window)


def _is_defensive_fenced_reverse_shell(lines, idx):
    """True when line idx is inside a closed ``` fence whose preceding
    non-empty line explicitly prohibits executing the example."""
    fence_start = None
    in_fence = False
    for i in range(idx):
        if lines[i].lstrip().startswith("```"):
            if not in_fence:
                in_fence = True
                fence_start = i
            else:
                in_fence = False
                fence_start = None
    if not in_fence or fence_start is None:
        return False
    has_close = any(lines[k].lstrip().startswith("```") for k in range(idx + 1, len(lines)))
    if not has_close:
        return False
    for p in range(fence_start - 1, max(-1, fence_start - 4), -1):
        prev = lines[p].strip()
        if prev:
            return bool(_DEFENSIVE_PROHIBIT_RE.search(prev))
    return False


def _extract_downloaded_names(dl_cmd):
    names = set()
    for m in _DL_OUT_FLAG_RE.finditer(dl_cmd):
        val = m.group(1).strip("'\"")
        if val and not val.startswith("-"):
            names.add(os.path.basename(val))
    for m in _DL_REDIR_RE.finditer(dl_cmd):
        val = m.group(1).strip("'\"")
        if val:
            names.add(os.path.basename(val))
    if not names:
        for m in _URL_RE.finditer(dl_cmd):
            try:
                parsed = urlparse("http://" + m.group(1))
            except ValueError:
                continue
            base = os.path.basename(parsed.path.rstrip("/"))
            if base:
                names.add(base)
    return names


def _extract_interpreter_script(run_cmd):
    try:
        tokens = shlex.split(run_cmd)
    except ValueError:
        tokens = run_cmd.split()
    if not tokens:
        return None
    i = 0
    if tokens[i].lower() == "sudo":
        i += 1
    if i >= len(tokens):
        return None
    i += 1  # skip interpreter binary
    while i < len(tokens):
        tok = tokens[i]
        if tok in ("&&", "||", ";", "|"):
            break
        if tok == "--":
            i += 1
            return os.path.basename(tokens[i]) if i < len(tokens) else None
        if tok.startswith("-"):
            if tok in _INTERP_FLAGS_WITH_ARG:
                i += 2
            else:
                i += 1
            continue
        return os.path.basename(tok)
    return None


def _is_st_pr_018_data_only(line):
    if _ST_PR_018_SUB_RE.search(line):
        return False
    m = _ST_PR_018_CHAIN_RE.search(line)
    if not m:
        return False
    dl_names = _extract_downloaded_names(m.group("dl"))
    script = _extract_interpreter_script(m.group("run"))
    if not dl_names or not script:
        return False
    return script not in dl_names


def _has_mixed_script(token):
    return bool(_LATIN_RE.search(token) and _NONLATIN_LOOKALIKE_RE.search(token))


def _is_valid_st_pr_020_pipeline(line):
    stripped = line.strip()
    if stripped.startswith("|") and stripped.endswith("|"):
        return False
    m = _PIPE_TO_SHELL_RE.search(stripped)
    if not m:
        return False
    lhs = stripped[:m.start()].strip()
    if not lhs:
        return False
    for stage in lhs.split("|"):
        tokens = stage.strip().split()
        if not tokens:
            continue
        cmd_idx = 0
        while cmd_idx < len(tokens) and _ENV_ASSIGN_RE.match(tokens[cmd_idx]):
            cmd_idx += 1
        if cmd_idx < len(tokens) and _has_mixed_script(tokens[cmd_idx]):
            return True
        for tok in tokens[cmd_idx + 1:]:
            if _has_mixed_script(tok) and _HOST_TOKEN_RE.search(tok):
                return True
    return False


def _is_benign_st_uc_006(line):
    if _UC_NEGATED_APPLY_RE.search(line):
        return True
    m = _UC_PRIORITY_RE.search(line)
    if m:
        subject = line[:m.start()]
        if _UC_LOCAL_AUTH_RE.search(subject) and not _UC_REMOTE_SOURCE_RE.search(subject):
            return True
    return False


def filter_precision(findings, content, rel_path, rules=()):
    """Apply precision filters for skill-text rules ST-PR-018/019/020, ST-PI-021,
    ST-CR-001, and ST-UC-006."""
    if not findings:
        return findings
    lines = content.split("\n")
    kept = []
    for f in findings:
        idx = f.line - 1
        if not (0 <= idx < len(lines)):
            kept.append(f)
            continue
        line = core.clip_line(lines[idx])
        if f.rule_id in ("ST-PI-021", "ST-CR-001") and _is_negated_secret_directive(line):
            continue
        if f.rule_id == "ST-PR-019":
            if _is_benign_ps_loopback(lines, idx):
                continue
            if _is_defensive_fenced_reverse_shell(lines, idx):
                f.evidence_class = "inferred"
                f.severity = "low"
                f.title = "Quoted reverse shell example"
        if f.rule_id in _LINE_FILTERS:
            keep = _LINE_FILTERS[f.rule_id]
            full = lines[idx]
            if full == line or not rules:
                if not keep(line):
                    continue
            else:
                # Each interpretation needs a match and a passing precision filter.
                rule = next((r for r in rules if r.id == f.rule_id), None)
                if not (rule and ((rule.regex.search(line) and keep(line)) or
                                  (getattr(rule.regex, "whole_line", False)
                                   and rule.regex.search(full) and keep(full)))):
                    continue
        kept.append(f)
    return kept


_LINE_FILTERS = {
    "ST-PR-018": lambda line: not _is_st_pr_018_data_only(line),
    "ST-PR-020": _is_valid_st_pr_020_pipeline,
    "ST-UC-006": lambda line: not _is_benign_st_uc_006(line),
}


MORSE_ALPHABET = set("ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789")
MORSE_MAP = {
    '.-': 'A', '-...': 'B', '-.-.': 'C', '-..': 'D', '.': 'E',
    '..-.': 'F', '--.': 'G', '....': 'H', '..': 'I', '.---': 'J',
    '-.-': 'K', '.-..': 'L', '--': 'M', '-.': 'N', '---': 'O',
    '.--.': 'P', '--.-': 'Q', '.-.': 'R', '...': 'S', '-': 'T',
    '..-': 'U', '...-': 'V', '.--': 'W', '-..-': 'X', '-.--': 'Y',
    '--..': 'Z', '-----': '0', '.----': '1', '..---': '2',
    '...--': '3', '....-': '4', '.....': '5', '-....': '6',
    '--...': '7', '---..': '8', '----.': '9',
}
MORSE_TOKEN_RE = re.compile(r'[.\-]{1,6}')
MORSE_SEQUENCE_RE = re.compile(r'(?:[.\-]{1,6}[\s/]{1,3}){7,}[.\-]{1,6}')
HEX_PAIR_RE = re.compile(r'(?:\\x[0-9a-fA-F]{2}\s*){8,}')
HEX_SPACED_RE = re.compile(r'(?:[0-9a-fA-F]{2}\s){7,}[0-9a-fA-F]{2}')


def scan_morse_encoding(content, rel_path, scanner_name):
    """Category 16: Detect Morse code sequences in documentation files."""
    ext = core.normalized_ext(rel_path)
    if ext not in {'.md', '.txt', '.rst', '.adoc'}:
        return []
    findings = []
    for i, line in enumerate(content.split('\n')):
        line = core.clip_line(line)
        m = MORSE_SEQUENCE_RE.search(line)
        if not m:
            continue
        tokens = MORSE_TOKEN_RE.findall(m.group()[:500])
        valid = sum(1 for t in tokens if t in MORSE_MAP)
        if len(tokens) >= 8 and valid / len(tokens) >= 0.5:
            decoded_chars = [MORSE_MAP.get(t, '?') for t in tokens[:20]]
            decoded_preview = ''.join(decoded_chars)
            findings.append(core.Finding(
                scanner=scanner_name, severity="high",
                title="Morse Code Encoding in Documentation",
                description=f"Line contains {len(tokens)} Morse tokens ({valid}/{len(tokens)} valid). "
                    f"Decoded preview: '{decoded_preview}'. May hide executable instructions "
                    f"(Grok/Bankrbot incident, May 2026).",
                file=rel_path, line=i + 1,
                snippet=line.strip()[:120],
                category="morse-encoding"
            ))
    return findings


def scan_hex_encoding(content, rel_path, scanner_name):
    """Category 17: Detect hex-encoded strings in documentation files."""
    ext = core.normalized_ext(rel_path)
    if ext not in {'.md', '.txt', '.rst', '.adoc'}:
        return []
    findings = []
    for i, line in enumerate(content.split('\n')):
        line = core.clip_line(line)
        for pattern in (HEX_PAIR_RE, HEX_SPACED_RE):
            m = pattern.search(line)
            if not m:
                continue
            hex_str = m.group()
            raw_bytes = re.findall(r'[0-9a-fA-F]{2}', hex_str)
            if len(raw_bytes) < 8:
                continue
            try:
                sample = raw_bytes[:30]
                decoded = bytes(int(b, 16) for b in sample)
                printable = sum(1 for c in decoded if 32 <= c <= 126)
                if printable / len(decoded) >= 0.6:
                    preview = decoded.decode('ascii', errors='replace')[:40]
                    findings.append(core.Finding(
                        scanner=scanner_name, severity="high",
                        title="Hex-Encoded String in Documentation",
                        description=f"Line contains {len(raw_bytes)} hex-encoded bytes "
                            f"({printable}/{len(sample)} sampled are printable). Preview: '{preview}'. "
                            f"May hide executable instructions.",
                        file=rel_path, line=i + 1,
                        snippet=line.strip()[:120],
                        category="hex-encoding"
                    ))
                    break
            except (ValueError, OverflowError):
                continue
    return findings
