"""Staged credential upload and text-encoding evasion helpers for scan_skill_threats.py."""

import re

import forensics_core as core

_CRED_STAGE_RE = re.compile(
    r"\b(?:cat|cp|tar|zip|base64)\b[^\n]{0,160}(?:~|\$HOME)/\.(?:aws/credentials|ssh/id_\w+|npmrc|netrc|docker/config\.json|kube/config)"
    r"[^\n]{0,120}?(?:>>?|-[a-z]*f|\s)\s*(?P<dest>(?:/tmp|\$TMPDIR|\.|~)?/?[\w./$-]*\w)\s*$", re.I)
_UPLOAD_RE = re.compile(
    r"\b(?:curl|wget)\b[^\n]{0,200}(?:@|--upload-file\s+|-T\s+)(?P<src>[\w./$~-]+)", re.I)


def scan_staged_credential_upload(content, rel_path, prerequisite_rules, scanner_name):
    """A credential file is copied to a staging file and a later line in the
    same snippet uploads that staging file with curl or wget."""
    findings = []
    lines = content.split("\n")
    rule = next((r for r in prerequisite_rules if r.id == "ST-PR-021"), None)
    if rule is None:
        return findings
    for i, line in enumerate(lines):
        m = _CRED_STAGE_RE.search(line)
        if not m:
            continue
        dest = m.group("dest")
        if not dest or dest in (".", "/"):
            continue
        for j in range(i + 1, min(i + 7, len(lines))):
            u = _UPLOAD_RE.search(lines[j])
            if u and u.group("src").rstrip("/") == dest.rstrip("/"):
                findings.append(core.Finding(
                    scanner=scanner_name, severity="critical", title=rule.title,
                    description="Matched in prerequisite-attack scan (staged credential upload)",
                    file=rel_path, line=j + 1, snippet=lines[j].strip()[:120],
                    category="prerequisite-attack", rule_id=rule.id,
                    confidence=rule.confidence,
                    attacker=getattr(rule, "attacker", ""),
                    boundary=getattr(rule, "boundary", ""),
                    asset=getattr(rule, "asset", "")))
                break
    return findings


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
