"""Shared credential redaction helper for all scanner builders and report outputs.

Redacts URL userinfo, query/fragment parameter values, credential-bearing URL path
segments, Authorization/Bearer headers, and credential key=value / key:value
assignments across JSON, text, and SARIF outputs.

Python 3.8+ compatible, standard library only.
"""
import re

_ENV_DEFAULT_RE = re.compile(
    r"\$\{\s*(?:env:)?([A-Za-z_][A-Za-z0-9_]*)\s*:?-([^}]*)\}"
)
_SAFE_REF_RE = re.compile(
    r"^(?:"
    r"<redacted>"
    r"|\$\{\s*(?:env:|input:)?[A-Za-z_][A-Za-z0-9_.-]*\s*\}"
    r"|\$[A-Z_][A-Z0-9_]{1,}"
    r"|process\.env\.[A-Za-z_][A-Za-z0-9_]*"
    r"|os\.environ(?:\.get)?[\[(][^\])\s]+[\])]"
    r")$"
)
_ENV_OR_INPUT_INTERP_RE = re.compile(
    r"\$\{\s*(?:(env:|input:))?([A-Za-z_][A-Za-z0-9_.-]*)(?:\s*:?-[^}]*)?\s*\}"
    r"|\$([A-Z][A-Z0-9_]{2,})\b"
)
_AUTH_SCHEME_RE = re.compile(r"^(Bearer|Basic|Token|ApiKey|Digest)\s+(.+)$", re.IGNORECASE)

# Match URLs without stopping at ')' so tokens containing ')' are redacted in full.
_URL_IN_TEXT_RE = re.compile(r"https?://[^\s'\"`<>]+", re.IGNORECASE)

# Secret-like path segment names whose following segment carries a credential.
_SECRET_PATH_SEGMENTS = {
    "token", "tokens", "auth", "key", "keys", "apikey", "api-key", "api_key",
    "secret", "secrets", "bearer", "password", "passwd", "credential",
    "credentials", "access_token", "access-token", "pat", "jwt", "session",
}
_KNOWN_SECRET_PREFIXES = (
    "ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_",
    "sk-", "sk_", "pk_live_", "pk_test_", "rk_live_",
    "xoxb-", "xoxp-", "xoxa-", "xoxr-", "xoxs-",
    "akia", "asia", "eyj", "glpat-", "lin_api_", "sntrys_",
)
_DOC_FILE_EXT_RE = re.compile(r"\.(?:md|mdc|txt|html|htm|json|ya?ml|toml|js|ts|py|css|svg|png)$", re.IGNORECASE)

# Authorization / secret header values inside commands, prose, or JSON snippets.
_AUTH_HEADER_TEXT_RE = re.compile(
    r"(?i)\b((?:proxy-)?authorization\s*[:=]\s*(?:(?:bearer|basic|token|apikey|digest)\s+))"
    r"([^\s'\"`]+)"
)
_SECRET_HEADER_TEXT_RE = re.compile(
    r"(?i)\b((?:proxy-)?authorization|x-api-key|api-key|x-auth-token|x-access-token|x-secret-key|cookie)"
    r"(\s*[:=]\s*)([^\s'\"`]+)"
)
_BEARER_TEXT_RE = re.compile(
    r"(?i)\b(bearer\s+)([^\s'\"`]+)"
)
_BEARER_BENIGN_WORDS = {
    "token", "tokens", "header", "headers", "auth", "authentication",
    "authorization", "credential", "credentials", "scheme", "prefix",
    "string", "value", "values", "format", "mode", "type", "flow",
    "access", "secret", "key", "jwt", "oauth", "pat", "<redacted>",
}

# Credential key=value or key:value assignments (quoted or unquoted).
_CRED_KEY_NAMES = (
    r"(?:[A-Za-z0-9_.-]*(?:access_token|refresh_token|id_token|auth_token|api_token"
    r"|api_key|apikey|secret_key|private_key|client_secret|bearer_token|session_token"
    r"|github_token|gh_token|npm_token|openai_api_key|anthropic_api_key)"
    r"|token|secret|password|passwd|pwd|credential)"
)
_CRED_KV_QUOTED_RE = re.compile(
    rf"(?i)\b({_CRED_KEY_NAMES})(\s*[:=]\s*)(['\"])([^'\"\r\n]+)(\3)"
)
_CRED_KV_UNQUOTED_RE = re.compile(
    rf"(?i)\b({_CRED_KEY_NAMES})(\s*[:=]\s*)([^\s'\"`&;,]+)"
)
_CRED_TRIGGERS = ("token", "secret", "password", "passwd", "pwd", "credential", "api_key",
                  "apikey", "api-key", "private_key", "authorization", "cookie", "bearer")
_LITERAL_SKIP_WORDS = {
    "true", "false", "null", "none", "yes", "no", "required", "optional",
    "string", "number", "boolean", "object", "array", "promptstring",
    "env", "input", "<redacted>", "redacted", "empty", "unset", "missing",
}


def is_safe_ref(val):
    """Return True if val is already redacted or is a pure env/input variable reference."""
    return bool(_SAFE_REF_RE.fullmatch((val or "").strip()))


def _redact_kv_pairs(query_str):
    parts = []
    for item in query_str.split("&"):
        if "=" not in item:
            parts.append(item)
            continue
        key, val = item.split("=", 1)
        if is_safe_ref(val):
            parts.append(f"{key}={val}")
        else:
            parts.append(f"{key}=<redacted>")
    return "&".join(parts)


def _looks_like_secret_path_segment(seg):
    if not seg or is_safe_ref(seg) or _DOC_FILE_EXT_RE.search(seg):
        return False
    low = seg.lower()
    if any(low.startswith(p) for p in _KNOWN_SECRET_PREFIXES):
        return True
    digits = sum(1 for c in seg if c.isdigit())
    uppers = sum(1 for c in seg if c.isupper())
    lowers = sum(1 for c in seg if c.islower())
    if len(seg) >= 12 and digits >= 2 and uppers >= 2:
        return True
    if len(seg) >= 24 and digits >= 3 and (uppers + lowers) >= 6:
        return True
    return False


def _redact_url_path(path_part):
    if not path_part or path_part == "/":
        return path_part
    segs = path_part.split("/")
    out = []
    redact_next = False
    for seg in segs:
        if redact_next and seg:
            out.append(seg if is_safe_ref(seg) else "<redacted>")
            redact_next = False
            continue
        if "=" in seg:
            k, v = seg.split("=", 1)
            out.append(f"{k}={v}" if is_safe_ref(v) else f"{k}=<redacted>")
            continue
        if _looks_like_secret_path_segment(seg):
            out.append("<redacted>")
            continue
        out.append(seg)
        if seg.lower() in _SECRET_PATH_SEGMENTS:
            redact_next = True
    return "/".join(out)


def _redact_single_url(raw):
    sep = raw.find("://")
    if sep < 0:
        return raw
    prefix = raw[:sep + 3]
    rest = raw[sep + 3:]
    cut = len(rest)
    for ch in ("/", "?", "#"):
        pos = rest.find(ch)
        if pos != -1 and pos < cut:
            cut = pos
    authority = rest[:cut]
    tail = rest[cut:]
    if "@" in authority:
        hostpart = authority.rsplit("@", 1)[1]
        authority = "<redacted>@" + hostpart
    if "?" in tail:
        path_part, q_and_frag = tail.split("?", 1)
        path_part = _redact_url_path(path_part)
        if "#" in q_and_frag:
            q_part, frag_part = q_and_frag.split("#", 1)
            frag_suffix = "#" + (_redact_kv_pairs(frag_part) if "=" in frag_part else frag_part)
        else:
            q_part, frag_suffix = q_and_frag, ""
        tail = path_part + "?" + _redact_kv_pairs(q_part) + frag_suffix
    elif "#" in tail:
        path_part, frag_part = tail.split("#", 1)
        path_part = _redact_url_path(path_part)
        if "=" in frag_part:
            frag_part = _redact_kv_pairs(frag_part)
        tail = path_part + "#" + frag_part
    else:
        tail = _redact_url_path(tail)
    return prefix + authority + tail


def redact_url(url_str):
    """Redact userinfo, query/fragment values, and secret path segments in a URL."""
    if not url_str:
        return ""
    if "://" not in url_str:
        return url_str
    redacted = _ENV_DEFAULT_RE.sub(
        lambda m: f"${{{m.group(1)}:-{_redact_single_url(m.group(2))}}}",
        url_str,
    )
    if not redacted.startswith("${"):
        redacted = _redact_single_url(redacted)
    elif "?" in redacted:
        before_q, after_q = redacted.split("?", 1)
        redacted = before_q + "?" + _redact_kv_pairs(after_q)
    return redacted


def redact_header_value(hdr_val):
    """Preserve auth scheme and ${env:NAME}/${input:ID}/${NAME} refs while masking literals."""
    val = (hdr_val or "").strip()
    if not val:
        return "<redacted>"
    scheme_prefix = ""
    am = _AUTH_SCHEME_RE.match(val)
    if am:
        scheme_prefix = am.group(1) + " "
        val = am.group(2).strip()
    refs = []
    pos = 0
    for m in _ENV_OR_INPUT_INTERP_RE.finditer(val):
        if m.start() > pos and val[pos:m.start()].strip():
            refs.append("<redacted>")
        ns = (m.group(1) or "").lower()
        var = m.group(2) or m.group(3)
        raw_tok = m.group(0)
        if ns:
            refs.append(f"${{{ns}{var}}}")
        elif raw_tok.startswith("${"):
            refs.append(f"${{{var}}}")
        else:
            refs.append(f"${var}")
        pos = m.end()
    if pos == 0:
        return scheme_prefix + "<redacted>"
    if pos < len(val) and val[pos:].strip():
        refs.append("<redacted>")
    return scheme_prefix + " ".join(refs)


def _should_redact_unquoted_kv(sep, val):
    v = val.strip()
    if not v or is_safe_ref(v):
        return False
    low = v.lower().rstrip(".,;:")
    if low in _LITERAL_SKIP_WORDS:
        return False
    if "=" in sep:
        return True
    # Colon separator without quotes: avoid redacting plain prose words like `token: required`
    # or ALL-CAPS env-var identifiers like `Secret: NEXT_PUBLIC_API_KEY`.
    if v.isalpha() and v.islower() and len(v) < 16:
        return False
    if re.fullmatch(r"[A-Z][A-Z0-9_]*", v) and not any(c.isdigit() for c in v):
        return False
    return True


def redact_credentials(text):
    """Redact credentials from any text (URLs, Authorization/Bearer strings, key=value pairs)."""
    if not isinstance(text, str) or not text:
        return text

    # 1. URLs (userinfo, query params, fragment params, secret path segments).
    if "://" in text:
        def _repl_url(m):
            raw = m.group(0)
            suffix = ""
            # Preserve trailing markdown ')' only when URL has no query/fragment and no '('.
            if raw.endswith(")") and "(" not in raw and "?" not in raw and "#" not in raw:
                raw = raw[:-1]
                suffix = ")"
            return redact_url(raw) + suffix
        text = _URL_IN_TEXT_RE.sub(_repl_url, text)

    # Steps 2-6 each need one of these words. ASCII lowercasing matches the
    # regexes' (?i) exactly; non-ASCII text (e.g. long-s or Kelvin-sign case
    # folding) always takes the full path.
    if text.isascii():
        low = text.lower()
        if not any(t in low for t in _CRED_TRIGGERS):
            return text
    return _redact_headers_and_kv(text)


def _redact_headers_and_kv(text):
    # 2. Authorization / secret headers with auth scheme.
    def _repl_auth_hdr(m):
        prefix, tok = m.group(1), m.group(2)
        if is_safe_ref(tok):
            return m.group(0)
        return prefix + "<redacted>"
    text = _AUTH_HEADER_TEXT_RE.sub(_repl_auth_hdr, text)

    # 3. Standalone secret headers (X-API-Key: ..., Authorization: <raw>, etc.).
    def _repl_sec_hdr(m):
        hname, sep, tok = m.group(1), m.group(2), m.group(3)
        if is_safe_ref(tok) or tok.lower() in ("bearer", "basic", "token", "apikey", "digest"):
            return m.group(0)
        return hname + sep + "<redacted>"
    text = _SECRET_HEADER_TEXT_RE.sub(_repl_sec_hdr, text)

    # 4. Standalone `Bearer <token>` strings (e.g. inside shell commands or flags).
    def _repl_bearer(m):
        prefix, tok = m.group(1), m.group(2)
        if is_safe_ref(tok) or tok.lower().rstrip(".,;:") in _BEARER_BENIGN_WORDS:
            return m.group(0)
        return prefix + "<redacted>"
    text = _BEARER_TEXT_RE.sub(_repl_bearer, text)

    # 5. Quoted credential key=value / key:value assignments.
    def _repl_kv_q(m):
        key, sep, q, val = m.group(1), m.group(2), m.group(3), m.group(4)
        if is_safe_ref(val) or val.strip().lower() in _LITERAL_SKIP_WORDS:
            return m.group(0)
        return f"{key}{sep}{q}<redacted>{q}"
    text = _CRED_KV_QUOTED_RE.sub(_repl_kv_q, text)

    # 6. Unquoted credential key=value / key:value assignments.
    def _repl_kv_u(m):
        key, sep, val = m.group(1), m.group(2), m.group(3)
        if not _should_redact_unquoted_kv(sep, val):
            return m.group(0)
        return f"{key}{sep}<redacted>"
    text = _CRED_KV_UNQUOTED_RE.sub(_repl_kv_u, text)

    return text


def redact_finding_dict(finding):
    """Return a copy of finding dict with title, description, snippet, and also_lines redacted."""
    if not isinstance(finding, dict):
        return finding
    out = dict(finding)
    for field in ("title", "description", "snippet"):
        val = out.get(field)
        if isinstance(val, str) and val:
            out[field] = redact_credentials(val)
    also_lines = out.get("also_lines")
    if isinstance(also_lines, list):
        new_lines = []
        for item in also_lines:
            if isinstance(item, dict) and isinstance(item.get("snippet"), str):
                copy_item = dict(item)
                copy_item["snippet"] = redact_credentials(copy_item["snippet"])
                new_lines.append(copy_item)
            else:
                new_lines.append(item)
        out["also_lines"] = new_lines
    return out


def redact_report(report):
    """Redact credentials in-place across all findings in an aggregate_json report."""
    if not isinstance(report, dict):
        return report
    for key in ("findings", "suppressed"):
        items = report.get(key)
        if isinstance(items, list):
            report[key] = [redact_finding_dict(f) for f in items]
    scanners = report.get("scanners")
    if isinstance(scanners, list):
        for sc in scanners:
            if isinstance(sc, dict) and isinstance(sc.get("findings"), list):
                sc["findings"] = [redact_finding_dict(f) for f in sc["findings"]]
    return report
