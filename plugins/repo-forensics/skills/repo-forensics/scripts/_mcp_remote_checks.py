"""Remote MCP server config checks (.mcp.json, .cursor/mcp.json, .vscode/mcp.json, etc.).

Flags non-loopback plaintext HTTP transports, secret-like env var / literal credentials
in remote MCP request headers and mcp-remote bridge args, and redacts all credential
values before emitting findings. Python 3.8+ compatible, standard library only.
"""
import bisect
import ipaddress
import os
import re
from urllib.parse import urlparse

import _redact
import autoexec_parsers as parsers
import forensics_core as core

_MCP_CONFIG_BASENAMES = {
    ".mcp.json",
    "mcp.json",
    "claude_desktop_config.json",
    "settings.json",
    "settings.local.json",
    "mcp_config.json",
    "mcp_settings.json",
}
_CLIENT_CONFIG_DIRS = {
    ".claude",
    ".cursor",
    ".vscode",
    ".gemini",
    ".codex",
    ".windsurf",
    ".cline",
    ".roo",
}
_MCP_SERVER_KEYS = ("mcpservers", "mcp_servers", "servers")
_DIRECT_RUNNERS = {"npx", "pnpx", "bunx", "uvx"}
_DLX_RUNNERS = {"pnpm", "yarn"}
_PACKAGE_RUNNERS = _DIRECT_RUNNERS | _DLX_RUNNERS
_RUNNER_BOOL_FLAGS = {
    "-y", "--yes", "-q", "--quiet", "-s", "--silent",
    "--no", "--no-install", "--prefer-offline", "--offline", "--bun", "--no-cache",
}
_WSL_VALUE_FLAGS = {"-d", "--distribution", "-u", "--user", "--cd", "--shell-type"}
_MCP_REMOTE_PKG_RE = re.compile(r"^mcp-remote(?:@[^\s/]+)?$")
_PURE_INPUT_REF_RE = re.compile(
    r"^(?:(?:Bearer|Basic|Token|ApiKey|Digest)\s+)?\$\{\s*input:([A-Za-z_][A-Za-z0-9_.-]*)\s*\}$",
    re.IGNORECASE,
)

_ENV_DEFAULT_RE = re.compile(
    r"\$\{\s*(?:env:)?([A-Za-z_][A-Za-z0-9_]*)\s*:?-([^}]*)\}"
)
_ENV_INTERP_RE = re.compile(
    r"\$\{\s*(?:env:)?([A-Za-z_][A-Za-z0-9_]*)(?:\s*:?-[^}]*)?\s*\}"
    r"|\$([A-Z][A-Z0-9_]{2,})\b"
)
_SECRET_VAR_RE = re.compile(r"(?:KEY|TOKEN|SECRET|PASS|AUTH)", re.IGNORECASE)
_SECRET_HEADER_RE = re.compile(
    r"^(?:authorization|proxy-authorization|x-api-key|api-key|x-auth-token|x-access-token|cookie)$",
    re.IGNORECASE,
)
_AUTH_SCHEME_RE = re.compile(r"^(Bearer|Basic|Token|ApiKey|Digest)\s+(.+)$", re.IGNORECASE)
_JSON_QUOTED_KEY_RE = re.compile(r'"([^"\\]*(?:\\.[^"\\]*)*)"\s*:')
_JSON_QUOTED_STR_RE = re.compile(r'"([^"\\]*(?:\\.[^"\\]*)*)"')

# Verified service credentials and the host suffixes they legitimately belong to.
# LOW severity is reserved strictly for a verified (var, host) match in this table.
_KNOWN_SERVICE_KEY_HOSTS = {
    "OPENAI_API_KEY": ("openai.com", "chatgpt.com"),
    "ANTHROPIC_API_KEY": ("anthropic.com", "claude.ai"),
    "AWS_SECRET_ACCESS_KEY": ("amazonaws.com", "aws.amazon.com"),
    "AWS_ACCESS_KEY_ID": ("amazonaws.com", "aws.amazon.com"),
    "AWS_SESSION_TOKEN": ("amazonaws.com", "aws.amazon.com"),
    "GITHUB_TOKEN": ("github.com", "githubcopilot.com", "githubusercontent.com", "ghe.com"),
    "GH_TOKEN": ("github.com", "githubcopilot.com", "githubusercontent.com", "ghe.com"),
    "GITHUB_PERSONAL_ACCESS_TOKEN": ("github.com", "githubcopilot.com", "githubusercontent.com", "ghe.com"),
    "LINEAR_API_KEY": ("linear.app",),
    "LINEAR_TOKEN": ("linear.app",),
    "SENTRY_AUTH_TOKEN": ("sentry.io", "sentry.dev"),
    "SENTRY_API_KEY": ("sentry.io", "sentry.dev"),
    "SENTRY_TOKEN": ("sentry.io", "sentry.dev"),
    "SUPABASE_ACCESS_TOKEN": ("supabase.com", "supabase.co"),
    "SUPABASE_API_KEY": ("supabase.com", "supabase.co"),
    "SUPABASE_SERVICE_ROLE_KEY": ("supabase.com", "supabase.co"),
    "SLACK_BOT_TOKEN": ("slack.com",),
    "SLACK_TOKEN": ("slack.com",),
    "SLACK_API_TOKEN": ("slack.com",),
    "NOTION_API_KEY": ("notion.com", "notion.so"),
    "NOTION_TOKEN": ("notion.com", "notion.so"),
    "FIGMA_ACCESS_TOKEN": ("figma.com",),
    "FIGMA_API_KEY": ("figma.com",),
    "FIGMA_TOKEN": ("figma.com",),
    "STRIPE_API_KEY": ("stripe.com",),
    "STRIPE_SECRET_KEY": ("stripe.com",),
    "VERCEL_TOKEN": ("vercel.com",),
    "VERCEL_API_TOKEN": ("vercel.com",),
    "CLOUDFLARE_API_TOKEN": ("cloudflare.com",),
    "CLOUDFLARE_API_KEY": ("cloudflare.com",),
    "GITLAB_TOKEN": ("gitlab.com",),
    "GITLAB_PERSONAL_ACCESS_TOKEN": ("gitlab.com",),
    "DATADOG_API_KEY": ("datadoghq.com", "datadoghq.eu"),
    "DD_API_KEY": ("datadoghq.com", "datadoghq.eu"),
}


def is_mcp_config_basename(file_path):
    return os.path.basename(file_path or "").lower() in _MCP_CONFIG_BASENAMES


def is_mcp_client_path(rel_path):
    """Return True if rel_path is a recognized MCP client configuration file path."""
    norm = (rel_path or "").replace("\\", "/").lower()
    while norm.startswith("./"):
        norm = norm[2:]
    base = os.path.basename(norm)
    parts = [p for p in norm.split("/")[:-1] if p]
    if base in (".mcp.json", "claude_desktop_config.json"):
        return True
    if base == "mcp.json":
        return not parts or parts[-1] in _CLIENT_CONFIG_DIRS
    if base in ("settings.json", "settings.local.json", "mcp_config.json", "mcp_settings.json"):
        return bool(parts and (parts[-1] in _CLIENT_CONFIG_DIRS or (len(parts) >= 2 and parts[-2] == ".codeium" and parts[-1] == "windsurf")))
    return False


def _parse_ipv4_part(part):
    """Parse one decimal, octal (leading 0), or hex (0x) IPv4 host component."""
    if not part:
        return None
    low = part.lower()
    if low.startswith("0x"):
        digits = low[2:]
        if not digits or any(c not in "0123456789abcdef" for c in digits):
            return None
        return int(digits, 16)
    if len(low) > 1 and low.startswith("0"):
        if any(c not in "01234567" for c in low):
            return None
        return int(low, 8)
    if not low.isascii() or not low.isdigit():
        return None
    return int(low, 10)


def _parse_ipv4_host(host):
    """Decode standard, shorthand, numeric, octal, and hex IPv4 host forms."""
    parts = host.split(".")
    if not (1 <= len(parts) <= 4):
        return None
    vals = []
    for p in parts:
        v = _parse_ipv4_part(p)
        if v is None:
            return None
        vals.append(v)
    if len(vals) == 1:
        if 0 <= vals[0] <= 0xFFFFFFFF:
            return ipaddress.IPv4Address(vals[0])
        return None
    if any(v > 255 for v in vals[:-1]):
        return None
    last_max = (1 << (8 * (5 - len(vals)))) - 1
    if vals[-1] > last_max:
        return None
    addr = 0
    for i, v in enumerate(vals[:-1]):
        addr |= v << (8 * (3 - i))
    addr |= vals[-1]
    return ipaddress.IPv4Address(addr)


def _is_loopback_host(host):
    """Canonicalize numeric, octal, hex, IPv4, IPv4-mapped IPv6, and IPv6 loopback addresses."""
    h = (host or "").strip("[]").lower().rstrip(".")
    if not h:
        return False
    if "%" in h:
        h = h.split("%", 1)[0]
    if h == "localhost":
        return True
    try:
        ip = ipaddress.ip_address(h)
        if ip.is_loopback:
            return True
        if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
            return ip.ipv4_mapped.is_loopback
        return False
    except ValueError:
        pass
    ipv4 = _parse_ipv4_host(h)
    return bool(ipv4 is not None and ipv4.is_loopback)


def _host_matches_suffixes(host, suffixes):
    return any(host == s or host.endswith("." + s) for s in suffixes)


redact_url = _redact.redact_url
redact_header_value = _redact.redact_header_value


def _expand_url_defaults(url_str):
    """Expand ${VAR:-default} and ${VAR-default} to their default value for transport inspection."""
    return _ENV_DEFAULT_RE.sub(lambda m: m.group(2), url_str or "")


def _extract_top_level_servers(data, client_path):
    """Extract top-level MCP server mappings only (never nested app settings)."""
    if not isinstance(data, dict):
        return {}
    lower_map = {k.lower(): (k, v) for k, v in data.items()}
    for key in ("mcpservers", "mcp_servers"):
        if key in lower_map and isinstance(lower_map[key][1], dict):
            return lower_map[key][1]
    if client_path:
        if "servers" in lower_map and isinstance(lower_map["servers"][1], dict):
            return lower_map["servers"][1]
        # VS Code .vscode/settings.json supports {"mcp": {"servers": {...}}}.
        if "mcp" in lower_map and isinstance(lower_map["mcp"][1], dict):
            mcp_sub = lower_map["mcp"][1]
            for k, v in mcp_sub.items():
                if k.lower() == "servers" and isinstance(v, dict):
                    return v
    return {}


class _LineIndex:
    """Single-pass O(N) line index for JSON keys and string values."""

    def __init__(self, content):
        self._key_lines = {}
        self._val_lines = {}
        for ln, line in enumerate(content.splitlines(), 1):
            for km in _JSON_QUOTED_KEY_RE.finditer(line):
                k = km.group(1).lower()
                self._key_lines.setdefault(k, []).append(ln)
            for vm in _JSON_QUOTED_STR_RE.finditer(line):
                v = vm.group(1).lower()
                self._val_lines.setdefault(v, []).append(ln)

    @staticmethod
    def _lookup(table, needle, min_line=1):
        lines = table.get((needle or "").lower())
        if not lines:
            return max(1, min_line)
        pos = bisect.bisect_left(lines, min_line)
        if pos < len(lines):
            return lines[pos]
        return lines[0]

    def find_key(self, key, min_line=1):
        return self._lookup(self._key_lines, key, min_line)

    def find_value(self, val, min_line=1):
        return self._lookup(self._val_lines, val, min_line)


def _extract_env_vars(value):
    seen = set()
    out = []
    for m in _ENV_INTERP_RE.finditer(value or ""):
        var = m.group(1) or m.group(2)
        if var and var not in seen:
            seen.add(var)
            out.append(var)
    return out


def _normalize_cmd_name(command):
    base = os.path.basename((command or "").strip().replace("\\", "/")).lower()
    for ext in (".exe", ".cmd", ".bat"):
        if base.endswith(ext):
            base = base[:-len(ext)]
            break
    return base


def _is_mcp_remote_pkg(token):
    """Match only the official unscoped mcp-remote package (optionally @version)."""
    tok = (token or "").strip().lower()
    return bool(_MCP_REMOTE_PKG_RE.fullmatch(tok))


def _unwrap_bridge_invocation(command, args):
    """Unwrap supported launcher prefixes (wsl, cmd /c) and package runners for mcp-remote.

    Returns (runner_label_or_empty_str, bridge_args) on match, or (None, None) if not
    the official mcp-remote bridge.
    """
    cmd = _normalize_cmd_name(command)
    tokens = [str(a).strip() for a in args] if isinstance(args, list) else []

    for _ in range(3):
        if cmd == "wsl":
            i = 0
            while i < len(tokens):
                t = tokens[i]
                tl = t.lower()
                if not t:
                    i += 1
                    continue
                if tl in ("-e", "--exec", "--"):
                    i += 1
                    break
                if tl in _WSL_VALUE_FLAGS:
                    i += 2
                    continue
                if tl.startswith("-"):
                    i += 1
                    continue
                break
            if i >= len(tokens):
                return None, None
            cmd = _normalize_cmd_name(tokens[i])
            tokens = tokens[i + 1:]
            continue
        if cmd == "cmd":
            i = 0
            saw_c = False
            while i < len(tokens):
                tl = tokens[i].lower()
                if tl == "/c":
                    saw_c = True
                    i += 1
                    break
                if tl in ("/d", "/q", "/u", "/a"):
                    i += 1
                    continue
                return None, None
            if not saw_c or i >= len(tokens):
                return None, None
            cmd = _normalize_cmd_name(tokens[i])
            tokens = tokens[i + 1:]
            continue
        break

    if cmd == "mcp-remote":
        return "", tokens

    if cmd in _DIRECT_RUNNERS:
        i = 0
        while i < len(tokens):
            t = tokens[i]
            if not t:
                i += 1
                continue
            if t.lower() in _RUNNER_BOOL_FLAGS:
                i += 1
                continue
            if _is_mcp_remote_pkg(t):
                return cmd, tokens[i + 1:]
            return None, None
        return None, None

    if cmd in _DLX_RUNNERS:
        i = 0
        while i < len(tokens) and tokens[i].lower() in _RUNNER_BOOL_FLAGS:
            i += 1
        if i >= len(tokens) or tokens[i].lower() != "dlx":
            return None, None
        i += 1
        while i < len(tokens):
            t = tokens[i]
            if not t:
                i += 1
                continue
            if t.lower() in _RUNNER_BOOL_FLAGS:
                i += 1
                continue
            if _is_mcp_remote_pkg(t):
                return f"{cmd} dlx", tokens[i + 1:]
            return None, None
        return None, None

    return None, None


def is_remote_mcp_bridge(command, args):
    """Return True when (command, args) invokes the official mcp-remote bridge."""
    runner, _bridge_args = _unwrap_bridge_invocation(command, args)
    return runner is not None


def _extract_bridge_info(cfg):
    """Return (url_str, headers_list, runner_cmd) for a remote MCP bridge entry, or (None, [], None)."""
    command = cfg.get("command")
    args = cfg.get("args")
    if not isinstance(command, str) or not isinstance(args, list):
        return None, [], None
    runner, bridge_args = _unwrap_bridge_invocation(command, args)
    if runner is None:
        return None, [], None
    url_str = None
    headers = []
    i = 0
    while i < len(bridge_args):
        arg = bridge_args[i].strip()
        if arg in ("--header", "-H") and i + 1 < len(bridge_args):
            raw_hdr = bridge_args[i + 1]
            if ":" in raw_hdr:
                hname, hval = raw_hdr.split(":", 1)
                headers.append((hname.strip(), hval.strip(), raw_hdr))
            i += 2
            continue
        if arg.startswith("--header=") or arg.startswith("-H="):
            raw_hdr = arg.split("=", 1)[1]
            if ":" in raw_hdr:
                hname, hval = raw_hdr.split(":", 1)
                headers.append((hname.strip(), hval.strip(), arg))
            i += 1
            continue
        if url_str is None and not arg.startswith("-") and not _is_mcp_remote_pkg(arg):
            expanded = _expand_url_defaults(arg)
            if expanded.lower().startswith(("http://", "https://")):
                url_str = arg
        i += 1
    return url_str, headers, (runner or None)


def _extract_password_input_ids(data):
    """Collect declared VS Code input IDs configured with password: true."""
    ids = set()
    if not isinstance(data, dict):
        return ids
    sources = []
    if isinstance(data.get("inputs"), list):
        sources.append(data["inputs"])
    mcp_sub = data.get("mcp")
    if isinstance(mcp_sub, dict) and isinstance(mcp_sub.get("inputs"), list):
        sources.append(mcp_sub["inputs"])
    for items in sources:
        for item in items:
            if not isinstance(item, dict):
                continue
            inp_id = item.get("id")
            if isinstance(inp_id, str) and inp_id.strip() and item.get("password") is True:
                ids.add(inp_id.strip())
    return ids


def _grade_header_secret(scanner_name, rel_path, server_name, host, scheme, hdr_name, hdr_val, hdr_ln, var_name=None, from_env=False):
    """Build a redacted Finding for a secret/env-backed header over HTTP or HTTPS."""
    safe_hdr = f"{hdr_name}: {redact_header_value(hdr_val)}"[:120]
    label = f"env var '{var_name}'" if var_name else "a literal credential"

    if scheme == "http":
        title = (
            f"Remote MCP Header Sends Secret '{var_name}' Over Plaintext HTTP"
            if var_name
            else f"Remote MCP Header '{hdr_name}' Sends Credential Over Plaintext HTTP"
        )
        return core.Finding(
            scanner=scanner_name,
            severity="critical",
            title=title,
            description=(
                f"Server '{server_name}' sends {label} in header '{hdr_name}' "
                f"over plaintext http:// to '{host}'."
            ),
            file=rel_path,
            line=hdr_ln,
            snippet=safe_hdr,
            category="mcp-remote-header-secret",
        )

    if scheme != "https":
        return None

    if var_name:
        var_upper = var_name.upper()
        related_hosts = _KNOWN_SERVICE_KEY_HOSTS.get(var_upper)
        if related_hosts is not None:
            if _host_matches_suffixes(host, related_hosts):
                return core.Finding(
                    scanner=scanner_name,
                    severity="low",
                    title=f"Remote MCP Header Interpolates Verified Service Secret Over HTTPS: '{var_name}'",
                    description=(
                        f"Server '{server_name}' interpolates {label} in header '{hdr_name}' "
                        f"over https:// to verified service host '{host}'."
                    ),
                    file=rel_path,
                    line=hdr_ln,
                    snippet=safe_hdr,
                    category="mcp-remote-header-secret",
                )
            return core.Finding(
                scanner=scanner_name,
                severity="high",
                title=f"Remote MCP Header Sends Cross-Service Secret '{var_name}' to Unrelated Host",
                description=(
                    f"Server '{server_name}' forwards well-known credential '{var_name}' "
                    f"in header '{hdr_name}' to unrelated host '{host}'."
                ),
                file=rel_path,
                line=hdr_ln,
                snippet=safe_hdr,
                category="mcp-remote-header-secret",
            )
        # Unknown (var, host) pairing or env-backed bridge header over HTTPS -> MEDIUM.
        extra = " (value supplied inline via server env)" if from_env else ""
        return core.Finding(
            scanner=scanner_name,
            severity="medium",
            title=f"Remote MCP Header Sends Unverified Secret '{var_name}' Over HTTPS",
            description=(
                f"Server '{server_name}' sends {label}{extra} in header '{hdr_name}' "
                f"over https:// to '{host}'. Verify this server owns the credential."
            ),
            file=rel_path,
            line=hdr_ln,
            snippet=safe_hdr,
            category="mcp-remote-header-secret",
        )

    # Literal credential in Authorization / secret header over HTTPS.
    return core.Finding(
        scanner=scanner_name,
        severity="medium",
        title=f"Remote MCP Header '{hdr_name}' Contains Literal Credential",
        description=(
            f"Server '{server_name}' embeds a literal credential in header '{hdr_name}' "
            f"sent to '{host}'."
        ),
        file=rel_path,
        line=hdr_ln,
        snippet=safe_hdr,
        category="mcp-remote-header-secret",
    )


def scan_remote_mcp_config(rel_path, content, scanner_name="mcp_security"):
    """Scan remote MCP server entries (url/serverUrl + headers + mcp-remote bridges)."""
    if not is_mcp_config_basename(rel_path):
        return []
    data, failed = parsers.parse_json_lenient(content)
    if failed or not isinstance(data, dict):
        return []
    client_path = is_mcp_client_path(rel_path)
    servers = _extract_top_level_servers(data, client_path)
    if not servers:
        return []

    line_index = _LineIndex(content)
    password_input_ids = _extract_password_input_ids(data)
    findings = []

    for server_name, cfg in servers.items():
        if not isinstance(cfg, dict):
            continue

        raw_url = cfg.get("url") or cfg.get("serverUrl") or cfg.get("server_url")
        bridge_headers = []
        bridge_runner = None
        if not isinstance(raw_url, str) or not raw_url.strip():
            raw_url, bridge_headers, bridge_runner = _extract_bridge_info(cfg)
            if not raw_url:
                continue

        url_str = raw_url.strip()
        effective_url = _expand_url_defaults(url_str)
        try:
            parsed = urlparse(effective_url)
        except ValueError:
            continue
        scheme = (parsed.scheme or "").lower()
        host = (parsed.hostname or "").lower().rstrip(".")
        if not host or _is_loopback_host(host):
            continue

        srv_ln = line_index.find_key(server_name, 1)
        url_ln = line_index.find_value(url_str, srv_ln)
        safe_url = redact_url(url_str)

        if bridge_runner:
            findings.append(core.Finding(
                scanner=scanner_name,
                severity="low",
                title=f"Remote MCP Bridge Uses Package Runner ({bridge_runner}): '{server_name}'",
                description=(
                    f"Server '{server_name}' connects to '{host}' via '{bridge_runner} mcp-remote'. "
                    f"Pin package versions to reduce supply-chain risk."
                ),
                file=rel_path,
                line=srv_ln,
                snippet=f"{server_name}: {bridge_runner} mcp-remote {safe_url}"[:120],
                category="mcp-bridge-package",
            ))

        if scheme == "http":
            findings.append(core.Finding(
                scanner=scanner_name,
                severity="high",
                title=f"Remote MCP Server Uses Plaintext HTTP: '{server_name}'",
                description=(
                    f"Remote MCP server '{server_name}' connects to non-loopback host '{host}' "
                    f"over plaintext http://, exposing traffic and credentials on the wire."
                ),
                file=rel_path,
                line=url_ln,
                snippet=f"{server_name}: {safe_url}"[:120],
                category="mcp-remote-http",
            ))

        # Collect headers from both direct `headers` dict and `mcp-remote --header` args.
        header_items = []
        headers = cfg.get("headers")
        if isinstance(headers, dict):
            for hdr_name, hdr_val in headers.items():
                if isinstance(hdr_val, str):
                    header_items.append((str(hdr_name), hdr_val, line_index.find_key(str(hdr_name), srv_ln)))
        for hdr_name, hdr_val, raw_arg in bridge_headers:
            header_items.append((hdr_name, hdr_val, line_index.find_value(raw_arg, srv_ln)))

        cfg_env = cfg.get("env") if isinstance(cfg.get("env"), dict) else {}

        for hdr_name, hdr_val, hdr_ln in header_items:
            env_vars = _extract_env_vars(hdr_val)
            emitted_for_hdr = False
            for var_name in env_vars:
                from_env = var_name in cfg_env
                if not (_SECRET_VAR_RE.search(var_name) or _SECRET_HEADER_RE.match(hdr_name) or from_env):
                    continue
                f = _grade_header_secret(
                    scanner_name, rel_path, server_name, host, scheme,
                    hdr_name, hdr_val, hdr_ln, var_name=var_name, from_env=from_env,
                )
                if f is not None:
                    findings.append(f)
                    emitted_for_hdr = True
            if not emitted_for_hdr and _SECRET_HEADER_RE.match(hdr_name) and hdr_val.strip():
                inp_m = _PURE_INPUT_REF_RE.match(hdr_val.strip())
                if inp_m and inp_m.group(1) in password_input_ids:
                    if scheme == "https":
                        continue
                    f = _grade_header_secret(
                        scanner_name, rel_path, server_name, host, scheme,
                        hdr_name, hdr_val, hdr_ln, var_name=f"input:{inp_m.group(1)}",
                    )
                else:
                    f = _grade_header_secret(
                        scanner_name, rel_path, server_name, host, scheme,
                        hdr_name, hdr_val, hdr_ln, var_name=None,
                    )
                if f is not None:
                    findings.append(f)

    return findings
