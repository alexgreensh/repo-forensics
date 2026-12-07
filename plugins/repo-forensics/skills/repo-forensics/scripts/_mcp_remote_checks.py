"""Remote MCP server config checks (.mcp.json, .cursor/mcp.json, .vscode/mcp.json).

Flags non-loopback plaintext HTTP transports and secret-like env var interpolation
in remote MCP request headers. Python 3.8+ compatible, standard library only.
"""
import os
import re
from urllib.parse import urlparse

import autoexec_parsers as parsers
import forensics_core as core

_MCP_CONFIG_BASENAMES = {
    ".mcp.json",
    "mcp.json",
    "claude_desktop_config.json",
    "settings.json",
}
_MCP_SERVER_KEYS = {"mcpservers", "mcp_servers", "servers"}
_LOOPBACK_IPV4_RE = re.compile(r"^127(?:\.\d{1,3}){3}$")
_ENV_INTERP_RE = re.compile(
    r"\$\{\s*(?:env:)?([A-Za-z_][A-Za-z0-9_]*)\s*\}"
    r"|\$([A-Z][A-Z0-9_]{2,})\b"
)
_SECRET_VAR_RE = re.compile(r"(?:KEY|TOKEN|SECRET|PASS|AUTH)", re.IGNORECASE)

# Well-known cross-service credentials and the host suffixes they legitimately belong to.
_CROSS_SERVICE_KEY_HOSTS = {
    "OPENAI_API_KEY": ("openai.com", "chatgpt.com"),
    "ANTHROPIC_API_KEY": ("anthropic.com", "claude.ai"),
    "AWS_SECRET_ACCESS_KEY": ("amazonaws.com", "aws.amazon.com"),
    "GITHUB_TOKEN": ("github.com", "githubcopilot.com", "githubusercontent.com"),
    "GH_TOKEN": ("github.com", "githubcopilot.com", "githubusercontent.com"),
}


def is_mcp_config_basename(file_path):
    return os.path.basename(file_path or "").lower() in _MCP_CONFIG_BASENAMES


def _is_loopback_host(host):
    h = (host or "").strip("[]").lower().rstrip(".")
    return h in ("localhost", "::1", "0:0:0:0:0:0:0:1") or bool(_LOOPBACK_IPV4_RE.match(h))


def _host_matches_suffixes(host, suffixes):
    return any(host == s or host.endswith("." + s) for s in suffixes)


def _find_servers(data, depth=0):
    if depth > 3 or not isinstance(data, dict):
        return {}
    for key, val in data.items():
        if key.lower() in _MCP_SERVER_KEYS and isinstance(val, dict):
            return val
    for val in data.values():
        if isinstance(val, dict):
            found = _find_servers(val, depth + 1)
            if found:
                return found
    return {}


def _find_line(lines, needle, start_line=1):
    low_needle = needle.lower()
    for idx in range(max(0, start_line - 1), len(lines)):
        if low_needle in lines[idx].lower():
            return idx + 1
    return max(1, start_line)


def _extract_env_vars(value):
    seen = set()
    out = []
    for m in _ENV_INTERP_RE.finditer(value):
        var = m.group(1) or m.group(2)
        if var and var not in seen:
            seen.add(var)
            out.append(var)
    return out


def scan_remote_mcp_config(rel_path, content, scanner_name="mcp_security"):
    """Scan remote MCP server entries (url/serverUrl + headers) in MCP config JSON."""
    if not is_mcp_config_basename(rel_path):
        return []
    data, failed = parsers.parse_json_lenient(content)
    if failed or not isinstance(data, dict):
        return []
    servers = _find_servers(data)
    if not servers:
        return []

    lines = content.splitlines()
    findings = []

    for server_name, cfg in servers.items():
        if not isinstance(cfg, dict):
            continue
        raw_url = cfg.get("url") or cfg.get("serverUrl") or cfg.get("server_url")
        if not isinstance(raw_url, str) or not raw_url.strip():
            continue
        url_str = raw_url.strip()
        try:
            parsed = urlparse(url_str)
        except ValueError:
            continue
        scheme = (parsed.scheme or "").lower()
        host = (parsed.hostname or "").lower().rstrip(".")
        if not host or _is_loopback_host(host):
            continue

        srv_ln = _find_line(lines, f'"{server_name}"', 1)
        url_ln = _find_line(lines, url_str, srv_ln)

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
                snippet=f"{server_name}: {url_str}"[:120],
                category="mcp-remote-http",
            ))

        headers = cfg.get("headers")
        if not isinstance(headers, dict):
            continue
        for hdr_name, hdr_val in headers.items():
            if not isinstance(hdr_val, str):
                continue
            hdr_ln = _find_line(lines, str(hdr_name), srv_ln)
            for var_name in _extract_env_vars(hdr_val):
                if not _SECRET_VAR_RE.search(var_name):
                    continue
                var_upper = var_name.upper()
                related_hosts = _CROSS_SERVICE_KEY_HOSTS.get(var_upper)
                is_cross_service_mismatch = (
                    related_hosts is not None
                    and not _host_matches_suffixes(host, related_hosts)
                )

                if scheme == "http":
                    findings.append(core.Finding(
                        scanner=scanner_name,
                        severity="high",
                        title=f"Remote MCP Header Sends Secret '{var_name}' Over Plaintext HTTP",
                        description=(
                            f"Server '{server_name}' interpolates env var '{var_name}' in header "
                            f"'{hdr_name}' over plaintext http:// to '{host}'."
                        ),
                        file=rel_path,
                        line=hdr_ln,
                        snippet=f"{hdr_name}: {hdr_val}"[:120],
                        category="mcp-remote-header-secret",
                    ))
                elif is_cross_service_mismatch:
                    findings.append(core.Finding(
                        scanner=scanner_name,
                        severity="high",
                        title=f"Remote MCP Header Sends Cross-Service Secret '{var_name}' to Unrelated Host",
                        description=(
                            f"Server '{server_name}' forwards well-known credential '{var_name}' "
                            f"in header '{hdr_name}' to unrelated host '{host}'."
                        ),
                        file=rel_path,
                        line=hdr_ln,
                        snippet=f"{hdr_name}: {hdr_val}"[:120],
                        category="mcp-remote-header-secret",
                    ))
                elif scheme == "https":
                    # A service's own token over https is the normal SaaS MCP setup
                    # (Linear, GitHub Copilot); LOW keeps it visible without a WARN verdict.
                    findings.append(core.Finding(
                        scanner=scanner_name,
                        severity="low",
                        title=f"Remote MCP Header Interpolates Env Secret Over HTTPS: '{var_name}'",
                        description=(
                            f"Server '{server_name}' interpolates env var '{var_name}' in header "
                            f"'{hdr_name}' over https:// to '{host}'. Verify this server owns the token."
                        ),
                        file=rel_path,
                        line=hdr_ln,
                        snippet=f"{hdr_name}: {hdr_val}"[:120],
                        category="mcp-remote-header-secret",
                    ))

    return findings
