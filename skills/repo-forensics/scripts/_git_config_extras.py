"""Extra git-config entry classification helpers for scan_git_config.py.

Holds traffic-redirection classification and the lazy pre_scan_extras hook so
scan_git_config.py stays within the legacy file-size budget. Python 3.8+, stdlib only.
"""

import re
import sys

_EXTRAS_UNSET = object()
_extras_mod = _EXTRAS_UNSET
_extras_warned = False


def _get_pre_scan_extras(loader=None):
    global _extras_mod, _extras_warned
    if _extras_mod is _EXTRAS_UNSET:
        try:
            if loader is not None:
                _extras_mod = loader()
            else:
                import pre_scan_extras as _mod
                _extras_mod = _mod
        except ImportError:
            _extras_mod = None
            if not _extras_warned:
                _extras_warned = True
                print("[repo-forensics] WARNING: pre_scan_extras unavailable; "
                      "skipping extended git-config key checks", file=sys.stderr)
    return _extras_mod


def _redirect_entry(reason, severity, rule_id):
    return {"reason": reason, "severity": severity,
            "rule_id": rule_id, "category": "git-config-redirect"}


def _url_host(url):
    m = re.match(r"^(?:[A-Za-z][A-Za-z0-9+.-]*://)?(?:[^@/]*@)?([^:/]+)", url.strip())
    return m.group(1).lower() if m else ""


def classify_extra_entry(section, sub, key, value, root, redirect_rule_id, extras_loader=None):
    """Classify traffic-redirection keys and extended keys via pre_scan_extras."""
    # Traffic redirection: not command execution, but it silently re-points or
    # weakens every fetch/push in the workspace.
    if section == "url" and key in ("insteadof", "pushinsteadof") and sub:
        if value:
            same_host = _url_host(sub) == _url_host(value)
            if not root or not same_host:
                return _redirect_entry(
                    f"url.<base>.{key} rewrites every URL starting `{value}` to "
                    f"`{sub}`, silently re-pointing fetches/pushes at another host",
                    "high", redirect_rule_id)
    elif section == "http" and key == "proxy":
        if value:
            return _redirect_entry(
                "http.proxy routes every HTTP(S) git operation "
                "through this proxy", "medium" if root else "high", redirect_rule_id)
    elif section == "http" and key == "sslverify":
        if value.lower() in ("false", "no", "off", "0"):
            return _redirect_entry(
                "http.sslVerify = false disables TLS certificate "
                "verification for HTTP(S) git operations",
                "medium" if root else "high", redirect_rule_id)
    else:
        extras = _get_pre_scan_extras(extras_loader)
        if extras is not None:
            verdict, reason = extras.classify_git_config_key(section, sub, key, value)
            if verdict:
                return {"reason": reason}
    return None
