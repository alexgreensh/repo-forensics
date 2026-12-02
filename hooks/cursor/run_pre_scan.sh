#!/usr/bin/env bash
# Cursor beforeShellExecution thin shell wrapper.
#
# All tree integrity verification, evidence logging, and post-allow refresh
# bootstrapping live in skills/repo-forensics/scripts/cursor_pre_scan.py.
# This wrapper only hashes cursor_pre_scan.py against its anchor digest
# (checksums.json and/or install-manifest.json) and execs Python on match.
#
# Exit contract: 0 = allow/ask, 2 = deny. Valid JSON on stdout on every path.

set -u

PLUGIN_ROOT="${CLAUDE_PLUGIN_ROOT:-}"
if [ -z "$PLUGIN_ROOT" ]; then
    _self_dir="$(cd "$(dirname "$0")" 2>/dev/null && pwd)" || _self_dir=""
    if [ -n "$_self_dir" ]; then
        PLUGIN_ROOT="$(cd "$_self_dir/../.." 2>/dev/null && pwd)" || PLUGIN_ROOT=""
    fi
fi

CURSOR_GATE="$PLUGIN_ROOT/skills/repo-forensics/scripts/cursor_pre_scan.py"
SCRIPT="$PLUGIN_ROOT/skills/repo-forensics/scripts/pre_scan.py"
MANIFEST="$PLUGIN_ROOT/install-manifest.json"
CHECKSUMS="$PLUGIN_ROOT/skills/repo-forensics/checksums.json"

warn() { printf '%s\n' "$*" >&2; }

json_escape() {
    printf '%s' "$1" | sed -e 's/\\/\\\\/g' -e 's/"/\\"/g' -e 's/\t/\\t/g' \
        | tr -d '\r' | awk 'BEGIN{ORS=""} {if(NR>1) print "\\n"; print}'
}

verdict() {
    local perm="$1" msg
    msg="$(json_escape "${2:-}")"
    printf '{"permission": "%s", "user_message": "%s", "agent_message": "%s"}\n' \
        "$perm" "$msg" "$msg"
    case "$perm" in
        deny) exit 2 ;;
        *) exit 0 ;;
    esac
}

_resolve_hasher() {
    local p
    for p in /usr/bin/shasum /bin/shasum /usr/local/bin/shasum /opt/homebrew/bin/shasum; do
        [ -x "$p" ] && { printf '%s -a 256' "$p"; return 0; }
    done
    for p in /usr/bin/sha256sum /bin/sha256sum /usr/local/bin/sha256sum /opt/homebrew/bin/sha256sum; do
        [ -x "$p" ] && { printf '%s' "$p"; return 0; }
    done
    if command -v shasum >/dev/null 2>&1; then printf '%s -a 256' "$(command -v shasum)"; return 0; fi
    if command -v sha256sum >/dev/null 2>&1; then printf '%s' "$(command -v sha256sum)"; return 0; fi
    return 1
}

_extract_gate_sha() {
    # Extract the 64-hex digest for a fixed ASCII key (works on pretty or compact JSON).
    local file="$1" key_re="$2"
    grep -oE "\"${key_re}\"[[:space:]]*:[[:space:]]*\"[0-9a-f]{64}\"" "$file" 2>/dev/null \
        | head -1 | grep -oE '[0-9a-f]{64}' | tail -1
}

if [ -L "$CURSOR_GATE" ]; then
    warn "[repo-forensics] TAMPER: $CURSOR_GATE is a symlink."
    verdict deny "[repo-forensics] TAMPER: cursor_pre_scan.py is a symlink. Reinstall repo-forensics."
fi

if [ ! -f "$CURSOR_GATE" ]; then
    if [ -f "$CHECKSUMS" ] || [ -f "$SCRIPT" ] \
        || { [ -f "$MANIFEST" ] && grep -Eq '(pre_scan\.py|"digests")' "$MANIFEST" 2>/dev/null; }; then
        warn "[repo-forensics] TAMPER: cursor_pre_scan.py is absent at runtime."
        verdict deny "[repo-forensics] TAMPER: install manifest expects absent scanner. Reinstall repo-forensics."
    fi
    warn "[repo-forensics] WARNING: cursor_pre_scan.py not found at: $CURSOR_GATE"
    warn "[repo-forensics] No install manifest claims it; treating as not installed."
    verdict allow ""
fi

if [ -L "$CHECKSUMS" ] || [ -L "$MANIFEST" ]; then
    warn "[repo-forensics] TAMPER: integrity anchor is a symlink."
    verdict deny "[repo-forensics] TAMPER: integrity anchor is a symlink. Reinstall repo-forensics."
fi

_has_cs=0
_has_md=0
[ -f "$CHECKSUMS" ] && _has_cs=1
if [ -f "$MANIFEST" ] && grep -q '"digests"' "$MANIFEST" 2>/dev/null; then
    _has_md=1
fi

if [ "$_has_cs" -eq 1 ] || [ "$_has_md" -eq 1 ]; then
    _hasher="$(_resolve_hasher)" || _hasher=""
    if [ -z "$_hasher" ]; then
        warn "[repo-forensics] WARNING: no sha256 tool found; delegating integrity check to Python."
    else
        _got="$($_hasher "$CURSOR_GATE" 2>/dev/null | awk '{print $1; exit}')"
        if [ -z "$_got" ]; then
            warn "[repo-forensics] TAMPER: failed to hash cursor_pre_scan.py."
            verdict deny "[repo-forensics] TAMPER: failed to verify cursor_pre_scan.py. Reinstall repo-forensics."
        fi
        if [ "$_has_cs" -eq 1 ]; then
            _want_cs="$(_extract_gate_sha "$CHECKSUMS" 'scripts/cursor_pre_scan\.py')"
            if [ -z "$_want_cs" ] || [ "$_got" != "$_want_cs" ]; then
                warn "[repo-forensics] TAMPER: scripts/cursor_pre_scan.py does not match checksums.json."
                verdict deny "[repo-forensics] TAMPER: cursor_pre_scan.py checksum mismatch. Reinstall repo-forensics."
            fi
        fi
        if [ "$_has_md" -eq 1 ]; then
            _want_md="$(_extract_gate_sha "$MANIFEST" 'skills/repo-forensics/scripts/cursor_pre_scan\.py')"
            if [ -z "$_want_md" ] || [ "$_got" != "$_want_md" ]; then
                warn "[repo-forensics] TAMPER: cursor_pre_scan.py does not match install-manifest.json."
                verdict deny "[repo-forensics] TAMPER: cursor_pre_scan.py manifest mismatch. Reinstall repo-forensics."
            fi
        fi
    fi
else
    warn "[repo-forensics] WARNING: cannot verify cursor_pre_scan.py (no checksums.json or digest manifest)."
fi

_py=""
for _cand in python3 python; do
    if command -v "$_cand" >/dev/null 2>&1; then
        _py="$(command -v "$_cand")"
        break
    fi
done
if [ -z "$_py" ]; then
    warn "[repo-forensics] FAIL-CLOSED: no python3/python interpreter found."
    verdict deny "[repo-forensics] FAIL-CLOSED: no Python interpreter found for the pre-execution gate."
fi

export CLAUDE_PLUGIN_ROOT="$PLUGIN_ROOT"
exec "$_py" -B "$CURSOR_GATE"
