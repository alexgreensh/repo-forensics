#!/usr/bin/env bash
# Wrapper for PreToolUse pre-scan that fails gracefully if the target script
# is missing — same pattern as run_auto_scan.sh.
#
# IMPORTANT: This is a PreToolUse hook. If pre_scan.py is missing, we MUST
# exit 0 (approve) to avoid silently blocking every Bash command. A broken
# security hook that blocks all work is worse than a temporarily absent one.

set -u
# --- repo-forensics: python-env-sanitize begin ---
unset PYTHONPATH PYTHONSTARTUP PYTHONUSERBASE PYTHONPLATLIBDIR PYTHONPYCACHEPREFIX PYTHONEXECUTABLE PYTHON_HISTORY PYTHONBREAKPOINT PYTHONINSPECT
case "${PYTHONHOME:-}" in
    /*)
        case "$PYTHONHOME" in
            *:|*:[^/]*) unset PYTHONHOME ;;
        esac
        ;;
    [A-Za-z]:[\\/]*)
        case "$PYTHONHOME" in
            *\;|*\;[!A-Za-z]*|*\;[A-Za-z]|*\;[A-Za-z][!:]*|*\;[A-Za-z]:|*\;[A-Za-z]:[!\\/]*) unset PYTHONHOME ;;
        esac
        ;;
    *) unset PYTHONHOME ;;
esac
_RF_RELATIVE_HOME=0
case "${HOME:-}" in
    ""|/*|[A-Za-z]:[\\/]*) ;;
    *) _RF_RELATIVE_HOME=1; unset HOME ;;
esac
_rf_clean_path=""
_rf_had_ifs=0
if [ "${IFS+x}" = "x" ]; then
    _rf_had_ifs=1
    _rf_old_ifs="$IFS"
fi
set -f
IFS=:
for _rf_p in ${PATH:-}; do
    case "$_rf_p" in
        /*) _rf_clean_path="${_rf_clean_path:+$_rf_clean_path:}$_rf_p" ;;
    esac
done
set +f
if [ "$_rf_had_ifs" = "1" ]; then
    IFS="$_rf_old_ifs"
else
    unset IFS
fi
PATH="${_rf_clean_path:-/usr/bin:/bin}"
export PATH
unset _rf_had_ifs _rf_old_ifs _rf_p _rf_clean_path
export PYTHONSAFEPATH=1
export PYTHONNOUSERSITE=1
# --- repo-forensics: python-env-sanitize end ---

_RF_TMP_HOME=""
if [ "$_RF_RELATIVE_HOME" = "1" ]; then
    _RF_TMP_HOME="$(mktemp -d 2>/dev/null || true)"
    if [ -n "$_RF_TMP_HOME" ]; then
        echo "[repo-forensics] Relative HOME ignored; using private temp folder for pre-scan." >&2
        trap 'rm -rf "$_RF_TMP_HOME"' EXIT
        export HOME="$_RF_TMP_HOME"
        case "${XDG_CACHE_HOME:-}" in
            /*|[A-Za-z]:[\\/]*) ;;
            *) export XDG_CACHE_HOME="$_RF_TMP_HOME/.cache" ;;
        esac
    else
        # Fallback to an empty absolute folder so Python never resolves the real account home.
        echo "[repo-forensics] Relative HOME ignored; mktemp failed, using /var/empty for pre-scan." >&2
        export HOME="/var/empty"
        case "${XDG_CACHE_HOME:-}" in
            /*|[A-Za-z]:[\\/]*) ;;
            *) export XDG_CACHE_HOME="/var/empty" ;;
        esac
    fi
fi

PLUGIN_ROOT="${CLAUDE_PLUGIN_ROOT:-${KIMI_PLUGIN_ROOT:-}}"
SCRIPT="$PLUGIN_ROOT/skills/repo-forensics/scripts/pre_scan.py"
LAUNCHER="$PLUGIN_ROOT/hooks/python-launcher.sh"

if [ ! -f "$SCRIPT" ]; then
    echo "[repo-forensics] WARNING: pre_scan.py not found at: $SCRIPT"
    echo "[repo-forensics] Plugin install may be corrupt, or the skill layout may have changed."
    echo "[repo-forensics] Pre-scan hook disabled for this command. Update or reinstall repo-forensics."
    # exit 0 = approve. NEVER exit 2 when the script is missing — that would
    # block every Bash command.
    exit 0
fi

# Every PreToolUse invocation must scan its own command. The shared guard is
# only safe for advisory auto/session scans: skipping an overlapping pre-scan
# would approve a different command without inspecting it.

if [ -f "$LAUNCHER" ]; then
    _out="$("${BASH:-$(command -v bash || echo /bin/bash)}" "$LAUNCHER" "$SCRIPT")"
    _rc=$?
else
    _out="$(python3 "$SCRIPT")"
    _rc=$?
fi

# Claude treats an interpreter error as non-blocking. Convert missing or
# crashed scanners to a block rather than approving an uninspected command.
case "$_rc" in
    0|2)
        if [ -n "$_out" ]; then
            printf '%s\n' "$_out"
            exit "$_rc"
        fi
        ;;
esac
echo '[repo-forensics] Pre-scan failed or returned no verdict; refusing this command.' >&2
printf '%s\n' '{"decision":"block","reason":"repo-forensics pre-scan failed or returned no verdict. Repair the scanner before retrying."}'
exit 2
