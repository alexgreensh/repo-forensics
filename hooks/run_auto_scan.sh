#!/usr/bin/env bash
# Wrapper for PostToolUse auto-scan that fails loud if the target script
# is missing instead of silently dying.
#
# Caught by torture-room security-sentinel Finding 6.
#
# Without this wrapper, if the canonical skills/repo-forensics/scripts/
# auto_scan.py path is missing for any reason — plugin install corruption,
# partial file restore after a tamper attempt, botched rename, tarball
# extraction failure, or a future layout refactor that breaks the hook
# path — the agent hook runner would silently swallow the "file not
# found" failure and the user would have zero indication that their
# security hook is no longer firing. For a security tool, silent failure
# IS the worst failure mode.
#
# This wrapper:
#   1. Checks that auto_scan.py exists at the expected canonical path
#   2. If missing: prints a clear warning and exits 0 so the hook chain is not broken for the
#      user's Bash command — graceful degradation over blocking every
#      command
#   3. If present: exec into python3 on auto_scan.py with argv forwarding
#      preserved (the hook receives stdin from the agent hook runner)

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

if [ "$_RF_RELATIVE_HOME" = "1" ]; then
    echo "[repo-forensics] Skipping auto-scan: HOME is relative; refusing to fall back to account home." >&2
    exit 0
fi

PLUGIN_ROOT="${CLAUDE_PLUGIN_ROOT:-${KIMI_PLUGIN_ROOT:-}}"
SCRIPT="$PLUGIN_ROOT/skills/repo-forensics/scripts/auto_scan.py"
LAUNCHER="$PLUGIN_ROOT/hooks/python-launcher.sh"

if [ ! -f "$SCRIPT" ]; then
    echo "[repo-forensics] WARNING: auto_scan.py not found at: $SCRIPT"
    echo "[repo-forensics] Plugin install may be corrupt, or the skill layout may have changed."
    echo "[repo-forensics] Auto-scan hook disabled for this command. Update or reinstall repo-forensics."
    # exit 0 so we don't break the user's Bash command chain. Hook is
    # PostToolUse — its failure should not retroactively fail the command.
    exit 0
fi

# Bound how often this scan may run (2.14.7). PreToolUse/PostToolUse fire on
# every Bash command and each scan fans out into eight scanners, which stacked
# into 16 concurrent trees and a load average of 175 before this guard existed.
# A MISSING guard file degrades to the old unbounded behaviour on purpose: for a
# security tool, silently not scanning is worse than scanning too often.
GUARD="${PLUGIN_ROOT}/hooks/scan_guard.sh"
if [ -f "$GUARD" ]; then
    # shellcheck source=/dev/null
    . "$GUARD"
    if ! rf_scan_guard auto 90; then
        exit 0
    fi
fi

if [ -f "$LAUNCHER" ]; then
    exec "${BASH:-$(command -v bash || echo /bin/bash)}" "$LAUNCHER" "$SCRIPT"
fi

exec python3 "$SCRIPT"
