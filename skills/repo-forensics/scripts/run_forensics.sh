#!/usr/bin/env bash

# Repo Forensics Suite Runner v2
# Created by Alex Greenshpun
# Usage: ./run_forensics.sh <repo_path> [--skill-scan] [--format text|json|summary]

set -euo pipefail

# --- repo-forensics: python-env-sanitize begin ---
unset PYTHONPATH PYTHONSTARTUP PYTHONUSERBASE PYTHONPLATLIBDIR PYTHONPYCACHEPREFIX PYTHONEXECUTABLE PYTHON_HISTORY PYTHONBREAKPOINT PYTHONINSPECT PYTHONHOME
_RF_RELATIVE_HOME=0
case "${OSTYPE:-}" in
    msys*|cygwin*|win*)
        case "${HOME:-}" in
            ""|/*|[A-Za-z]:[\\/]*) ;;
            *) _RF_RELATIVE_HOME=1; unset HOME ;;
        esac
        ;;
    *)
        case "${HOME:-}" in
            ""|/*) ;;
            *) _RF_RELATIVE_HOME=1; unset HOME ;;
        esac
        ;;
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

# Resolve the scan target physically in pure shell before any external tool
# lookup (mktemp, timeout, python3, realpath) so an absolute PATH entry inside
# the target or its descendants can never execute during startup.
_rf_resolve_phys() {
    local _raw="$1" _dir _base _pdir
    [ -n "$_raw" ] || return 1
    if [ -d "$_raw" ]; then
        (cd -P -- "$_raw" 2>/dev/null && pwd -P)
        return $?
    fi
    if [ -e "$_raw" ]; then
        _dir="${_raw%/*}"
        _base="${_raw##*/}"
        [ "$_dir" = "$_raw" ] && _dir="."
        [ -n "$_dir" ] || _dir="/"
        _pdir=$(cd -P -- "$_dir" 2>/dev/null && pwd -P) || return 1
        printf '%s/%s\n' "${_pdir%/}" "$_base"
        return 0
    fi
    return 1
}

_rf_filter_path_excluding_target() {
    local _target="$1" _out="" _p _p_phys _had_ifs=0 _old_ifs=""
    [ -n "$_target" ] || return 0
    [ "$_target" = "/" ] && return 0
    if [ "${IFS+x}" = "x" ]; then
        _had_ifs=1
        _old_ifs="$IFS"
    fi
    set -f
    IFS=:
    for _p in ${PATH:-}; do
        case "$_p" in
            /*) ;;
            *) continue ;;
        esac
        case "$_p" in
            "$_target"|"$_target"/*) continue ;;
        esac
        if [ -d "$_p" ]; then
            _p_phys=$(cd -P -- "$_p" 2>/dev/null && pwd -P) || _p_phys="$_p"
            case "$_p_phys" in
                "$_target"|"$_target"/*) continue ;;
            esac
        fi
        _out="${_out:+$_out:}$_p"
    done
    set +f
    if [ "$_had_ifs" = "1" ]; then
        IFS="$_old_ifs"
    else
        unset IFS
    fi
    PATH="${_out:-/usr/bin:/bin}"
    export PATH
}

_rf_resolve_file_phys() {
    local _p="$1" _dir="" _base="" _link="" _depth=0 _rl=""
    [ -n "$_p" ] || return 1
    if [ -x /usr/bin/readlink ]; then
        _rl=/usr/bin/readlink
    elif [ -x /bin/readlink ]; then
        _rl=/bin/readlink
    else
        _rl="readlink"
    fi
    while [ "$_depth" -lt 40 ]; do
        if [ -d "$_p" ] && [ ! -L "$_p" ]; then
            cd -P -- "$_p" 2>/dev/null && pwd -P && return 0
            return 1
        fi
        _dir="${_p%/*}"
        _base="${_p##*/}"
        if [ "$_dir" = "$_p" ]; then
            _dir="."
        elif [ -z "$_dir" ]; then
            _dir="/"
        fi
        _dir=$(cd -P -- "$_dir" 2>/dev/null && pwd -P) || return 1
        _p="${_dir%/}/${_base}"
        if [ -L "$_p" ]; then
            _link=$("$_rl" "$_p" 2>/dev/null) || return 1
            case "$_link" in
                /*) _p="$_link" ;;
                *) _p="${_dir%/}/${_link}" ;;
            esac
            _depth=$((_depth + 1))
            continue
        fi
        printf '%s\n' "$_p"
        return 0
    done
    return 1
}

_rf_resolve_safe_cmd() {
    local _name="$1" _dir="" _cand="" _phys="" _had_ifs=0 _old_ifs=""
    if [ "${IFS+x}" = "x" ]; then
        _had_ifs=1
        _old_ifs="$IFS"
    fi
    set -f
    IFS=:
    for _dir in ${PATH:-}; do
        case "$_dir" in
            /*) ;;
            *) continue ;;
        esac
        _cand="${_dir%/}/${_name}"
        if [ ! -f "$_cand" ] || [ ! -x "$_cand" ]; then
            continue
        fi
        if [ -n "${_RF_TARGET_PHYS:-}" ] && [ "$_RF_TARGET_PHYS" != "/" ]; then
            _phys=$(_rf_resolve_file_phys "$_cand") || continue
            case "$_phys" in
                "$_RF_TARGET_PHYS"|"$_RF_TARGET_PHYS"/*) continue ;;
            esac
        fi
        set +f
        if [ "$_had_ifs" = "1" ]; then
            IFS="$_old_ifs"
        else
            unset IFS
        fi
        printf '%s\n' "$_cand"
        return 0
    done
    set +f
    if [ "$_had_ifs" = "1" ]; then
        IFS="$_old_ifs"
    else
        unset IFS
    fi
    return 1
}

_RF_TARGET_RAW=""
if [ "${1:-}" = "--inventory" ]; then
    _rf_i=2
    while [ "$_rf_i" -le "$#" ]; do
        eval "_rf_arg=\${$_rf_i}"
        if [ "$_rf_arg" = "--target" ]; then
            _rf_next=$((_rf_i + 1))
            if [ "$_rf_next" -le "$#" ]; then
                eval "_RF_TARGET_RAW=\${$_rf_next}"
            fi
            break
        fi
        case "$_rf_arg" in
            --target=*) _RF_TARGET_RAW="${_rf_arg#--target=}"; break ;;
        esac
        _rf_i=$((_rf_i + 1))
    done
    unset _rf_i _rf_next _rf_arg
elif [ -n "${1:-}" ]; then
    _RF_TARGET_RAW="$1"
fi
_RF_TARGET_PHYS=""
if [ -n "$_RF_TARGET_RAW" ]; then
    _RF_TARGET_PHYS=$(_rf_resolve_phys "$_RF_TARGET_RAW" || true)
    _rf_filter_path_excluding_target "$_RF_TARGET_PHYS"
_RF_DATE_CMD=$(_rf_resolve_safe_cmd date 2>/dev/null || printf '/bin/date')
fi

# Append trusted system roots as a floor for stripped/non-FHS environments.
PATH="${PATH:+$PATH:}/usr/bin:/bin:/usr/local/bin:/opt/homebrew/bin:/run/current-system/sw/bin:/nix/var/nix/profiles/default/bin"
_RF_PRIVATE_HOME=""
if [ "$_RF_RELATIVE_HOME" = "1" ]; then
    echo "[repo-forensics] Relative HOME ignored; using private temp folder for cache." >&2
    _RF_PRIVATE_HOME="$(mktemp -d 2>/dev/null)" && [ -n "$_RF_PRIVATE_HOME" ] || { echo "[repo-forensics] cannot create temp folder" >&2; exit 99; }
    mkdir -p "$_RF_PRIVATE_HOME/cache"
    export HOME="$_RF_PRIVATE_HOME"
    export XDG_CACHE_HOME="$_RF_PRIVATE_HOME/cache"
    trap 'rm -rf "$_RF_PRIVATE_HOME"' EXIT
fi
if [ -n "${HOME:-}" ]; then
    PATH="$PATH:$HOME/.nix-profile/bin"
fi
_rf_profile_user="${USER:-}"
if [ -z "$_rf_profile_user" ] && [ -n "${HOME:-}" ]; then
    _rf_profile_user="${HOME##*/}"
fi
if [ -n "$_rf_profile_user" ]; then
    PATH="$PATH:/etc/profiles/per-user/$_rf_profile_user/bin"
fi
unset _rf_profile_user
PATH="${PATH#:}"
export PATH
_rf_filter_path_excluding_target "$_RF_TARGET_PHYS"
_RF_DATE_CMD=$(_rf_resolve_safe_cmd date 2>/dev/null || printf '/bin/date')

# Focused (--skill-scan) scanner set, as "name:script" pairs. The printed
# scanner counts in usage and in the run banner are generated from this list,
# so the number can never drift from what actually launches.
FOCUSED_SCANNERS=(
    "skill_threats:scan_skill_threats.py"
    "secrets:scan_secrets.py"
    "dataflow:scan_dataflow.py"
    "sast:scan_sast.py"
    "lifecycle:scan_lifecycle.py"
    "mcp_security:scan_mcp_security.py"
    "runtime_dynamism:scan_runtime_dynamism.py"
    "manifest_drift:scan_manifest_drift.py"
    "agent_skills:scan_agent_skills.py"
    "devcontainer:scan_devcontainer.py"
    "oversize:scan_oversize.py"
    "bytecode:scan_bytecode.py"
    "archive:scan_archive.py"
    "splitstream:scan_splitstream.py"
    "git_forensics:scan_git_forensics.py"
    "provenance:scan_provenance.py"
    "dead_anchors:scan_dead_anchors.py"
    "yara:scan_yara.py"
    "git_config:scan_git_config.py"
)

# Full-audit (default mode) scanner set, same "name:script" shape and the
# same reason: the printed count is generated from what actually launches.
# integrity gets --watch appended when --watch is set.
FULL_SCANNERS=(
    "entropy:scan_entropy.py"
    "binary:scan_binary.py"
    "yara:scan_yara.py"
    "git_forensics:scan_git_forensics.py"
    "dependencies:scan_dependencies.py"
    "runtime_floors:scan_runtime_floors.py"
    "secrets:scan_secrets.py"
    "sast:scan_sast.py"
    "infra:scan_infra.py"
    "lifecycle:scan_lifecycle.py"
    "skill_threats:scan_skill_threats.py"
    "dataflow:scan_dataflow.py"
    "mcp_security:scan_mcp_security.py"
    "ast_analysis:scan_ast.py"
    "runtime_dynamism:scan_runtime_dynamism.py"
    "manifest_drift:scan_manifest_drift.py"
    "agent_skills:scan_agent_skills.py"
    "integrity:scan_integrity.py"
    "dast:scan_dast.py"
    "post_incident:scan_post_incident.py"
    "devcontainer:scan_devcontainer.py"
    "entrypoint:scan_entrypoint.py"
    "oversize:scan_oversize.py"
    "bytecode:scan_bytecode.py"
    "archive:scan_archive.py"
    "splitstream:scan_splitstream.py"
    "provenance:scan_provenance.py"
    "dead_anchors:scan_dead_anchors.py"
    "git_config:scan_git_config.py"
)

if [ -z "${1:-}" ]; then
    echo "Usage: $0 <repo_path> [options]"
    echo ""
    echo "Modes:"
    echo "  (default)              Full audit - all ${#FULL_SCANNERS[@]} scanners"
    echo "  --skill-scan           Focused on AI skill threats (${#FOCUSED_SCANNERS[@]} scanners, faster)"
    echo "  --inventory            Enumerate installed AI-agent stacks (zero-LLM, JSON output)"
    echo ""
    echo "Options:"
    echo "  --format text          Human-readable with severity colors (default)"
    echo "  --format json          Machine-readable JSON"
    echo "  --format summary       Counts only (for CI/CD)"
    echo "  --format sarif         SARIF 2.1.0 (GitHub code-scanning compatible)"
    echo "  --update-iocs          Pull latest IOC database before scanning"
    echo "  --update-vulns         Refresh CISA KEV catalog before scanning (CVE enrichment)"
    echo "  --no-vulns             Skip OSV + KEV vulnerability enrichment"
    echo "  --offline              No network fetches (use cached KEV/OSV data only)"
    echo "                         (refreshes are opt-in: a run without --update-iocs/--update-vulns does not refresh)"
    echo "  --watch                Enable file integrity baseline tracking"
    echo "  --history              Store a local content-addressed attestation"
    echo "  --package-list=FILE    Load user-supplied IOC list (absolute path, see docs)"
    echo "  --include-shadows      Include shadow surfaces in inventory (backups, caches)"
    echo "  --max-jobs=N           Max parallel scanners (default: clamp(ncpu, 4, 8), env: REPO_FORENSICS_MAX_JOBS)"
    exit 1
fi

# Resolve one working Python 3 interpreter for the whole run. Executing each
# candidate is intentional: Windows can expose zero-byte/App Execution Alias
# stubs named python or python3 that exist on PATH but are not interpreters.
#
# The probe requires the candidate to emit a unique sentinel ("PY3OK") via
# actual Python 3.8+ code. Exit status alone is insufficient: a zero-byte stub
# is treated by bash as an empty shell script (exit 0), and a non-Python binary
# can exit 0 without ever evaluating the -c argument. Only a real Python 3.8+
# interpreter can print the sentinel, so impostors are rejected.
#
# A 5-second timeout prevents a hanging candidate from blocking the CLI
# indefinitely. The timeout wrapper is selected in priority order:
#   1. timeout   (Linux, coreutils)
#   2. gtimeout  (macOS with Homebrew coreutils)
#   3. a Perl process-group supervisor (macOS ships /usr/bin/perl; the full Git
#      for Windows installer bundles perl, though minimal distributions such as
#      MinGit deliberately omit it)
# Only if NONE of these are available does the probe run unbounded — a residual
# risk on minimal environments (e.g. MinGit, which ships neither perl nor
# coreutils), where a hanging Store-alias stub could block the probe. Adding a
# bash-only timeout tier is tracked as follow-up.
#
# This resolver intentionally differs from hooks/python-launcher.sh, which runs
# in a stripped/untrusted GUI hook PATH (Codex, GUI-launched agent apps) and so
# uses a safe-prefix allowlist, size checks, WindowsApps timeouts, and
# direct-path fallbacks. This resolver instead relies on a bounded sentinel
# probe. Note run_forensics.sh is ALSO reachable from that hook PATH — session
# hook deep scans (session_scan.py) spawn it via subprocess without a sanitized
# env. The probe searches the caller's PATH plus the trusted system-root floor
# added at the top of this script (appended, so caller priority wins); the
# bounded sentinel + timeout remains the safety boundary here. Do not collapse
# the two resolvers without accounting for that environment.
_rf_perl_timeout() {
    # Perl process-group supervisor: fork child into its own process group,
    # alarm on timeout and forward TERM/INT/HUP -> brief grace -> KILL to -$p.
    # Uses exec so backgrounded callers get perl's PID directly.
    local _secs="$1"
    shift
    exec "${_RF_PERL_CMD:-perl}" -e '
use POSIX qw(setpgid);
my $s=shift; my $p=fork;
if(!defined $p){die"fork:$!"}
if($p==0){setpgid(0,0)||die"setpgid:$!";exec @ARGV or die"exec:$!"}
my $stop=sub{my $rc=shift; $SIG{TERM}=$SIG{INT}=$SIG{HUP}="IGNORE"; kill 15,-$p; select undef,undef,undef,0.3; kill 9,-$p; waitpid($p,0); exit $rc};
$SIG{ALRM}=sub{$stop->(124)};
$SIG{TERM}=sub{$stop->(143)};
$SIG{INT}=sub{$stop->(130)};
$SIG{HUP}=sub{$stop->(129)};
alarm $s;
waitpid($p,0);
alarm 0;
exit($?&127?128+($?&127):$?>>8)
' "$_secs" "$@"
}
_rf_bash_timeout() {
    local _secs="$1"
    shift
    local _cmd_pid="" _killer_pid="" _rc=0 _timed_out=0 _flag=""
    _flag=$(mktemp "${TMPDIR:-/tmp}/rf-to.XXXXXX" 2>/dev/null || true)
    [ -n "$_flag" ] && rm -f "$_flag" 2>/dev/null || true
    _rf_bt_abort() {
        trap - TERM INT HUP
        if [ -n "$_killer_pid" ]; then
            kill -TERM "$_killer_pid" 2>/dev/null || true
            wait "$_killer_pid" 2>/dev/null || true
        fi
        if [ -n "$_cmd_pid" ] && kill -0 "$_cmd_pid" 2>/dev/null; then
            kill -TERM "$_cmd_pid" 2>/dev/null || true
            sleep 0.2 2>/dev/null || true
            if kill -0 "$_cmd_pid" 2>/dev/null; then
                kill -KILL "$_cmd_pid" 2>/dev/null || true
            fi
        fi
        [ -n "$_flag" ] && rm -f "$_flag" 2>/dev/null || true
        exit 143
    }
    trap _rf_bt_abort TERM INT HUP
    "$@" &
    _cmd_pid=$!
    if command -v sleep >/dev/null 2>&1; then
        (
            _spid=""
            _wd_stop() {
                [ -n "${_spid:-$!}" ] && kill -KILL "${_spid:-$!}" 2>/dev/null || true
                wait 2>/dev/null || true
                exit 0
            }
            trap _wd_stop TERM
            sleep "$_secs" 2>/dev/null &
            _spid=$!
            wait "$_spid" 2>/dev/null || exit 0
            if kill -0 "$_cmd_pid" 2>/dev/null; then
                [ -n "$_flag" ] && : > "$_flag" 2>/dev/null || true
                kill -TERM "$_cmd_pid" 2>/dev/null || true
                sleep 1 2>/dev/null || true
                if kill -0 "$_cmd_pid" 2>/dev/null; then
                    kill -KILL "$_cmd_pid" 2>/dev/null || true
                fi
            fi
        ) </dev/null >/dev/null 2>&1 &
        _killer_pid=$!
    fi
    wait "$_cmd_pid" 2>/dev/null || _rc=$?
    trap - TERM INT HUP
    if [ -n "$_killer_pid" ]; then
        kill -TERM "$_killer_pid" 2>/dev/null || true
        wait "$_killer_pid" 2>/dev/null || true
    fi
    if [ -n "$_flag" ] && [ -f "$_flag" ]; then
        _timed_out=1
        rm -f "$_flag" 2>/dev/null || true
    fi
    if [ "$_timed_out" -eq 1 ] && { [ "$_rc" -eq 143 ] || [ "$_rc" -eq 137 ]; }; then
        return 124
    fi
    return "$_rc"
}
_rf_bounded() {
    # Run "$@" with a 5-second alarm. Uses timeout/gtimeout/perl/bash watchdog.
    # Returns the candidate's exit status (124 if timed out).
    if [ -n "$_RF_TIMEOUT_CMD" ]; then
        "$_RF_TIMEOUT_CMD" 5 "$@"
    elif [ -n "$_RF_PERL_CMD" ]; then
        ( _rf_perl_timeout 5 "$@" )
    else
        ( _rf_bash_timeout 5 "$@" )
    fi
}
_RF_TIMEOUT_CMD=""
_RF_TIMEOUT_KILL=""
if _rf_t=$(_rf_resolve_safe_cmd timeout); then
    _RF_TIMEOUT_CMD="$_rf_t"
elif _rf_t=$(_rf_resolve_safe_cmd gtimeout); then
    _RF_TIMEOUT_CMD="$_rf_t"
fi
unset _rf_t
if [ -n "$_RF_TIMEOUT_CMD" ] && "$_RF_TIMEOUT_CMD" -k 1 1 true >/dev/null 2>&1; then
    _RF_TIMEOUT_KILL="-k"
fi
_RF_USE_PERL=""
_RF_PERL_CMD=""
if [ -z "$_RF_TIMEOUT_CMD" ]; then
    if _rf_p=$(_rf_resolve_safe_cmd perl); then
        _RF_PERL_CMD="$_rf_p"
        _RF_USE_PERL=1
    fi
    unset _rf_p
fi
_PY_PROBE='import sys; print("PY3OK") if sys.version_info >= (3, 8) else print("NO")'
_py_check() {
    # $1 = candidate command (resolved safe executable path)
    local out
    out=$(_rf_bounded "$1" -I -c "$_PY_PROBE" 2>/dev/null) || return 1
    [ "$out" = "PY3OK" ]
}
PYTHON=()
for candidate in python3 python; do
    if _rf_py=$(_rf_resolve_safe_cmd "$candidate") && _py_check "$_rf_py"; then
        PYTHON=("$_rf_py")
        break
    fi
done
unset _rf_py
if [ ${#PYTHON[@]} -eq 0 ]; then
    if _rf_py=$(_rf_resolve_safe_cmd py); then
        if _rf_bounded "$_rf_py" -3 -I -c "$_PY_PROBE" 2>/dev/null | grep -q '^PY3OK$'; then
            PYTHON=("$_rf_py" -3)
        fi
    fi
    unset _rf_py
fi
if [ ${#PYTHON[@]} -eq 0 ]; then
    echo "[repo-forensics] ERROR: Python 3.8+ not found (tried python3, python, py -3)" >&2
    exit 127
fi

# Check for --inventory before consuming positional arg
if [ "$1" = "--inventory" ]; then
    shift
    INVENTORY_ARGS=()
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --target) [[ $# -ge 2 ]] || { echo "Error: --target requires a value" >&2; exit 1; }; INVENTORY_ARGS+=("--target" "$2"); shift 2 ;;
            --include-shadows) INVENTORY_ARGS+=("--include-shadows"); shift ;;
            --list-ecosystems) INVENTORY_ARGS+=("--list-ecosystems"); shift ;;
            *) echo "Unknown inventory arg: $1"; exit 1 ;;
        esac
    done
    SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
    FORENSIFY_DIR="$(cd "$SCRIPT_DIR/../../forensify/scripts" 2>/dev/null && pwd)" || {
        echo "Error: forensify scripts not found at $SCRIPT_DIR/../../forensify/scripts" >&2
        exit 1
    }
    exec "${PYTHON[@]}" "$FORENSIFY_DIR/build_inventory.py" "${INVENTORY_ARGS[@]}"
fi

# Resolve script directory and any relative path env vars before leaving cwd.
_rf_self="${BASH_SOURCE[0]}"
_rf_self_dir="${_rf_self%/*}"
[ "$_rf_self_dir" = "$_rf_self" ] && _rf_self_dir="."
SKILL_DIR="$(cd -P -- "$_rf_self_dir" && pwd -P)"
unset _rf_self _rf_self_dir
for _rf_env_var in TMPDIR XDG_CACHE_HOME XDG_CONFIG_HOME; do
    eval "_rf_env_val=\${$_rf_env_var:-}"
    case "$_rf_env_val" in
        ""|/*) ;;
        *)
            if [ -e "$_rf_env_val" ]; then
                _rf_env_abs=$(_rf_resolve_phys "$_rf_env_val" || true)
                [ -n "$_rf_env_abs" ] && eval "export $_rf_env_var=\"\$_rf_env_abs\""
            else
                eval "export $_rf_env_var=\"\$PWD/\$_rf_env_val\""
            fi
            ;;
    esac
done
unset _rf_env_var _rf_env_val _rf_env_abs

REPO_PATH="${_RF_TARGET_PHYS:-$(realpath "$1")}"
cd /
shift

# Parse remaining args
SKILL_SCAN=false
FORMAT="text"
UPDATE_IOCS=false
UPDATE_VULNS=false
NO_VULNS=false
OFFLINE=false
WATCH_MODE=false
VERIFY_INSTALL=false
HISTORY=false
PACKAGE_LIST_FILE=""
while [[ $# -gt 0 ]]; do
    case "$1" in
        --skill-scan) SKILL_SCAN=true; shift ;;
        --format) [[ $# -ge 2 ]] || { echo "Error: --format requires a value"; exit 1; }; FORMAT="$2"; shift 2 ;;
        --update-iocs) UPDATE_IOCS=true; shift ;;
        --update-vulns) UPDATE_VULNS=true; shift ;;
        --no-vulns) NO_VULNS=true; shift ;;
        --offline) OFFLINE=true; shift ;;
        --watch) WATCH_MODE=true; shift ;;
        --verify-install) VERIFY_INSTALL=true; shift ;;
        --history) HISTORY=true; shift ;;
        --package-list=*) PACKAGE_LIST_FILE="${1#*=}"; shift ;;
        --package-list)
            [[ $# -ge 2 ]] || { echo "Error: --package-list requires a FILE argument"; exit 1; }
            PACKAGE_LIST_FILE="$2"; shift 2 ;;
        --max-jobs=*) MAX_JOBS="${1#*=}"; shift ;;
        --max-jobs)
            [[ $# -ge 2 ]] || { echo "Error: --max-jobs requires a number"; exit 1; }
            MAX_JOBS="$2"; shift 2 ;;
        *update*)
            echo "Unknown arg: $1"
            echo "Refreshes are opt-in (--update-iocs, --update-vulns); a default run does not fetch them. Use --offline to block all network fetches."
            exit 1 ;;
        *) echo "Unknown arg: $1"; exit 1 ;;
    esac
done

# Machine-readable formats suppress the human banner/progress/echo lines.
# json and sarif both suppress; text and summary print. Behavior for
# text|json|summary is provably identical to the prior `!= json` guards.
MACHINE_FORMAT=false
{ [ "$FORMAT" = "json" ] || [ "$FORMAT" = "sarif" ]; } && MACHINE_FORMAT=true

# Validate --package-list is an absolute path BEFORE passing to Python
if [ -n "$PACKAGE_LIST_FILE" ]; then
    case "$PACKAGE_LIST_FILE" in
        /*) : ;;  # absolute, OK
        *) echo "Error: --package-list must be an absolute path, got: $PACKAGE_LIST_FILE"; exit 1 ;;
    esac
    if [ ! -f "$PACKAGE_LIST_FILE" ]; then
        echo "Error: --package-list file not found: $PACKAGE_LIST_FILE"; exit 1
    fi
fi

# Stop orphaned scanners from previous runs: only processes whose parent is
# gone (PPID 1), that run THIS install's own scan_*.py, and that have outlived
# SCANNER_TIMEOUT. A scan running in another session still has a live parent
# and is left alone. Thanks to @ryanduguid for reporting the broad sweep.
# shellcheck disable=SC2009  # pgrep can't provide etime; we need ps output for age filtering
_stale_pids=$(ps ax -o pid=,ppid=,etime=,command= 2>/dev/null | awk -v dir="$SKILL_DIR/scan_" '
    $2 == 1 && index($0, dir) > 0 && $0 ~ /\.py/ {
        split($3, t, "[-:]"); n = length(t)
        secs = t[n]+0 + (t[n-1]+0)*60
        if (n >= 3) secs += (t[n-2]+0)*3600
        if (n >= 4) secs += (t[n-3]+0)*86400
        if (secs > 150) print $1
    }' || true)
if [ -n "$_stale_pids" ]; then
    echo "[repo-forensics] Stopping orphaned scanner processes from a previous run: $(echo $_stale_pids)" >&2
    echo "$_stale_pids" | xargs kill 2>/dev/null || true
fi

# Handle --verify-install (standalone, exits after)
if $VERIFY_INSTALL; then
    "${PYTHON[@]}" "$SKILL_DIR/verify_install.py" --verify
    exit $?
fi

# Handle --update-iocs before scanning
if $UPDATE_IOCS; then
    echo "[*] Updating IOC database..."
    "${PYTHON[@]}" "$SKILL_DIR/ioc_manager.py" --update || echo "[!] IOC update failed, scanning with cached data" >&2
fi

# Handle --update-vulns (CISA KEV) before scanning
if $UPDATE_VULNS && ! $OFFLINE; then
    echo "[*] Updating CISA KEV catalog..."
    "${PYTHON[@]}" "$SKILL_DIR/vuln_feed.py" --update || true
fi
TMPDIR=$(mktemp -d 2>/dev/null) && [ -n "$TMPDIR" ] || { echo "[repo-forensics] cannot create temp folder" >&2; exit 99; }
_RF_JOB_PIDS=()
_RF_CLEANUP_SIGNAL=""
_rf_prune_finished_jobs() {
    local -a _still=()
    local _p
    for _p in ${_RF_JOB_PIDS[@]+"${_RF_JOB_PIDS[@]}"}; do
        if kill -0 "$_p" 2>/dev/null; then
            _still+=("$_p")
        else
            wait "$_p" 2>/dev/null || true
        fi
    done
    _RF_JOB_PIDS=(${_still[@]+"${_still[@]}"})
}
# shellcheck disable=SC2329  # invoked indirectly via trap
cleanup() {
    local _saved=$?
    trap - EXIT INT TERM HUP
    set +e
    local _p _i=0 _stopped=0 _errf _sname
    local -a _live_pids=() _still_live=()
    _rf_prune_finished_jobs
    if [ ${#_RF_JOB_PIDS[@]} -gt 0 ]; then
        # Only signal workers that are still unreaped and alive (still ours).
        for _p in "${_RF_JOB_PIDS[@]}"; do
            if kill -0 "$_p" 2>/dev/null; then
                _live_pids+=("$_p")
            fi
        done
        _stopped=${#_live_pids[@]}
        if [ "$_stopped" -gt 0 ]; then
            kill -TERM "${_live_pids[@]}" 2>/dev/null
            while [ "$_i" -lt 16 ]; do
                _still_live=()
                for _p in "${_live_pids[@]}"; do
                    if kill -0 "$_p" 2>/dev/null; then
                        _still_live+=("$_p")
                    fi
                done
                [ ${#_still_live[@]} -eq 0 ] && break
                sleep 0.05 2>/dev/null || sleep 1
                _i=$((_i + 1))
            done
            _still_live=()
            for _p in "${_live_pids[@]}"; do
                if kill -0 "$_p" 2>/dev/null; then
                    _still_live+=("$_p")
                fi
            done
            if [ ${#_still_live[@]} -gt 0 ]; then
                kill -KILL "${_still_live[@]}" 2>/dev/null
            fi
        fi
        for _p in "${_RF_JOB_PIDS[@]}"; do
            wait "$_p" 2>/dev/null
        done
        _RF_JOB_PIDS=()
    fi
    if [ -n "$_RF_CLEANUP_SIGNAL" ]; then
        echo "[repo-forensics] Scan interrupted by SIG${_RF_CLEANUP_SIGNAL}; stopped ${_stopped} active scanner(s)." >&2
        for _errf in "$TMPDIR"/*.err; do
            [ -s "$_errf" ] || continue
            _sname="${_errf##*/}"
            _sname="${_sname%.err}"
            echo "[repo-forensics] Error log for ${_sname}:" >&2
            cat "$_errf" >&2
        done
    fi
    exec 3>&- 2>/dev/null
    rm -rf "$TMPDIR" ${_RF_PRIVATE_HOME:+"$_RF_PRIVATE_HOME"}
    case "$_RF_CLEANUP_SIGNAL" in
        HUP) exit 129 ;;
        INT) exit 130 ;;
        TERM) exit 143 ;;
    esac
    exit "$_saved"
}
# shellcheck disable=SC2329  # invoked indirectly via trap
_rf_on_signal() {
    _RF_CLEANUP_SIGNAL="$1"
    cleanup
}
trap cleanup EXIT
trap '_rf_on_signal INT' INT
trap '_rf_on_signal TERM' TERM
trap '_rf_on_signal HUP' HUP

if ! $MACHINE_FORMAT; then
    echo "=========================================="
    echo "  REPO FORENSICS v2"
    echo "  Target: $REPO_PATH"
    echo "  Mode: $(if $SKILL_SCAN; then echo 'Skill Scan (focused)'; else echo 'Full Audit'; fi)"
    echo "  Format: $FORMAT"
    echo "  Date: $("$_RF_DATE_CMD")"
    echo "=========================================="
fi

SCANNER_TIMEOUT=120

# Concurrency limiter: cap parallel scanners to avoid CPU storms
# Priority: --max-jobs flag > REPO_FORENSICS_MAX_JOBS env > auto-detect
MAX_JOBS=${MAX_JOBS:-${REPO_FORENSICS_MAX_JOBS:-0}}
if [ -n "$MAX_JOBS" ] && ! [[ "$MAX_JOBS" =~ ^[0-9]+$ ]]; then
    echo "Error: --max-jobs must be a positive integer, got: $MAX_JOBS" >&2
    exit 1
fi
if [ "$MAX_JOBS" -le 0 ] 2>/dev/null; then
    MAX_JOBS=$(sysctl -n hw.ncpu 2>/dev/null || nproc 2>/dev/null || echo 4)
    [ "$MAX_JOBS" -gt 8 ] && MAX_JOBS=8
    [ "$MAX_JOBS" -lt 4 ] && MAX_JOBS=4
fi
[ "$MAX_JOBS" -gt 20 ] && MAX_JOBS=20

# FIFO semaphore: N tokens pre-fill the pipe. The parent acquires a token
# BEFORE forking each worker so queued scanners never exist as pre-forked
# subshells that could launch work after the runner dies (even with delayed reaping).
SEMAPHORE_FIFO="$TMPDIR/.job_semaphore"
mkfifo -m 600 "$SEMAPHORE_FIFO"
exec 3<>"$SEMAPHORE_FIFO"
for ((i=0; i<MAX_JOBS; i++)); do echo >&3; done

_rf_launch_scanner() {
    read -r -u 3
    _rf_prune_finished_jobs
    (
        trap 'echo >&3 2>/dev/null || true' EXIT
        run_scanner "$@"
    ) &
    _RF_JOB_PIDS+=($!)
}

_rf_wait_all_jobs() {
    local _p
    while [ ${#_RF_JOB_PIDS[@]} -gt 0 ]; do
        _p="${_RF_JOB_PIDS[0]}"
        wait "$_p" 2>/dev/null || true
        _RF_JOB_PIDS=("${_RF_JOB_PIDS[@]:1}")
    done
}

# Reuse the timeout probe from interpreter resolution above.
TIMEOUT_CMD="$_RF_TIMEOUT_CMD"
TIMEOUT_KILL_OPT="$_RF_TIMEOUT_KILL"

# TTY autodetect for per-scanner progress lines
PROGRESS=false
if [ -t 2 ] && ! $MACHINE_FORMAT; then
    PROGRESS=true
fi

# Staleness detection for Path B (git-clone) users
STALENESS_DAYS=30
if [ -d "$SKILL_DIR/.git" ] || [ -f "$SKILL_DIR/../../.git" ] || [ -f "$SKILL_DIR/../../../.git" ]; then
    LAST_COMMIT_DATE=$(git -C "$SKILL_DIR" log -1 --format=%ct 2>/dev/null || echo "0")
    NOW=$("$_RF_DATE_CMD" +%s)
    if [ "$LAST_COMMIT_DATE" -gt 0 ]; then
        AGE_DAYS=$(( (NOW - LAST_COMMIT_DATE) / 86400 ))
        if [ "$AGE_DAYS" -ge "$STALENESS_DAYS" ]; then
            echo "[repo-forensics] Install is ${AGE_DAYS} days old. Run 'git pull' for latest IOCs and detection rules." >&2
        fi
    fi
fi

# shellcheck disable=SC2329  # invoked indirectly via throttled_run
run_scanner() {
    local name="$1"
    local script="$2"
    local extra_args="${3:-}"
    local output_file="$TMPDIR/$name.out"
    local exit_file="$TMPDIR/$name.exit"
    local error_file="$TMPDIR/$name.err"
    local start_time
    start_time=$("$_RF_DATE_CMD" +%s)

    local internal_format="json"

    local -a scanner_args=()
    [ -n "$extra_args" ] && scanner_args+=("$extra_args")

    if [ "$name" = "dependencies" ]; then
        [ -n "$PACKAGE_LIST_FILE" ] && scanner_args+=("--package-list=$PACKAGE_LIST_FILE")
        $NO_VULNS && scanner_args+=("--no-vulns")
        $OFFLINE && scanner_args+=("--offline")
    fi

    # dead_anchors is network-touching; honor the global --offline flag so a
    # sandboxed/offline full scan degrades every anchor to couldn't-check.
    if [ "$name" = "dead_anchors" ]; then
        $OFFLINE && scanner_args+=("--offline")
    fi

    # provenance shells out to npm audit signatures / gh attestation verify,
    # which contact their registries; --offline skips them.
    if [ "$name" = "provenance" ]; then
        $OFFLINE && scanner_args+=("--offline")
    fi

    if [ "$name" = "skill_threats" ]; then
        scanner_args+=("--full-audit")
    fi

    local _child_pid=""
    _rf_stop_scanner_child() {
        trap - TERM INT HUP
        echo "[repo-forensics] Scanner '$name' interrupted; stopping child process." >&2
        if [ -n "$_child_pid" ] && kill -0 "$_child_pid" 2>/dev/null; then
            kill -TERM -"$_child_pid" 2>/dev/null || true
            kill -TERM "$_child_pid" 2>/dev/null || true
            local _w=0
            while [ "$_w" -lt 10 ] && kill -0 "$_child_pid" 2>/dev/null; do
                sleep 0.05 2>/dev/null || sleep 1
                _w=$((_w + 1))
            done
            if kill -0 "$_child_pid" 2>/dev/null; then
                kill -KILL -"$_child_pid" 2>/dev/null || true
                kill -KILL "$_child_pid" 2>/dev/null || true
            fi
            wait "$_child_pid" 2>/dev/null || true
        fi
        exit 143
    }
    trap _rf_stop_scanner_child TERM INT HUP

    if [ -n "$TIMEOUT_CMD" ]; then
        "$TIMEOUT_CMD" ${TIMEOUT_KILL_OPT:+-k 2} "$SCANNER_TIMEOUT" "${PYTHON[@]}" "$SKILL_DIR/$script" "$REPO_PATH" --format "$internal_format" ${scanner_args[@]+"${scanner_args[@]}"} 3>&- > "$output_file" 2>> "$error_file" &
    elif [ -n "$_RF_USE_PERL" ]; then
        _rf_perl_timeout "$SCANNER_TIMEOUT" "${PYTHON[@]}" "$SKILL_DIR/$script" "$REPO_PATH" --format "$internal_format" ${scanner_args[@]+"${scanner_args[@]}"} 3>&- > "$output_file" 2>> "$error_file" &
    else
        _rf_bash_timeout "$SCANNER_TIMEOUT" "${PYTHON[@]}" "$SKILL_DIR/$script" "$REPO_PATH" \
            --format "$internal_format" ${scanner_args[@]+"${scanner_args[@]}"} \
            3>&- > "$output_file" 2>> "$error_file" &
    fi
    _child_pid=$!
    local exit_code=0
    wait "$_child_pid" || exit_code=$?
    _child_pid=""
    trap - TERM INT HUP
    echo "$exit_code" > "$exit_file"

    # Per-scanner progress line (TTY only, silent in CI/piped output)
    if $PROGRESS; then
        local elapsed=$(( $("$_RF_DATE_CMD" +%s) - start_time ))
        local findings=0
        local count_rc=0
        if [ -f "$output_file" ] && [ -s "$output_file" ]; then
            findings=$("${PYTHON[@]}" "$SKILL_DIR/_count_findings.py" "$output_file" 2>/dev/null) || count_rc=$?
        fi
        if [ "$exit_code" -eq 0 ] && [ "$count_rc" -eq 0 ]; then
            echo "[OK] $name: $findings findings (${elapsed}s)" >&2
        elif [ "$exit_code" -eq 0 ]; then
            echo "[!!] $name: unparseable JSON (${elapsed}s)" >&2
        else
            echo "[!!] $name: exit $exit_code (${elapsed}s)" >&2
        fi
    fi
}

if $SKILL_SCAN; then
    # Focused mode: the scanners most relevant to vetting skills
    if ! $MACHINE_FORMAT; then
        echo ""
        echo "[*] Running focused skill scan (${#FOCUSED_SCANNERS[@]} scanners)..."
    fi

    for _focused_spec in "${FOCUSED_SCANNERS[@]}"; do
        _rf_launch_scanner "${_focused_spec%%:*}" "${_focused_spec##*:}"
    done
    unset _focused_spec
    _rf_wait_all_jobs

else
    # Full audit: all scanners in parallel
    if ! $MACHINE_FORMAT; then
        echo ""
        echo "[*] Running all ${#FULL_SCANNERS[@]} scanners in parallel..."
    fi
    for _full_spec in "${FULL_SCANNERS[@]}"; do
        if [ "${_full_spec%%:*}" = "integrity" ] && $WATCH_MODE; then
            _rf_launch_scanner "integrity" "${_full_spec##*:}" "--watch"
        else
            _rf_launch_scanner "${_full_spec%%:*}" "${_full_spec##*:}"
        fi
    done
    unset _full_spec
    _rf_wait_all_jobs
fi

# Scanners ran in JSON format internally so the correlation engine can see
# every scanner's findings together (security review A5 fix, 2026-04-05).
# aggregate_json.py runs forensics_core.correlate() on the merged findings
# and emits either JSON (for --format json) or text (for --format text /
# --format summary) output. This is the single aggregation path.

EXIT_CODE_FILE="$TMPDIR/aggregate.exit"
echo "99" > "$EXIT_CODE_FILE"

if $HISTORY; then
    export REPO_FORENSICS_HISTORY=1
fi

if [ "$FORMAT" = "json" ]; then
    if ! "${PYTHON[@]}" "$SKILL_DIR/aggregate_json.py" "$TMPDIR" "$REPO_PATH" "$SKILL_SCAN" "$EXIT_CODE_FILE"; then
        :
    fi
elif [ "$FORMAT" = "sarif" ]; then
    if ! "${PYTHON[@]}" "$SKILL_DIR/aggregate_json.py" --sarif "$TMPDIR" "$REPO_PATH" "$SKILL_SCAN" "$EXIT_CODE_FILE"; then
        :
    fi
else
    # text and summary modes both use text output from the aggregator
    if ! "${PYTHON[@]}" "$SKILL_DIR/aggregate_json.py" --text "$TMPDIR" "$REPO_PATH" "$SKILL_SCAN" "$EXIT_CODE_FILE"; then
        :
    fi
fi

_rc=$(cat "$EXIT_CODE_FILE" 2>/dev/null || echo "99")
case "$_rc" in
    0|1|2) exit "$_rc" ;;
    *) exit 99 ;;
esac
