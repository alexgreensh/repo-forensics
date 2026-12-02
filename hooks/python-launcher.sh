#!/usr/bin/env bash
# Locate a usable Python 3 interpreter and exec it with the given arguments.
# Hook environments may have a stripped PATH, especially under Codex and
# GUI-launched agent apps. Keep this launcher dependency-free and conservative.

set -eu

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

# Last-resort home discovery for interpreter lookup in stripped environments
# (e.g. NixOS where no FHS python exists). Kept in _RF_DISCOVERY_HOME and never
# exported as HOME so scan-data home stays independent of interpreter discovery.
_RF_DISCOVERY_HOME=""
if [ "$_RF_RELATIVE_HOME" != "1" ]; then
    _RF_DISCOVERY_HOME="${HOME:-}"
    if [ -z "$_RF_DISCOVERY_HOME" ] && [ -r /etc/passwd ]; then
        while IFS=: read -r _rf_u _rf_p _rf_uid _rf_gid _rf_gecos _rf_home _rf_shell; do
            if [ "$_rf_uid" = "$EUID" ]; then
                _RF_DISCOVERY_HOME="$_rf_home"
                break
            fi
        done < /etc/passwd
        unset _rf_u _rf_p _rf_uid _rf_gid _rf_gecos _rf_home _rf_shell
    fi
fi

# Trusted interpreter locations. Hook environments (Codex, GUI-launched agent
# apps) may present an untrusted or stripped PATH, so only interpreters under
# these prefixes are accepted. Covers FHS (Linux/macOS/Homebrew), NixOS
# system profiles (root-owned, /usr/bin-equivalent trust), and per-user
# Nix/XDG profile dirs — the user-owned entries carry the same trust level as
# /opt/homebrew/bin and the Windows AppData prefixes below. NixOS has no
# /usr/bin or /bin, so without these the launcher finds nothing there.
_SAFE_PREFIXES=(
    "/usr/bin"
    "/usr/local/bin"
    "/opt/homebrew/bin"
    "/opt/homebrew/opt"
    "/run/current-system/sw/bin"
    "/run/wrappers/bin"
    "/nix/var/nix/profiles/default/bin"
)
if [ -n "$_RF_DISCOVERY_HOME" ]; then
    _SAFE_PREFIXES+=(
        "$_RF_DISCOVERY_HOME/.nix-profile/bin"
        "$_RF_DISCOVERY_HOME/.local/bin"
        "$_RF_DISCOVERY_HOME/.local/state/nix/profile/bin"
    )
fi
_rf_profile_user="${USER:-}"
if [ -z "$_rf_profile_user" ] && [ -n "$_RF_DISCOVERY_HOME" ]; then
    _rf_profile_user="${_RF_DISCOVERY_HOME##*/}"
fi
if [ -n "$_rf_profile_user" ]; then
    _SAFE_PREFIXES+=("/etc/profiles/per-user/$_rf_profile_user/bin")
fi
unset _rf_profile_user

_is_safe_prefix() {
    local binpath="$1" prefix
    for prefix in "${_SAFE_PREFIXES[@]}"; do
        case "$binpath" in
            "$prefix"/*) return 0 ;;
        esac
    done
    case "$binpath" in
        /[a-zA-Z]/Program\ Files/Python[23]*) return 0 ;;
        /[a-zA-Z]/Program\ Files\ \(x86\)/Python[23]*) return 0 ;;
        /[a-zA-Z]/Python3[0-9]*) return 0 ;;
        /[a-zA-Z]/Users/*/AppData/Local/Programs/Python/*) return 0 ;;
        /[a-zA-Z]/Users/*/AppData/Local/Microsoft/WindowsApps/*) return 0 ;;
    esac
    return 1
}

find_interpreter() {
    local name="$1"
    local IFS=:
    local dir binpath ext
    local _rf_noglob=0
    case $- in *f*) _rf_noglob=1 ;; esac
    set -f
    for dir in ${PATH:-}; do
        case "$dir" in
            /*) ;;
            *) continue ;;
        esac
        for ext in "" ".exe"; do
            binpath="${dir}/${name}${ext}"
            [ -x "$binpath" ] || continue
            [ -s "$binpath" ] || continue
            _is_safe_prefix "$binpath" || continue
            _rf_is_safe_runtime_candidate "$binpath" || continue
            case "$binpath" in
                */WindowsApps/*|*/windowsapps/*)
                    if command -v timeout >/dev/null 2>&1; then
                        timeout 2s "$binpath" --version >/dev/null 2>&1 || continue
                    else
                        "$binpath" --version >/dev/null 2>&1 || continue
                    fi
                    ;;
            esac
            [ "$_rf_noglob" = "0" ] && set +f
            printf "%s\n" "$binpath"
            return 0
        done
    done
    [ "$_rf_noglob" = "0" ] && set +f
    return 1
}

# Run "<binpath> --version" with a hard ~2s time bound and echo its combined
# output. A hung or hostile binary must never block the hook — and therefore
# every Bash command — forever. Portable pure-bash watchdog (no dependency on
# coreutils `timeout`, absent on stock macOS):
#   * output goes to a temp file, never the caller's capturing pipe, so an
#     orphaned grandchild can't hold that pipe open past the deadline;
#   * the deadline uses SIGKILL, which bash cannot defer while it waits on a
#     foreground child (SIGTERM to a shell wrapper would be deferred until its
#     child exits — the exact way an interpreter could stall the probe).
_bounded_version() {
    local binpath="$1" tmpf rc
    tmpf=$(mktemp 2>/dev/null) || tmpf="${TMPDIR:-/tmp}/rf-probe.$$"
    "$binpath" --version >"$tmpf" 2>&1 &
    local cmd_pid=$!
    # Arm the watchdog only when `sleep` actually resolves. On stripped-PATH,
    # non-FHS systems (NixOS has no /usr/bin) sleep may be missing, and a
    # missing sleep turns the watchdog subshell into an immediate SIGKILL of
    # the candidate — every probe then "fails" and no interpreter is found.
    if command -v sleep >/dev/null 2>&1; then
        ( sleep 2; kill -KILL "$cmd_pid" 2>/dev/null ) </dev/null >/dev/null 2>&1 &
        local killer_pid=$!
        wait "$cmd_pid" 2>/dev/null
        rc=$?
        kill -KILL "$killer_pid" 2>/dev/null
        wait "$killer_pid" 2>/dev/null
    else
        # No watchdog available: run unbounded (residual hang risk, same as
        # the documented fallback in run_forensics.sh's _rf_bounded).
        wait "$cmd_pid" 2>/dev/null
        rc=$?
    fi
    printf '%s' "$(<"$tmpf")"
    rm -f "$tmpf" 2>/dev/null
    return "$rc"
}

# Probe a candidate interpreter conservatively before trusting it: it must be a
# non-empty executable file that answers to --version AND identifies itself as
# Python 3. Exit-zero alone is not enough — the bundled-runtime fallback below
# searches user-writable dirs outside the _is_safe_prefix whitelist, so we
# require the version banner to match before ever exec'ing it as the interpreter.
# (This is a best-effort identity gate, not a boundary against a determined
# planter, but it keeps an accidental or generic exit-0 binary from standing in
# for the Python that runs the scan.)
_probe_interpreter() {
    local binpath="$1" ver=""
    [ -n "$binpath" ] || return 1
    [ -f "$binpath" ] || return 1
    [ -x "$binpath" ] || return 1
    [ -s "$binpath" ] || return 1
    ver=$(_bounded_version "$binpath") || return 1
    case "$ver" in
        *"Python 3"*) return 0 ;;
    esac
    return 1
}

# Locate the Python that Codex Desktop (and similar GUI agents) bundle inside
# their runtime cache. These interpreters are not on PATH and sit under the
# user's own cache directory, e.g. under Git Bash on Windows:
#   /c/Users/<user>/.cache/codex-runtimes/<runtime>/dependencies/python/python.exe
# We derive the search roots from HOME / XDG_CACHE_HOME rather than hardcoding
# any one user's path, and probe each candidate before exec. CODEX_RUNTIME_PYTHON
# is an explicit user override (setting it is the opt-in); it still must pass the
# same Python-3 probe.
_rf_is_abs_path() {
    case "${OSTYPE:-}" in
        msys*|cygwin*|win*)
            case "${1:-}" in
                /*|[A-Za-z]:[\\/]*) return 0 ;;
                *) return 1 ;;
            esac
            ;;
        *)
            case "${1:-}" in
                /*) return 0 ;;
                *) return 1 ;;
            esac
            ;;
    esac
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

_rf_path_inside() {
    local _cand="$1" _root="$2"
    [ -n "$_root" ] || return 1
    [ "$_root" = "/" ] && return 1
    case "$_cand" in
        "$_root"|"$_root"/*) return 0 ;;
        *) return 1 ;;
    esac
}

_rf_is_safe_runtime_candidate() {
    local _cand="$1"
    _rf_is_abs_path "$_cand" || return 1
    local _cwd_phys="" _cand_phys="" _target="" _target_phys=""
    _cwd_phys=$(pwd -P 2>/dev/null || printf '%s' "${PWD:-}")
    if [ -e "$_cand" ] || [ -L "$_cand" ]; then
        _cand_phys=$(_rf_resolve_file_phys "$_cand") || return 1
    else
        local _cand_dir="${_cand%/*}"
        [ -n "$_cand_dir" ] || _cand_dir="/"
        _cand_phys=$(cd -P -- "$_cand_dir" 2>/dev/null && pwd -P) || _cand_phys="$_cand_dir"
    fi
    _target="${REPO_FORENSICS_SCAN_TARGET:-}"
    if [ -n "$_target" ]; then
        _target_phys=$(_rf_resolve_file_phys "$_target" 2>/dev/null) || _target_phys="$_target"
        _rf_path_inside "$_cand_phys" "$_target_phys" && return 1
        _rf_path_inside "$_cand" "$_target_phys" && return 1
    fi
    if [ -n "$_cwd_phys" ] && ! _is_safe_prefix "$_cand_phys"; then
        _rf_path_inside "$_cand_phys" "$_cwd_phys" && return 1
        _rf_path_inside "$_cand" "$_cwd_phys" && return 1
    fi
    return 0
}

find_codex_runtime_python() {
    if [ -n "${CODEX_RUNTIME_PYTHON:-}" ] \
        && _rf_is_safe_runtime_candidate "${CODEX_RUNTIME_PYTHON}" \
        && _probe_interpreter "${CODEX_RUNTIME_PYTHON}"; then
        printf '%s\n' "${CODEX_RUNTIME_PYTHON}"
        return 0
    fi
    # Use an array, not a space-joined string: cache roots legitimately contain
    # spaces on Windows (e.g. C:\Users\First Last), and word-splitting a joined
    # string would shatter those paths and silently find nothing.
    local -a roots=()
    local base
    for base in "${XDG_CACHE_HOME:-}" "${_RF_DISCOVERY_HOME:+${_RF_DISCOVERY_HOME}/.cache}" "${LOCALAPPDATA:-}"; do
        [ -n "$base" ] || continue
        _rf_is_safe_runtime_candidate "$base" || continue
        roots+=("${base}/codex-runtimes")
    done
    local root candidate
    for root in ${roots[@]+"${roots[@]}"}; do
        [ -d "$root" ] || continue
        for candidate in \
            "$root"/*/dependencies/python/python.exe \
            "$root"/*/dependencies/python/python3.exe \
            "$root"/*/dependencies/python/python \
            "$root"/*/dependencies/python/python3 \
            "$root"/*/dependencies/python/bin/python3 \
            "$root"/*/dependencies/python/bin/python; do
            _rf_is_safe_runtime_candidate "$candidate" || continue
            _probe_interpreter "$candidate" || continue
            printf '%s\n' "$candidate"
            return 0
        done
    done
    return 1
}

if py3=$(find_interpreter "python3"); then
    exec "$py3" "$@"
fi

if py=$(find_interpreter "python"); then
    exec "$py" "$@"
fi

if pyl=$(find_interpreter "py"); then
    exec "$pyl" -3 "$@"
fi

_direct_candidates=(/opt/homebrew/bin/python3 /usr/local/bin/python3 /usr/bin/python3 /run/current-system/sw/bin/python3 /nix/var/nix/profiles/default/bin/python3)
if [ -n "$_RF_DISCOVERY_HOME" ]; then
    _direct_candidates+=("$_RF_DISCOVERY_HOME/.nix-profile/bin/python3" "$_RF_DISCOVERY_HOME/.local/bin/python3")
fi
for direct in ${_direct_candidates[@]+"${_direct_candidates[@]}"}; do
    if [ -x "$direct" ] && [ -s "$direct" ] && _rf_is_safe_runtime_candidate "$direct"; then
        exec "$direct" "$@"
    fi
done
unset _direct_candidates

# Last resort: agent-bundled runtime pythons (Codex Desktop et al.) that never
# appear on PATH. Prefer real system interpreters above; only fall back here.
if codexpy=$(find_codex_runtime_python); then
    exec "$codexpy" "$@"
fi

echo "repo-forensics: no usable Python 3 interpreter found" >&2
echo "  tried: python3, python, py -3, FHS/Nix direct paths, codex runtime" >&2
exit 127
