#!/usr/bin/env bash
# repo-forensics - SessionStart First-Run Auto-Update Nudge
#
# Marketplace installs can go stale. This hook prints a one-time platform-aware
# message telling users how to keep repo-forensics current so they get new IOCs,
# detection rules, and critical security patches.
#
# For a security scanner specifically, stale installs are especially dangerous:
# users running repo-forensics against known supply chain attacks need the IOC
# list that was current at the time of the attack, not six weeks ago.
#
# Conditions (all must be true for the nudge to fire):
#   - running from a plugin cache (marketplace install, not a dev checkout)
#   - flag file absent (one-shot per user)
#   - REPO_FORENSICS_NUDGE environment variable not set to 0 (kill switch)
#
# Copyright (C) 2026 Alex Greenshpun
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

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

if [ "$_RF_RELATIVE_HOME" = "1" ] || [ -z "${HOME:-}" ]; then
    echo "[repo-forensics] Skipping first-run nudge: HOME is unset, empty, or relative." >&2
    exit 0
fi

SCRIPT_DIR="$(dirname "$0")"
PLUGIN_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

CODEX_ROOT="${CODEX_HOME:-${HOME}/.codex}"

# If the user explicitly set CODEX_HOME, validate it exists before proceeding.
# When unset we fall back to the default guess ($HOME/.codex), which may simply
# not exist yet on Claude-only machines — that is normal and should not abort.
if [ -n "${CODEX_HOME:-}" ] && [ ! -d "$CODEX_ROOT" ]; then
  echo "Warning: CODEX_ROOT not found: $CODEX_ROOT" >&2
  exit 0
fi

if [ -d "$CODEX_ROOT" ]; then
    CODEX_ROOT="$(cd "$CODEX_ROOT" && pwd)"
fi
CLAUDE_ROOT="${HOME}/.claude"
if [ -d "$CLAUDE_ROOT" ]; then
    CLAUDE_ROOT="$(cd "$CLAUDE_ROOT" && pwd)"
fi
CURSOR_ROOT="${CURSOR_HOME:-${HOME}/.cursor}"
if [ -d "$CURSOR_ROOT" ]; then
    CURSOR_ROOT="$(cd "$CURSOR_ROOT" && pwd)"
fi
KIMI_ROOT="${KIMI_CODE_HOME:-${HOME}/.kimi-code}"
if [ -d "$KIMI_ROOT" ]; then
    KIMI_ROOT="$(cd "$KIMI_ROOT" && pwd)"
fi

PLATFORM="generic"
STATE_ROOT="${HOME}/.repo-forensics"
if [[ "$PLUGIN_ROOT" == "$CODEX_ROOT/"* || "$PLUGIN_ROOT" == *"/.codex/"* ]]; then
    PLATFORM="codex"
    STATE_ROOT="${CODEX_ROOT}/repo-forensics"
elif [[ "$PLUGIN_ROOT" == "$CLAUDE_ROOT/"* || "$PLUGIN_ROOT" == *"/.claude/"* ]]; then
    PLATFORM="claude"
    STATE_ROOT="${CLAUDE_ROOT}/repo-forensics"
elif [[ "$PLUGIN_ROOT" == "$CURSOR_ROOT/"* || "$PLUGIN_ROOT" == *"/.cursor/"* ]]; then
    PLATFORM="cursor"
    STATE_ROOT="${CURSOR_ROOT}/repo-forensics"
elif [[ "$PLUGIN_ROOT" == "$KIMI_ROOT/"* || "$PLUGIN_ROOT" == *"/.kimi-code/"* ]]; then
    PLATFORM="kimi"
    STATE_ROOT="${KIMI_ROOT}/repo-forensics"
fi
NUDGE_FLAG="${STATE_ROOT}/.marketplace-nudge-shown"

# Kill switch
if [ "${REPO_FORENSICS_NUDGE:-1}" = "0" ]; then
    exit 0
fi

# Only fire for marketplace/cache installs. Dev-symlink or script-install users
# have their own update paths and do not need this hint. Kimi Code installs
# land in plugins/managed rather than plugins/cache.
if [[ "$PLUGIN_ROOT" != *"/plugins/cache/"* && "$PLUGIN_ROOT" != *"/plugins/managed/"* ]]; then
    exit 0
fi

# One-shot: if we've already shown the nudge, stay silent.
if [ -f "$NUDGE_FLAG" ]; then
    exit 0
fi

if [ "$PLATFORM" = "claude" ]; then
    cat <<'NUDGE'

  [repo-forensics] First-run tip: enable auto-update for this marketplace
  so you get new IOCs, detection rules, and critical security patches
  automatically. For a security scanner, stale installs are especially
  dangerous. In Claude Code:

      /plugin  ->  Marketplaces  ->  select your repo-forensics marketplace
               ->  Enable auto-update

  Third-party marketplaces ship with auto-update off by default in Claude
  Code. This is not our choice. Opt out of this hint permanently with
  REPO_FORENSICS_NUDGE=0. This message will not show again.

NUDGE
elif [ "$PLATFORM" = "codex" ]; then
    cat <<'NUDGE'

  [repo-forensics] First-run tip: keep your Codex marketplace snapshot fresh
  so you get new IOCs, detection rules, and critical security patches.

      codex plugin marketplace upgrade

  If repo-forensics was already installed from that marketplace, reinstall it
  after refreshing the snapshot. Opt out of this hint permanently with
  REPO_FORENSICS_NUDGE=0. This message will not show again.

NUDGE
elif [ "$PLATFORM" = "cursor" ]; then
    VERIFY_SCRIPT="${PLUGIN_ROOT}/skills/repo-forensics/scripts/verify_install.py"
    QUOTED_VERIFY_SCRIPT="$(printf '%q' "$VERIFY_SCRIPT")"
    cat <<NUDGE

  [repo-forensics] First-run tip: keep this install fresh so you get new IOCs,
  detection rules, and critical security patches. beforeShellExecution blocks
  known-malicious installs before they run, and it can only block what its
  IOC database knows about.

      python3 ${QUOTED_VERIFY_SCRIPT} --verify

  re-checks this plugin install's integrity. Opt out of this hint permanently
  with REPO_FORENSICS_NUDGE=0. This message will not show again.

NUDGE
elif [ "$PLATFORM" = "kimi" ]; then
    cat <<'NUDGE'

  [repo-forensics] First-run tip: keep this plugin fresh so you get new
  IOCs, detection rules, and critical security patches. For a security
  scanner, stale installs are especially dangerous. In Kimi Code:

      /plugins  ->  Installed  ->  repo-forensics  ->  Enter (install update)

  Kimi Code does not auto-update plugins installed from GitHub; reinstall
  when a new version is available. Opt out of this hint permanently with
  REPO_FORENSICS_NUDGE=0. This message will not show again.

NUDGE
else
    cat <<'NUDGE'

  [repo-forensics] First-run tip: keep your plugin source fresh so you get
  new IOCs, detection rules, and critical security patches. Update or
  reinstall repo-forensics from your agent's plugin marketplace when a new
  version is available. Opt out of this hint permanently with
  REPO_FORENSICS_NUDGE=0. This message will not show again.

NUDGE
fi

mkdir -p "$(dirname "$NUDGE_FLAG")" 2>/dev/null
touch "$NUDGE_FLAG" 2>/dev/null
exit 0
