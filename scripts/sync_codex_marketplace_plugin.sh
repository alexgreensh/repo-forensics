#!/usr/bin/env bash
# Mirror the root repo-forensics plugin into the nested Codex marketplace shape.
#
# Codex marketplace sources discover plugins under ./plugins/<name> with their
# own .codex-plugin/plugin.json. A root-level .codex-plugin is useful for direct
# plugin-cache installs, but it is not enough for `codex plugin marketplace add`.
# Keep root content canonical and regenerate this mirror before release.

set -euo pipefail

if [ -z "${BASH_VERSION:-}" ]; then
    echo "ERROR: run with bash, not sh." >&2
    exit 2
fi

SCRIPT_PATH="${BASH_SOURCE[0]}"
SCRIPT_DIRNAME="$(dirname "$SCRIPT_PATH")"
SCRIPT_DIR="$(cd "$SCRIPT_DIRNAME" && pwd -P)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd -P)"

# Clear inherited git environment so an enclosing repo or caller env cannot redirect git.
unset GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE GIT_OBJECT_DIRECTORY GIT_ALTERNATE_OBJECT_DIRECTORIES GIT_COMMON_DIR

# Refuse bare repos, gitless exports, and enclosing repos BEFORE touching the filesystem.
is_bare="$(git -C "${REPO_ROOT}" rev-parse --is-bare-repository 2>/dev/null || true)"
is_work_tree="$(git -C "${REPO_ROOT}" rev-parse --is-inside-work-tree 2>/dev/null || true)"
git_top="$(git -C "${REPO_ROOT}" rev-parse --show-toplevel 2>/dev/null || true)"
if [ "$is_bare" != "false" ] || [ "$is_work_tree" != "true" ] || [ -z "$git_top" ]; then
    echo "ERROR: REPO_ROOT is not a non-bare git work tree: ${REPO_ROOT}" >&2
    exit 3
fi
git_top_real="$(cd "$git_top" && pwd -P)"
if [ "$git_top_real" != "${REPO_ROOT}" ]; then
    echo "ERROR: git toplevel (${git_top_real}) does not match REPO_ROOT (${REPO_ROOT})" >&2
    exit 3
fi

PLUGINS_DIR="${REPO_ROOT}/plugins"
NESTED="${PLUGINS_DIR}/repo-forensics"

# Refuse if plugins/ or the mirror path is a symlink or resolves outside REPO_ROOT.
if [ -L "${PLUGINS_DIR}" ]; then
    echo "ERROR: ${PLUGINS_DIR} must not be a symlink" >&2
    exit 3
fi
if [ -e "${PLUGINS_DIR}" ]; then
    if [ ! -d "${PLUGINS_DIR}" ]; then
        echo "ERROR: ${PLUGINS_DIR} exists and is not a directory" >&2
        exit 3
    fi
    plugins_real="$(cd "${PLUGINS_DIR}" && pwd -P)"
    if [ "${plugins_real}" != "${REPO_ROOT}/plugins" ]; then
        echo "ERROR: ${PLUGINS_DIR} resolves outside REPO_ROOT (${plugins_real})" >&2
        exit 3
    fi
fi
if [ -L "${NESTED}" ]; then
    echo "ERROR: ${NESTED} must not be a symlink" >&2
    exit 3
fi
if [ -e "${NESTED}" ]; then
    if [ ! -d "${NESTED}" ]; then
        echo "ERROR: ${NESTED} exists and is not a directory" >&2
        exit 3
    fi
    nested_real="$(cd "${NESTED}" && pwd -P)"
    if [ "${nested_real}" != "${REPO_ROOT}/plugins/repo-forensics" ]; then
        echo "ERROR: ${NESTED} resolves outside REPO_ROOT (${nested_real})" >&2
        exit 3
    fi
fi

STAGE=""
LIST_FILE=""
cleanup_stage() {
    if [ -n "${STAGE}" ] && [ -e "${STAGE}" ] && [ ! -L "${STAGE}" ]; then
        rm -rf "${STAGE}" 2>/dev/null || true
    fi
    if [ -n "${LIST_FILE}" ] && [ -f "${LIST_FILE}" ]; then
        rm -f "${LIST_FILE}" 2>/dev/null || true
    fi
}
trap cleanup_stage EXIT

# Enumerate git index entries BEFORE creating plugins/ or any staging directory,
# and check the exit status explicitly.
LIST_FILE="$(mktemp "${TMPDIR:-/tmp}/rf-sync-list.XXXXXX")"
if ! git -C "${REPO_ROOT}" ls-files -s -z -- \
    skills hooks .codex-plugin .claude-plugin .cursor-plugin .kimi-plugin > "${LIST_FILE}"; then
    echo "ERROR: git ls-files failed for ${REPO_ROOT}" >&2
    exit 3
fi
if [ ! -s "${LIST_FILE}" ]; then
    echo "ERROR: git ls-files returned no tracked plugin files for ${REPO_ROOT}" >&2
    exit 3
fi

STAGE="${PLUGINS_DIR}/.repo-forensics.stage.$$"
if [ -L "${STAGE}" ]; then
    echo "ERROR: staging path ${STAGE} must not be a symlink" >&2
    exit 3
fi
rm -rf "${STAGE}"
mkdir -p "${STAGE}"

# Stage directly from regular git blobs (modes 100644/100755) via git cat-file.
# Never follow working-tree paths or directories, so linked parent dirs, untracked
# files, tests/, caches, and symlinks cannot feed the package.
TAB="$(printf '\t')"
while IFS= read -r -d '' entry; do
    meta="${entry%%${TAB}*}"
    rel="${entry#*${TAB}}"
    IFS=' ' read -r mode oid stage_num <<EOF
$meta
EOF
    case "$mode" in
        100644|100755) ;;
        *) continue ;;
    esac
    if [ "$stage_num" != "0" ]; then
        continue
    fi
    case "$rel" in
        skills/*/tests/*|*/__pycache__/*|*/.pytest_cache/*|*/.ruff_cache/*|*/.DS_Store|.DS_Store|*.pyc|*.pyo)
            continue
            ;;
    esac
    dst="${STAGE}/${rel}"
    mkdir -p "$(dirname "$dst")"
    git -C "${REPO_ROOT}" cat-file blob "$oid" > "$dst"
    if [ "$mode" = "100755" ]; then
        chmod 755 "$dst"
    else
        chmod 644 "$dst"
    fi
done < "${LIST_FILE}"

# Rewrite the STAGED catalog in place so an untracked or linked working-tree
# catalog can never enter the package.
STAGED_MARKETPLACE="${STAGE}/.claude-plugin/marketplace.json"
if [ ! -f "${STAGED_MARKETPLACE}" ] || [ -L "${STAGED_MARKETPLACE}" ]; then
    echo "ERROR: staged .claude-plugin/marketplace.json missing" >&2
    exit 4
fi
sed 's#"source": "\./plugins/repo-forensics"#"source": "./"#' \
    "${STAGED_MARKETPLACE}" > "${STAGED_MARKETPLACE}.tmp"
mv "${STAGED_MARKETPLACE}.tmp" "${STAGED_MARKETPLACE}"

# Marketplace packages must contain zero symlinks (keep root compatibility link in source only).
if [ -n "$(find "${STAGE}" -type l -print -quit)" ]; then
    echo "ERROR: staged plugin package contains symlinks" >&2
    exit 4
fi

[ -f "${STAGE}/.codex-plugin/plugin.json" ] || { echo "ERROR: nested Codex manifest missing" >&2; exit 4; }
[ -f "${STAGE}/.claude-plugin/plugin.json" ] || { echo "ERROR: nested Claude manifest missing" >&2; exit 4; }
[ -f "${STAGE}/.cursor-plugin/plugin.json" ] || { echo "ERROR: nested Cursor manifest missing" >&2; exit 4; }
[ -f "${STAGE}/.kimi-plugin/plugin.json" ] || { echo "ERROR: nested Kimi manifest missing" >&2; exit 4; }
for _cursor_hook in run_pre_scan.sh run_auto_scan.sh run_session_scan.sh; do
    [ -f "${STAGE}/hooks/cursor/${_cursor_hook}" ] || { echo "ERROR: nested hooks/cursor/${_cursor_hook} missing" >&2; exit 4; }
done
[ -f "${STAGE}/hooks/hooks.json" ] || { echo "ERROR: nested hooks.json missing" >&2; exit 4; }
[ -f "${STAGE}/hooks/first-run-nudge.sh" ] || { echo "ERROR: nested first-run-nudge.sh missing" >&2; exit 4; }
[ -f "${STAGE}/skills/repo-forensics/SKILL.md" ] || { echo "ERROR: nested repo-forensics SKILL.md missing" >&2; exit 4; }
[ -f "${STAGE}/skills/repo-forensics/scripts/run_forensics.sh" ] || { echo "ERROR: nested repo-forensics runner missing" >&2; exit 4; }
[ -f "${STAGE}/skills/forensify/SKILL.md" ] || { echo "ERROR: nested forensify skill missing" >&2; exit 4; }

rm -rf "${NESTED}"
mv "${STAGE}" "${NESTED}"
STAGE=""

echo "Synced Codex marketplace plugin -> plugins/repo-forensics"
echo "  skills:      $(find "${NESTED}/skills" -maxdepth 1 -mindepth 1 -type d | wc -l | tr -d ' ') dirs"
echo "  hooks:       present"
echo "  plugin.json: $(grep -o '"version"[[:space:]]*:[[:space:]]*"[^"]*"' "${NESTED}/.codex-plugin/plugin.json" | head -1)"
