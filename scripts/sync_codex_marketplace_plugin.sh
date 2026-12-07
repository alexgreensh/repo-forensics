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
SCRIPT_DIR="$(cd "$SCRIPT_DIRNAME" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

for marker in ".codex-plugin/plugin.json" ".claude-plugin/plugin.json" ".cursor-plugin/plugin.json" ".kimi-plugin/plugin.json" "skills/repo-forensics/SKILL.md" "skills/forensify/SKILL.md" "hooks/hooks.json"; do
    if [ ! -e "${REPO_ROOT}/${marker}" ]; then
        echo "ERROR: REPO_ROOT looks wrong (missing ${marker}): ${REPO_ROOT}" >&2
        echo "Refusing to run destructive sync." >&2
        exit 3
    fi
done

NESTED="${REPO_ROOT}/plugins/repo-forensics"
STAGE="${REPO_ROOT}/plugins/.repo-forensics.stage.$$"

cleanup_stage() { rm -rf "${STAGE}" 2>/dev/null || true; }
trap cleanup_stage EXIT

rm -rf "${STAGE}"
mkdir -p "${STAGE}"

if ! git -C "${REPO_ROOT}" rev-parse --is-inside-work-tree >/dev/null 2>&1; then
    echo "ERROR: REPO_ROOT is not a git work tree: ${REPO_ROOT}" >&2
    exit 3
fi

# Stage only git-tracked runtime files across all skills, hooks, and plugin manifests.
# Untracked/ignored files, tests/, caches, and symlinks must never enter the package.
while IFS= read -r -d '' rel; do
    case "$rel" in
        skills/*/tests/*|*/__pycache__/*|*/.pytest_cache/*|*/.ruff_cache/*|*/.DS_Store|.DS_Store|*.pyc|*.pyo)
            continue
            ;;
    esac
    src="${REPO_ROOT}/${rel}"
    if [ -L "$src" ] || [ ! -f "$src" ]; then
        continue
    fi
    dst="${STAGE}/${rel}"
    mkdir -p "$(dirname "$dst")"
    cp -p "$src" "$dst"
done < <(git -C "${REPO_ROOT}" ls-files -z -- \
    skills hooks .codex-plugin .claude-plugin .cursor-plugin .kimi-plugin)

# The root marketplace.json points at this mirror (source ./plugins/repo-forensics).
# Inside the mirror, the plugin root is the mirror itself, so the copy uses "./".
sed 's#"source": "\./plugins/repo-forensics"#"source": "./"#' \
    "${REPO_ROOT}/.claude-plugin/marketplace.json" > "${STAGE}/.claude-plugin/marketplace.json"

# Marketplace packages must contain zero symlinks (keep root compatibility link in source only).
if [ -n "$(find "${STAGE}" -type l -print -quit)" ]; then
    echo "ERROR: staged plugin package contains symlinks" >&2
    exit 4
fi

[ -f "${STAGE}/.codex-plugin/plugin.json" ] || { echo "ERROR: nested Codex manifest missing" >&2; exit 4; }
[ -f "${STAGE}/.cursor-plugin/plugin.json" ] || { echo "ERROR: nested Cursor manifest missing" >&2; exit 4; }
for _cursor_hook in run_pre_scan.sh run_auto_scan.sh run_session_scan.sh; do
    [ -f "${STAGE}/hooks/cursor/${_cursor_hook}" ] || { echo "ERROR: nested hooks/cursor/${_cursor_hook} missing" >&2; exit 4; }
done
[ -f "${STAGE}/hooks/hooks.json" ] || { echo "ERROR: nested hooks.json missing" >&2; exit 4; }
[ -f "${STAGE}/hooks/first-run-nudge.sh" ] || { echo "ERROR: nested first-run-nudge.sh missing" >&2; exit 4; }
[ -f "${STAGE}/skills/repo-forensics/scripts/run_forensics.sh" ] || { echo "ERROR: nested repo-forensics runner missing" >&2; exit 4; }
[ -f "${STAGE}/skills/forensify/SKILL.md" ] || { echo "ERROR: nested forensify skill missing" >&2; exit 4; }

rm -rf "${NESTED}"
mkdir -p "$(dirname "${NESTED}")"
mv "${STAGE}" "${NESTED}"

echo "Synced Codex marketplace plugin -> plugins/repo-forensics"
echo "  skills:      $(find "${NESTED}/skills" -maxdepth 1 -mindepth 1 -type d | wc -l | tr -d ' ') dirs"
echo "  hooks:       present"
echo "  plugin.json: $(grep -o '"version"[[:space:]]*:[[:space:]]*"[^"]*"' "${NESTED}/.codex-plugin/plugin.json" | head -1)"
