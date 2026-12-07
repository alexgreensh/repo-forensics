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

CHECK_ONLY=0
while [ $# -gt 0 ]; do
    case "$1" in
        --check)
            CHECK_ONLY=1
            ;;
        -h|--help)
            echo "Usage: $0 [--check]"
            exit 0
            ;;
        *)
            echo "ERROR: unknown argument: $1" >&2
            exit 2
            ;;
    esac
    shift
done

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

if [ "${CHECK_ONLY}" -eq 1 ]; then
    if [ ! -d "${NESTED}" ]; then
        echo "ERROR: committed package mirror missing: ${NESTED}" >&2
        exit 1
    fi
    STAGE="$(mktemp -d "${TMPDIR:-/tmp}/rf-sync-check.XXXXXX")"
else
    STAGE="${PLUGINS_DIR}/.repo-forensics.stage.$$"
    if [ -L "${STAGE}" ]; then
        echo "ERROR: staging path ${STAGE} must not be a symlink" >&2
        exit 3
    fi
    rm -rf "${STAGE}"
    mkdir -p "${STAGE}"
fi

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

# Rewrite the STAGED catalog via parsed JSON (same transformation as verify_install.py)
# and assert every rewritten source destination exists inside the staged package.
STAGED_MARKETPLACE="${STAGE}/.claude-plugin/marketplace.json"
if [ ! -f "${STAGED_MARKETPLACE}" ] || [ -L "${STAGED_MARKETPLACE}" ]; then
    echo "ERROR: staged .claude-plugin/marketplace.json missing" >&2
    exit 4
fi
PYTHONDONTWRITEBYTECODE=1 "${PYTHON:-python3}" - "${STAGED_MARKETPLACE}" "${STAGE}" <<'PYEOF'
import json
import os
import posixpath
import sys

catalog_path, stage_root = sys.argv[1], sys.argv[2]
stage_real = os.path.realpath(stage_root)
with open(catalog_path, "rb") as fh:
    data = json.loads(fh.read().decode("utf-8"))

if not isinstance(data, dict) or not isinstance(data.get("plugins"), list) or not data["plugins"]:
    raise SystemExit("ERROR: marketplace.json must contain a non-empty 'plugins' list")

def has_symlink(base_dir, parts):
    cur = base_dir
    for part in parts:
        cur = os.path.join(cur, part)
        if os.path.islink(cur):
            return True
    return False

for plugin in data["plugins"]:
    if not isinstance(plugin, dict) or not isinstance(plugin.get("source"), str):
        raise SystemExit("ERROR: each plugin entry must have a string 'source' field")
    raw_src = plugin["source"]
    norm = posixpath.normpath(raw_src)
    if norm == "plugins/repo-forensics" or norm == ".":
        new_src = "./"
    elif norm.startswith("plugins/repo-forensics/"):
        new_src = "./" + norm[len("plugins/repo-forensics/"):]
    else:
        new_src = raw_src
    plugin["source"] = new_src

    if posixpath.isabs(new_src):
        raise SystemExit(f"ERROR: package catalog source must be relative: {new_src!r}")
    rel_norm = posixpath.normpath(new_src)
    if rel_norm == ".." or rel_norm.startswith("../"):
        raise SystemExit(f"ERROR: package catalog source escapes package root: {new_src!r}")
    parts = [] if rel_norm == "." else rel_norm.split("/")
    if parts and has_symlink(stage_root, parts):
        raise SystemExit(f"ERROR: package catalog source traverses symlink: {new_src!r}")
    dest = os.path.join(stage_root, *parts) if parts else stage_root
    dest_real = os.path.realpath(dest)
    if (dest_real != stage_real and not dest_real.startswith(stage_real + os.sep)) or not os.path.isdir(dest):
        raise SystemExit(f"ERROR: package catalog source destination missing inside package: {new_src!r}")

tmp_path = catalog_path + ".tmp"
with open(tmp_path, "wb") as fh:
    fh.write((json.dumps(data, indent=2, ensure_ascii=False) + "\n").encode("utf-8"))
os.replace(tmp_path, catalog_path)
PYEOF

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

if [ "${CHECK_ONLY}" -eq 1 ]; then
    PYTHONDONTWRITEBYTECODE=1 "${PYTHON:-python3}" - "${NESTED}" "${STAGE}" <<'PYEOF'
import os
import stat
import sys

committed_root, rebuilt_root = sys.argv[1], sys.argv[2]

def walk_tree(root):
    files = {}
    dirs = set()
    symlinks = []
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        rel_dir = os.path.relpath(dirpath, root).replace(os.sep, "/")
        if rel_dir != ".":
            dirs.add(rel_dir)
        for d in list(dirnames):
            full = os.path.join(dirpath, d)
            if os.path.islink(full):
                symlinks.append(os.path.relpath(full, root).replace(os.sep, "/"))
                dirnames.remove(d)
        for f in filenames:
            full = os.path.join(dirpath, f)
            rel = os.path.relpath(full, root).replace(os.sep, "/")
            if os.path.islink(full):
                symlinks.append(rel)
                continue
            st = os.lstat(full)
            with open(full, "rb") as fh:
                data = fh.read()
            files[rel] = (bool(st.st_mode & 0o111), data)
    return files, dirs, sorted(symlinks)

c_files, c_dirs, c_links = walk_tree(committed_root)
r_files, r_dirs, r_links = walk_tree(rebuilt_root)

diffs = []
for link in c_links:
    diffs.append(f"SYMLINK in committed mirror: {link}")
for link in r_links:
    diffs.append(f"SYMLINK in rebuilt package: {link}")
for missing in sorted(set(r_files) - set(c_files)):
    diffs.append(f"MISSING from committed mirror: {missing}")
for extra in sorted(set(c_files) - set(r_files)):
    diffs.append(f"EXTRA in committed mirror: {extra}")
for extra_dir in sorted(c_dirs - r_dirs):
    diffs.append(f"EXTRA DIR in committed mirror: {extra_dir}")
for rel in sorted(set(c_files) & set(r_files)):
    c_exec, c_bytes = c_files[rel]
    r_exec, r_bytes = r_files[rel]
    if c_bytes != r_bytes:
        diffs.append(f"CONTENT DIFF: {rel}")
    elif c_exec != r_exec:
        diffs.append(f"MODE DIFF: {rel} (committed exec={c_exec}, rebuilt exec={r_exec})")

if diffs:
    print("ERROR: committed plugins/repo-forensics differs from fresh rebuild:", file=sys.stderr)
    for line in diffs[:50]:
        print(f"  {line}", file=sys.stderr)
    if len(diffs) > 50:
        print(f"  ... and {len(diffs) - 50} more differences", file=sys.stderr)
    raise SystemExit(1)
PYEOF
    dirty_mirror="$(git -C "${REPO_ROOT}" status --porcelain --untracked-files=all -- plugins/repo-forensics)"
    if [ -n "${dirty_mirror}" ]; then
        echo "ERROR: plugins/repo-forensics has uncommitted or untracked changes:" >&2
        printf '%s\n' "${dirty_mirror}" >&2
        exit 1
    fi
    echo "OK: committed plugins/repo-forensics matches fresh rebuild (0 differences)"
    exit 0
fi

rm -rf "${NESTED}"
mv "${STAGE}" "${NESTED}"
STAGE=""

echo "Synced Codex marketplace plugin -> plugins/repo-forensics"
echo "  skills:      $(find "${NESTED}/skills" -maxdepth 1 -mindepth 1 -type d | wc -l | tr -d ' ') dirs"
echo "  hooks:       present"
echo "  plugin.json: $(grep -o '"version"[[:space:]]*:[[:space:]]*"[^"]*"' "${NESTED}/.codex-plugin/plugin.json" | head -1)"
