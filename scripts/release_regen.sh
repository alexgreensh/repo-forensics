#!/usr/bin/env bash
# Enforce deterministic release regeneration and dual-tree verification order:
#   1. Refuse if the working tree is dirty
#   2. verify_install.py --generate
#   3. sign_release_manifest.py (uses existing default key unless --key-file is passed)
#   4. commit source checksums.json + checksums.json.sig
#   5. sync_codex_marketplace_plugin.sh
#   6. commit plugins/repo-forensics mirror
#   7. Verify BOTH trees (source and plugins/repo-forensics) with PYTHONDONTWRITEBYTECODE=1:
#      - clean tree and mirror determinism (--check)
#      - verify_install.py --verify reports VERIFIED (not PARTIAL/FAILED)
#      - verify_install.py --verify-signature passes
#      - byte-equal checksums.json and checksums.json.sig across both trees

set -euo pipefail

if [ -z "${BASH_VERSION:-}" ]; then
    echo "ERROR: run with bash, not sh." >&2
    exit 2
fi

VERIFY_ONLY=0
KEY_FILE=""
PYTHON_BIN="${PYTHON:-python3}"

while [ $# -gt 0 ]; do
    case "$1" in
        --verify-only|--check)
            VERIFY_ONLY=1
            ;;
        --key-file)
            shift
            if [ $# -eq 0 ] || [ -z "$1" ]; then
                echo "ERROR: --key-file requires a path argument" >&2
                exit 2
            fi
            KEY_FILE="$1"
            ;;
        --python)
            shift
            if [ $# -eq 0 ] || [ -z "$1" ]; then
                echo "ERROR: --python requires a path argument" >&2
                exit 2
            fi
            PYTHON_BIN="$1"
            ;;
        -h|--help)
            echo "Usage: $0 [--verify-only] [--key-file PATH] [--python PATH]"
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

# Clear inherited git environment so an enclosing repo cannot redirect git.
unset GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE GIT_OBJECT_DIRECTORY GIT_ALTERNATE_OBJECT_DIRECTORIES GIT_COMMON_DIR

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

# 1. Refuse if the working tree or index has any uncommitted or untracked changes.
dirty_status="$(git -C "${REPO_ROOT}" status --porcelain --untracked-files=all)"
if [ -n "${dirty_status}" ]; then
    echo "ERROR: working tree is dirty; commit or clean all changes before running release_regen.sh" >&2
    printf '%s\n' "${dirty_status}" >&2
    exit 1
fi

SRC_SKILL="${REPO_ROOT}/skills/repo-forensics"
PKG_SKILL="${REPO_ROOT}/plugins/repo-forensics/skills/repo-forensics"
SYNC_SCRIPT="${REPO_ROOT}/scripts/sync_codex_marketplace_plugin.sh"
SIGN_SCRIPT="${REPO_ROOT}/scripts/sign_release_manifest.py"

if [ "${VERIFY_ONLY}" -eq 0 ]; then
    # 2. Regenerate source checksums.json.
    PYTHONDONTWRITEBYTECODE=1 "${PYTHON_BIN}" "${SRC_SKILL}/scripts/verify_install.py" --generate

    # 3. Sign checksums.json using the existing default key path unless overridden.
    if [ -n "${KEY_FILE}" ]; then
        PYTHONDONTWRITEBYTECODE=1 "${PYTHON_BIN}" "${SIGN_SCRIPT}" --key-file "${KEY_FILE}"
    else
        PYTHONDONTWRITEBYTECODE=1 "${PYTHON_BIN}" "${SIGN_SCRIPT}"
    fi

    # 4. Commit regenerated source metadata before syncing the mirror.
    git -C "${REPO_ROOT}" add -- \
        skills/repo-forensics/checksums.json \
        skills/repo-forensics/checksums.json.sig
    if ! git -C "${REPO_ROOT}" diff --cached --quiet -- \
        skills/repo-forensics/checksums.json \
        skills/repo-forensics/checksums.json.sig; then
        git -C "${REPO_ROOT}" commit -m "chore(release): regenerate and sign checksums"
    fi

    # 5. Rebuild plugins/repo-forensics mirror from git blobs.
    PYTHON="${PYTHON_BIN}" bash "${SYNC_SCRIPT}"

    # 6. Commit the rebuilt mirror.
    git -C "${REPO_ROOT}" add -A -- plugins/repo-forensics
    if ! git -C "${REPO_ROOT}" diff --cached --quiet -- plugins/repo-forensics; then
        git -C "${REPO_ROOT}" commit -m "chore(release): sync marketplace plugin mirror"
    fi
fi

# 7. Final dual-tree verification gate (must be clean, deterministic, VERIFIED, signed, and byte-equal).
post_dirty="$(git -C "${REPO_ROOT}" status --porcelain --untracked-files=all)"
if [ -n "${post_dirty}" ]; then
    echo "ERROR: working tree is dirty after release regeneration:" >&2
    printf '%s\n' "${post_dirty}" >&2
    exit 1
fi

PYTHON="${PYTHON_BIN}" bash "${SYNC_SCRIPT}" --check

verify_tree() {
    local label="$1"
    local verifier="$2"
    if [ ! -f "${verifier}" ]; then
        echo "ERROR: ${label} verifier missing: ${verifier}" >&2
        exit 1
    fi
    local sig_out=""
    if ! sig_out="$(PYTHONDONTWRITEBYTECODE=1 "${PYTHON_BIN}" "${verifier}" --verify-signature 2>&1)"; then
        echo "ERROR: ${label} signature verification failed:" >&2
        printf '%s\n' "${sig_out}" >&2
        exit 1
    fi
    local ver_out=""
    if ! ver_out="$(PYTHONDONTWRITEBYTECODE=1 "${PYTHON_BIN}" "${verifier}" --verify 2>&1)"; then
        echo "ERROR: ${label} checksum verification failed:" >&2
        printf '%s\n' "${ver_out}" >&2
        exit 1
    fi
    if ! printf '%s\n' "${ver_out}" | grep -q '^\[+\] VERIFIED:'; then
        echo "ERROR: ${label} did not report VERIFIED (got PARTIAL or unexpected output):" >&2
        printf '%s\n' "${ver_out}" >&2
        exit 1
    fi
    echo "[+] ${label}: VERIFIED + signature OK"
}

verify_tree "source" "${SRC_SKILL}/scripts/verify_install.py"
verify_tree "plugins/repo-forensics" "${PKG_SKILL}/scripts/verify_install.py"

if ! cmp -s "${SRC_SKILL}/checksums.json" "${PKG_SKILL}/checksums.json"; then
    echo "ERROR: checksums.json differs between source and plugins/repo-forensics" >&2
    exit 1
fi
if ! cmp -s "${SRC_SKILL}/checksums.json.sig" "${PKG_SKILL}/checksums.json.sig"; then
    echo "ERROR: checksums.json.sig differs between source and plugins/repo-forensics" >&2
    exit 1
fi

echo "[+] Release regeneration and dual-tree verification passed"
