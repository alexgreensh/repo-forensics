#!/usr/bin/env python3
"""Shared walk exclusion policy and hard byte budget for walker, AST, and binary scanners."""

import os


class ByteBudget:
    """Tracks actual bytes read and caps every read at the remaining allowance."""

    def __init__(self, limit):
        self.limit = max(0, int(limit))
        self.used = 0
        self.exhausted = False

    def remaining(self):
        return max(0, self.limit - self.used)

    def read(self, f, n):
        if n <= 0:
            return b''
        rem = self.remaining()
        if rem <= 0:
            self.exhausted = True
            return b''
        chunk = f.read(min(n, rem))
        self.used += len(chunk)
        if len(chunk) < n and self.remaining() <= 0:
            self.exhausted = True
        return chunk


def infer_repo_root(file_path, rel_path=None):
    """Infer a repository root from an absolute file path and optional relative path."""
    abs_file = os.path.abspath(file_path)
    if rel_path:
        norm = rel_path.replace('\\', '/').lstrip('./')
        parts = [p for p in norm.split('/') if p and p != '.']
        if parts and '..' not in parts:
            cur = abs_file
            for _ in parts:
                cur = os.path.dirname(cur)
            return cur
    return os.path.dirname(abs_file)


class WalkPolicy:
    """Single source of truth for file and directory exclusion across walkers and scanners."""

    def __init__(self, core_mod, repo_path=None, *, ignore_patterns=None,
                 skip_dirs=None, skip_lockfiles=True, apply_size_cap=False,
                 reach_pycache=False, max_file_bytes=None):
        self.core = core_mod
        self.repo_path = repo_path
        self.repo_abs = os.path.abspath(repo_path) if repo_path else None
        self.repo_real = os.path.realpath(repo_path) if repo_path else None
        if skip_dirs is None:
            if repo_path:
                sd = set(core_mod._effective_skip_dirs(repo_path, core_mod.IGNORE_DIRS))
            else:
                sd = set(core_mod.IGNORE_DIRS)
            if reach_pycache:
                sd.discard('__pycache__')
            self.skip_dirs = sd
        else:
            self.skip_dirs = set(skip_dirs)
        if ignore_patterns is None:
            self.ignore_patterns = core_mod.load_ignore_patterns(repo_path) if repo_path else []
        else:
            self.ignore_patterns = ignore_patterns
        self.gitignores = {}
        self.skip_lockfiles = skip_lockfiles
        self.skip_build_output = core_mod.build_output_skip_enabled()
        self.apply_size_cap = apply_size_cap
        self.max_file_bytes = (
            max_file_bytes if max_file_bytes is not None
            else core_mod.MAX_FILE_SIZE_MB * 1024 * 1024
        )

    def is_excluded_dir(self, root, dirname):
        if dirname in self.skip_dirs:
            return True
        if os.path.islink(os.path.join(root, dirname)):
            return True
        if (self.repo_path and self.skip_build_output
                and self.core.is_ignored_build_output(self.repo_path, root, dirname, self.gitignores)):
            return True
        return False

    def is_excluded_file(self, file_path, *, check_parents=True):
        if not file_path or os.path.islink(file_path):
            return True
        abs_path = os.path.abspath(file_path)
        parent = os.path.dirname(abs_path)
        filename = os.path.basename(abs_path)

        if self.repo_abs:
            try:
                if os.path.commonpath([self.repo_abs, abs_path]) != self.repo_abs or abs_path == self.repo_abs:
                    return True
            except ValueError:
                return True
            if check_parents:
                cur = parent
                while cur != self.repo_abs:
                    if os.path.islink(cur):
                        return True
                    pdir = os.path.dirname(cur)
                    dname = os.path.basename(cur)
                    if dname in self.skip_dirs:
                        return True
                    if (self.skip_build_output
                            and self.core.is_ignored_build_output(self.repo_path, pdir, dname, self.gitignores)):
                        return True
                    if pdir == cur:
                        return True
                    cur = pdir
                try:
                    real_target = os.path.realpath(abs_path)
                    if os.path.commonpath([self.repo_real, real_target]) != self.repo_real:
                        return True
                except (OSError, ValueError):
                    return True

        if self.skip_lockfiles and filename in self.core.LOCKFILES:
            return True
        if (self.repo_path and self.skip_build_output
                and self.core.is_ignored_build_file(self.repo_path, parent, filename, self.gitignores)):
            return True
        if self.repo_path and self.core.should_ignore(file_path, self.repo_path, self.ignore_patterns):
            return True
        if check_parents and not os.path.isfile(file_path):
            return True
        if self.apply_size_cap:
            try:
                if os.path.getsize(file_path) > self.max_file_bytes:
                    return True
            except OSError:
                return True
        return False
