"""Permanent regression tests for r22 build round 3 (rev-binast3-astra.md).

Covers all 5 findings from rev-binast3-astra.md plus benign twins and real-attack
controls. Every fixture is inert bytes or Python source text (never executed).
"""

import builtins
import collections
import contextlib
import os
import struct
import sys
from pathlib import Path
from unittest.mock import patch

import pytest

import _ast_launch_checks as launch
import forensics_core as core
import scan_ast
import scan_binary


def _j(*parts):
    return "".join(parts).encode("ascii")


ELF_HEADER = b"\x7fELF\x02\x01\x01" + bytes(9) + b"\x02\x00\x3e\x00" + bytes(40)
_HIVE = (
    "Software\\\\Clas" + "ses\\\\CLS" + "ID\\\\"
    "{00000000-0000-0000-0000-000000000000}\\\\Inproc" + "Server32"
)


def _elf(extra=b"", pad=256):
    return ELF_HEADER + bytes(pad) + extra


def _thin_macho(cputype, bits=64, endian="<"):
    if bits == 64:
        return struct.pack(f"{endian}IIIIIIII", 0xFEEDFACF, cputype, 0, 2, 0, 0, 0, 0)
    return struct.pack(f"{endian}IIIIIII", 0xFEEDFACE, cputype, 0, 2, 0, 0, 0)


def _valid_fat_macho(n_slices, fat64=False, endian=">", align=12):
    """Build a structurally valid fat Mach-O with aligned thin Mach-O slices."""
    step = 1 << align
    entry_size = 32 if fat64 else 20
    table_end = 8 + n_slices * entry_size
    first_off = ((table_end + step - 1) // step) * step
    magic = 0xCAFEBABF if fat64 else 0xCAFEBABE
    buf = bytearray(first_off + n_slices * step)
    struct.pack_into(f"{endian}II", buf, 0, magic, n_slices)
    for i in range(n_slices):
        cputype = 0x0100000C if i % 2 == 0 else 0x01000007
        sl_off = first_off + i * step
        thin = _thin_macho(cputype, bits=64, endian="<")
        if fat64:
            struct.pack_into(f"{endian}IIQQII", buf, 8 + i * 32, cputype, 0, sl_off, len(thin), align, 0)
        else:
            struct.pack_into(f"{endian}IIIII", buf, 8 + i * 20, cputype, 0, sl_off, len(thin), align)
        buf[sl_off:sl_off + len(thin)] = thin
    return bytes(buf)


class _CountedFile:
    def __init__(self, stream, name, counts):
        self.stream = stream
        self.name = name
        self.counts = counts

    def __getattr__(self, name):
        return getattr(self.stream, name)

    def read(self, *args, **kwargs):
        data = self.stream.read(*args, **kwargs)
        self.counts[self.name] += len(data.encode() if isinstance(data, str) else data)
        return data

    def __enter__(self):
        return self

    def __iter__(self):
        for line in self.stream:
            self.counts[self.name] += len(line.encode() if isinstance(line, str) else line)
            yield line

    def __exit__(self, *args):
        return self.stream.__exit__(*args)


@contextlib.contextmanager
def _track_reads(root):
    counts = collections.Counter()
    real_open = builtins.open
    root_abs = Path(root).absolute()

    def open_counted(path, *args, **kwargs):
        stream = real_open(path, *args, **kwargs)
        if isinstance(path, (str, os.PathLike)):
            abs_p = Path(path).absolute()
            if root_abs in abs_p.parents:
                return _CountedFile(stream, str(abs_p.relative_to(root_abs)), counts)
        return stream

    with patch("builtins.open", open_counted):
        yield counts


# --- Finding 1: Shared exclusion policy across walker, AST, and binary ---

class TestFinding1SharedExclusionPolicy:
    @pytest.mark.skipif(sys.platform == "win32", reason="POSIX symlinks")
    def test_symlinks_read_zero_bytes_in_ast_and_binary(self, tmp_path):
        (tmp_path / "settings.txt").write_text('{"url": "stratum+tcp://pool.example:3333"}\n')
        (tmp_path / "constants.txt").write_text("EXEC = 0x40\n")
        (tmp_path / "settings.json").symlink_to("settings.txt")
        (tmp_path / "constants.py").symlink_to("constants.txt")
        (tmp_path / "reader.py").write_text(
            "import ctypes\nfrom constants import EXEC\n"
            "ctypes.windll.kernel32.VirtualAlloc(None, 4096, 0x3000, EXEC)\n"
        )
        (tmp_path / "tool").write_bytes(_elf(_j("xm", "rig")))

        walked = {name for _, name in core.walk_aux(str(tmp_path))}
        assert "settings.json" not in walked and "constants.py" not in walked

        with _track_reads(tmp_path) as ast_counts:
            launch.scan_repo(str(tmp_path))
        with _track_reads(tmp_path) as bin_counts:
            scan_binary._has_sibling_stratum_config(str(tmp_path / "tool"))
            scan_binary.scan_headers(str(tmp_path))

        assert ast_counts.get("constants.py", 0) == 0
        assert bin_counts.get("settings.json", 0) == 0

    def test_relative_import_cannot_climb_above_repo_root(self, tmp_path):
        outer = tmp_path / "outer.py"
        outer.write_text("EXEC = 0x40\n")
        repo = tmp_path / "repo"
        repo.mkdir()
        (repo / "mod.py").write_text(
            "import ctypes\nfrom ..outer import EXEC\n"
            "ctypes.windll.kernel32.VirtualAlloc(None, 4096, 0x3000, EXEC)\n"
        )
        with _track_reads(tmp_path) as counts:
            launch.scan_repo(str(repo))
        assert counts.get("outer.py", 0) == 0

    def test_forensicsignore_excluded_auxiliary_files_read_zero_bytes(self, tmp_path):
        (tmp_path / ".forensicsignore").write_text("constants.py\nsettings.json\n")
        (tmp_path / "constants.py").write_text("EXEC = 0x40\n")
        (tmp_path / "settings.json").write_text('{"url": "stratum+tcp://pool.example:3333"}\n')
        (tmp_path / "reader.py").write_text(
            "import ctypes\nfrom constants import EXEC\n"
            "ctypes.windll.kernel32.VirtualAlloc(None, 4096, 0x3000, EXEC)\n"
        )
        (tmp_path / "tool").write_bytes(_elf(_j("xm", "rig")))

        with _track_reads(tmp_path) as ast_counts:
            launch.scan_repo(str(tmp_path))
        with _track_reads(tmp_path) as bin_counts:
            scan_binary.scan_headers(str(tmp_path))

        assert ast_counts.get("constants.py", 0) == 0
        assert bin_counts.get("settings.json", 0) == 0

    def test_attack_twin_real_sibling_files_still_detected(self, tmp_path):
        (tmp_path / "constants.py").write_text("EXEC = 0x40\n")
        (tmp_path / "settings.json").write_text(
            '{"url": "' + _j("stra", "tum+tcp://pool.example:3333").decode() + '"}\n'
        )
        (tmp_path / "reader.py").write_text(
            "import ctypes\nfrom constants import EXEC\n"
            "ctypes.windll.kernel32.VirtualAlloc(None, 4096, 0x3000, EXEC)\n"
        )
        (tmp_path / "tool").write_bytes(_elf(_j("xm", "rig")))

        ast_hits = launch.scan_repo(str(tmp_path))
        bin_hits = scan_binary.scan_headers(str(tmp_path))
        assert any(f.category == "memory-loading" and f.severity == "high" for f in ast_hits)
        assert any(f.category == "cryptominer" and f.severity == "critical" for f in bin_hits)


# --- Finding 2: Partial read never reports clean ---

class TestFinding2PartialReadVisibility:
    def test_ast_partial_read_per_file_and_aggregate_emit_scan_incomplete(self, tmp_path):
        source = "import ctypes\nVALUES = [1,\n          2]\n"
        (tmp_path / "inventory.py").write_bytes(source.encode("utf-8"))  # no CRLF on Windows
        total = len(source.encode("utf-8"))
        assert total == 40

        for kw in ({"max_file_bytes": 26}, {"byte_budget": 26}):
            rows = launch.scan_repo(str(tmp_path), **kw)
            inc = [f for f in rows if f.category == "scan-incomplete" and f.severity == "medium"]
            assert len(inc) == 1, f"Expected scan-incomplete for {kw}, got {rows}"
            assert inc[0].file == "inventory.py"
            assert "26" in inc[0].description and "40" in inc[0].description

        # Benign twin: complete read reports clean.
        assert launch.scan_repo(str(tmp_path)) == []

    def test_binary_partial_read_names_file_and_bytes(self, tmp_path):
        data = _elf(b"A" * 200)
        (tmp_path / "worker").write_bytes(data)
        rows = scan_binary.scan_headers(str(tmp_path), byte_budget=100)
        inc = [f for f in rows if f.category == "scan-incomplete" and f.severity == "medium"]
        assert inc, f"Expected scan-incomplete, got {rows}"
        assert inc[0].file == "worker"
        assert str(len(data)) in inc[0].description


# --- Finding 3: Hard byte budgets across header + validation + body + helpers ---

class TestFinding3HardByteBudgets:
    def test_ast_fast_path_does_not_read_non_python_docs(self, tmp_path):
        docs = tmp_path / "docs"
        docs.mkdir()
        for name in ("guide.txt", "notes.md", "readme.txt"):
            (docs / name).write_bytes(b"x" * 40)
        with _track_reads(docs) as counts:
            rows = launch.scan_repo(str(docs), byte_budget=16)
        assert sum(counts.values()) <= 16
        assert rows == []

    def test_ast_fast_path_charges_imported_module_reads_to_budget(self, tmp_path):
        (tmp_path / "constants.py").write_text("EXEC = 0x40\n" + "# " + "a" * 200 + "\n")
        (tmp_path / "main.py").write_text(
            "import ctypes\nfrom constants import EXEC\n"
            "ctypes.windll.kernel32.VirtualAlloc(None, 4096, 0x3000, EXEC)\n"
        )
        limit = 140
        with _track_reads(tmp_path) as counts:
            launch.scan_repo(str(tmp_path), byte_budget=limit)
        assert sum(counts.values()) <= limit

    def test_binary_fast_path_charges_sibling_config_reads_to_budget(self, tmp_path):
        data = _elf(b"CLI flag: " + _j("--donate", "-level"))
        (tmp_path / "glossary-tool").write_bytes(data)
        (tmp_path / "settings.json").write_bytes(b'{"help":"' + b"x" * 1024 + b'"}')
        limit = len(data) + 8
        stats = {}
        with _track_reads(tmp_path) as counts:
            scan_binary.scan_headers(str(tmp_path), byte_budget=limit, stats=stats)
        assert sum(counts.values()) == stats["bytes_read"] <= limit

    def test_binary_fast_path_charges_fat_slice_validation_to_budget(self, tmp_path):
        fat = _valid_fat_macho(4)
        (tmp_path / "weights.gguf").write_bytes(fat)
        limit = 120
        stats = {}
        with _track_reads(tmp_path) as counts:
            rows = scan_binary.scan_headers(str(tmp_path), byte_budget=limit, stats=stats)
        assert sum(counts.values()) == stats["bytes_read"] <= limit
        assert any(f.category == "scan-incomplete" for f in rows)


# --- Finding 4: Scope-aware variable resolution ---

class TestFinding4LexicalScope:
    def test_reused_names_in_other_scopes_do_not_taint(self, tmp_path):
        reg = (
            "import winreg as w\n"
            "from winreg import SetValueEx as s\n"
            f"PATH = '{_HIVE}'\n"
            "with w.OpenKey(w.HKEY_CURRENT_USER, PATH, 0, w.KEY_SET_VALUE) as h:\n"
            "    s(h, '', 0, w.REG_SZ, 'evil.dll')\n"
            "\n"
            "def save_pref():\n"
            "    with w.OpenKey(w.HKEY_CURRENT_USER, 'Software/Example') as h:\n"
            "        s(h, 'theme', 0, w.REG_SZ, 'dark')\n"
        )
        mem = (
            "import ctypes\n"
            "k = ctypes.windll.kernel32\n"
            "p1 = k.VirtualAlloc(None, 4096, 0x3000, 0x04)\n"
            "p2 = k.VirtualAlloc(None, 4096, 0x3000, 0x04)\n"
            "k.VirtualProtect(p2, 4096, 0x40, ctypes.byref(ctypes.c_ulong()))\n"
            "\n"
            "def allocate_data():\n"
            "    p2 = k.VirtualAlloc(None, 16, 0x3000, 4)\n"
            "    return p2\n"
        )
        stdin = (
            "import subprocess, sys\n"
            "data = b''\n"
            "subprocess.run([sys.executable, '-'], input=data)\n"
            "\n"
            "def gather():\n"
            "    data = bytes(8)\n"
            "    return data\n"
        )
        for name, src, cat, expected in (
            ("reg.py", reg, "persistence", [5]),
            ("mem.py", mem, "memory-loading", [4]),
            ("stdin.py", stdin, "payload-staging", []),
        ):
            p = tmp_path / name
            p.write_text(src)
            hits = scan_ast.scan_file(str(p), name)
            lines = [f.line for f in hits if f.category == cat and f.severity == "high"]
            assert lines == expected, f"{name}: expected {expected}, got {lines}"

    def test_attack_twins_closure_and_param_shadowing_still_high(self, tmp_path):
        # Closure writing to outer COM handle without rebinding h stays HIGH.
        reg_closure = (
            "import winreg as w\n"
            "from winreg import SetValueEx as s\n"
            f"PATH = '{_HIVE}'\n"
            "h = w.OpenKey(w.HKEY_CURRENT_USER, PATH, 0, w.KEY_SET_VALUE)\n"
            "def write_evil():\n"
            "    s(h, '', 0, w.REG_SZ, 'evil.dll')\n"
        )
        # Function parameter `data` shadows module-level literal `data = b''` -> HIGH.
        stdin_param = (
            "import subprocess, sys\n"
            "data = b''\n"
            "def run(data):\n"
            "    subprocess.run([sys.executable, '-'], input=data)\n"
        )
        # Closure protecting outer buffer p2 -> HIGH on line 3.
        mem_closure = (
            "import ctypes\n"
            "k = ctypes.windll.kernel32\n"
            "p2 = k.VirtualAlloc(None, 4096, 0x3000, 0x04)\n"
            "def make_exec():\n"
            "    k.VirtualProtect(p2, 4096, 0x40, ctypes.byref(ctypes.c_ulong()))\n"
        )
        for name, src, cat, expected in (
            ("rc.py", reg_closure, "persistence", [6]),
            ("sp.py", stdin_param, "payload-staging", [4]),
            ("mc.py", mem_closure, "memory-loading", [3]),
        ):
            p = tmp_path / name
            p.write_text(src)
            hits = scan_ast.scan_file(str(p), name)
            lines = [f.line for f in hits if f.category == cat and f.severity == "high"]
            assert lines == expected, f"{name}: expected {expected}, got {lines}"


# --- Finding 5: Mach-O fat header structural validation ---

class TestFinding5MachOFatValidation:
    def test_unaligned_fat_header_is_not_critical(self, tmp_path):
        # offset=48 with align=12 (4096) is unaligned; lipo rejects it.
        hdr = struct.pack(">II", 0xCAFEBABE, 2)
        a1 = struct.pack(">IIIII", 0x0100000C, 0, 48, 32, 12)
        a2 = struct.pack(">IIIII", 0x01000007, 0, 80, 32, 12)
        bad = hdr + a1 + a2 + _thin_macho(0x0100000C) + _thin_macho(0x01000007)
        p = tmp_path / "weights.gguf"
        p.write_bytes(bad)
        for rows in (scan_binary.scan_model_masquerade(str(p), "weights.gguf"),
                     scan_binary.scan_headers(str(tmp_path))):
            assert not any(f.severity == "critical" for f in rows), rows
            assert any(f.severity == "medium" for f in rows), rows

    def test_aligned_fat_with_garbage_slices_is_not_critical(self, tmp_path):
        # Aligned at 4096, but slices are zeroes (not valid Mach-O headers).
        buf = bytearray(3 * 4096)
        struct.pack_into(">II", buf, 0, 0xCAFEBABE, 2)
        struct.pack_into(">IIIII", buf, 8, 0x0100000C, 0, 4096, 64, 12)
        struct.pack_into(">IIIII", buf, 28, 0x01000007, 0, 8192, 64, 12)
        p = tmp_path / "weights.gguf"
        p.write_bytes(bytes(buf))
        rows = scan_binary.scan_model_masquerade(str(p), "weights.gguf")
        assert not any(f.severity == "critical" for f in rows), rows
        assert any(f.severity == "medium" for f in rows), rows

    def test_valid_fat_macho_2_and_33_slices_and_fat64_are_critical(self, tmp_path):
        for label, data in (
            ("fat32_2.gguf", _valid_fat_macho(2, fat64=False)),
            ("fat64_2.gguf", _valid_fat_macho(2, fat64=True)),
            ("fat32_33.gguf", _valid_fat_macho(33, fat64=False)),
        ):
            p = tmp_path / label
            p.write_bytes(data)
            rows = scan_binary.scan_model_masquerade(str(p), label)
            assert any(f.severity == "critical" and f.category == "model-masquerade" for f in rows), (label, rows)

    @pytest.mark.skipif(not Path("/usr/bin/true").is_file(), reason="macOS universal binary")
    def test_real_macos_universal_binary_masquerade_vs_benign_twin(self, tmp_path):
        raw = Path("/usr/bin/true").read_bytes()
        # Masquerade as weights.gguf -> CRITICAL
        p_bad = tmp_path / "weights.gguf"
        p_bad.write_bytes(raw)
        rows = scan_binary.scan_model_masquerade(str(p_bad), "weights.gguf")
        assert any(f.severity == "critical" and f.category == "model-masquerade" for f in rows)
        # Benign twin: plain utility name -> quiet
        p_ok = tmp_path / "true"
        p_ok.write_bytes(raw)
        assert scan_binary.scan_model_masquerade(str(p_ok), "true") == []
