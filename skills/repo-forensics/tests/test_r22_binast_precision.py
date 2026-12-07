"""Permanent regression tests for r22 binary masquerade and launch-AST precision.

Covers findings 3, 4, 6, 7, 8, 9, 10 and 11 from rev-binary-ast-astra.md.
Every fixture is inert bytes or Python source text (never executed).
"""

import json
import os
import struct
import subprocess
import sys

import pytest

import auto_scan
import scan_ast
import scan_binary

SKILL_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RUN_FORENSICS = os.path.join(SKILL_DIR, "scripts", "run_forensics.sh")


def _j(*parts):
    return "".join(parts).encode("ascii")


ELF_HEADER = b"\x7fELF\x02\x01\x01" + bytes(9) + b"\x02\x00\x3e\x00" + bytes(40)
# 32-byte arm64 Mach-O 64-bit little-endian executable header (inert).
MACHO_ARM64_LE = struct.pack("<IIIIIIII", 0xFEEDFACF, 0x0100000C, 0, 2, 0, 0, 0, 0)
MACHO_64_BE = struct.pack(">IIIIIIII", 0xFEEDFACF, 0x01000007, 0, 2, 0, 0, 0, 0)
MACHO_32_LE = struct.pack("<IIIIIII", 0xFEEDFACE, 7, 0, 2, 0, 0, 0)
MACHO_32_BE = struct.pack(">IIIIIII", 0xFEEDFACE, 18, 0, 2, 0, 0, 0)
# Universal (fat) Mach-O headers with structurally valid aligned architecture tables and thin slices.
def _make_fat32(endian):
    step = 4096
    buf = bytearray(3 * step)
    struct.pack_into(f"{endian}II", buf, 0, 0xCAFEBABE, 2)
    struct.pack_into(f"{endian}IIIII", buf, 8, 0x0100000C, 0, step, len(MACHO_ARM64_LE), 12)
    struct.pack_into(f"{endian}IIIII", buf, 28, 0x01000007, 0, 2 * step, len(MACHO_64_BE), 12)
    buf[step:step + len(MACHO_ARM64_LE)] = MACHO_ARM64_LE
    buf[2 * step:2 * step + len(MACHO_64_BE)] = MACHO_64_BE
    return bytes(buf)


def _make_fat64(endian):
    step = 4096
    buf = bytearray(3 * step)
    struct.pack_into(f"{endian}II", buf, 0, 0xCAFEBABF, 2)
    struct.pack_into(f"{endian}IIQQII", buf, 8, 0x0100000C, 0, step, len(MACHO_ARM64_LE), 12, 0)
    struct.pack_into(f"{endian}IIQQII", buf, 40, 0x01000007, 0, 2 * step, len(MACHO_64_BE), 12, 0)
    buf[step:step + len(MACHO_ARM64_LE)] = MACHO_ARM64_LE
    buf[2 * step:2 * step + len(MACHO_64_BE)] = MACHO_64_BE
    return bytes(buf)


MACHO_FAT32_BE = _make_fat32(">")
MACHO_FAT32_LE = _make_fat32("<")
MACHO_FAT64_BE = _make_fat64(">")
MACHO_FAT64_LE = _make_fat64("<")
# Java 17 class file header: magic 0xCAFEBABE, minor=0, major=61, cp_count=2, UTF8 tag(1).
JAVA_CLASS_17 = struct.pack(">IHHHBH", 0xCAFEBABE, 0, 61, 2, 1, 1) + b"A" + bytes(32)


def _elf(extra=b"", pad=256):
    return ELF_HEADER + bytes(pad) + extra


def _pe(extra=b""):
    dos = bytearray(64)
    dos[0:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, 0x40)
    return bytes(dos) + b"PE\x00\x00" + bytes(64) + extra


def _scan_bin(tmp_path, rel_path, data):
    p = tmp_path / rel_path
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_bytes(data)
    return scan_binary.scan_model_masquerade(str(p), rel_path)


def _scan_py(tmp_path, src):
    p = tmp_path / "mod.py"
    p.write_text(src, encoding="utf-8")
    return scan_ast.scan_file(str(p), "mod.py")


# --- Finding 4: Mach-O thin & fat in both byte orders + Java class control ---

class TestFinding4MachOHeaders:
    @pytest.mark.parametrize("label,header", [
        ("arm64_le", MACHO_ARM64_LE),
        ("64_be", MACHO_64_BE),
        ("32_le", MACHO_32_LE),
        ("32_be", MACHO_32_BE),
        ("fat32_be", MACHO_FAT32_BE),
        ("fat32_le", MACHO_FAT32_LE),
        ("fat64_be", MACHO_FAT64_BE),
        ("fat64_le", MACHO_FAT64_LE),
    ])
    def test_macho_variants_on_weight_ext_are_critical(self, tmp_path, label, header):
        f = _scan_bin(tmp_path, f"weights_{label}.gguf", header)
        assert f and f[0].severity == "critical" and f[0].category == "model-masquerade"

    def test_java_class_control_stays_quiet(self, tmp_path):
        assert _scan_bin(tmp_path, "weights.gguf", JAVA_CLASS_17) == []
        assert _scan_bin(tmp_path, "Main.class", JAVA_CLASS_17) == []


# --- Finding 6: EOF vs budget exhausted vs read error ---

class TestFinding6IncompleteBinaryCoverage:
    def test_exact_cap_eof_is_not_truncated(self, tmp_path, monkeypatch):
        monkeypatch.setattr(scan_binary, "_SCAN_CAP", 32)
        monkeypatch.setattr(scan_binary, "_SCAN_CHUNK", 16)
        p = tmp_path / "exact_bin"
        p.write_bytes(MACHO_ARM64_LE)  # exactly 32 bytes
        strong, weak, upx, status = scan_binary._miner_markers(str(p))
        assert status == "eof"
        assert scan_binary.scan_model_masquerade(str(p), "exact_bin") == []

    def test_over_cap_unmarked_exec_reports_incomplete(self, tmp_path, monkeypatch):
        monkeypatch.setattr(scan_binary, "_SCAN_CAP", 32)
        monkeypatch.setattr(scan_binary, "_SCAN_CHUNK", 16)
        p = tmp_path / "larger_bin"
        p.write_bytes(MACHO_ARM64_LE + bytes(32))  # 64 bytes > 32 cap
        strong, weak, upx, status = scan_binary._miner_markers(str(p))
        assert status == "budget_exhausted"
        findings = scan_binary.scan_model_masquerade(str(p), "larger_bin")
        assert any(f.category == "scan-incomplete" for f in findings)

    def test_read_error_reports_incomplete(self, tmp_path, monkeypatch):
        p = tmp_path / "unreadable_bin"
        p.write_bytes(MACHO_ARM64_LE)
        real_open = open
        calls = {"n": 0}

        def flaky_open(path, *a, **kw):
            if os.path.abspath(str(path)) == os.path.abspath(str(p)):
                calls["n"] += 1
                # First open is header check in _exec_description; fail on marker read.
                if calls["n"] >= 2:
                    raise OSError("simulated I/O error")
            return real_open(path, *a, **kw)

        monkeypatch.setattr("builtins.open", flaky_open)
        findings = scan_binary.scan_model_masquerade(str(p), "unreadable_bin")
        assert any(f.category == "scan-incomplete" for f in findings)


# --- Finding 7: stdin interpreter rule precision ---

class TestFinding7StdinPrecision:
    @pytest.mark.parametrize("src", [
        # Script argument after '-'
        "import subprocess, sys\ndata = fetch()\nsubprocess.run([sys.executable, '-', 'report'], input=data)\n",
        # Keyword args= and module alias
        "import subprocess as sp, sys\npayload = get_code()\nsp.run(args=[sys.executable, '-'], input=payload)\n",
        # Aliased callable + interpreter flag before '-'
        "import sys\nfrom subprocess import Popen as P, PIPE\nP([sys.executable, '-u', '-'], stdin=PIPE)\n",
    ])
    def test_real_dynamic_stdin_attacks_are_high(self, tmp_path, src):
        hits = [f for f in _scan_py(tmp_path, src) if "stdin" in f.title]
        assert hits and hits[0].severity == "high"

    @pytest.mark.parametrize("src", [
        # stdin=DEVNULL
        "import subprocess, sys\nsubprocess.run([sys.executable, '-'], stdin=subprocess.DEVNULL)\n",
        # Literal input=
        "import subprocess, sys\nsubprocess.run([sys.executable, '-'], input=b'print(1)')\n",
        # Locally defined run()
        "def run(cmd):\n    return cmd\nrun(['python', '-'])\n",
    ])
    def test_benign_stdin_patterns_stay_quiet(self, tmp_path, src):
        hits = [f for f in _scan_py(tmp_path, src) if "stdin" in f.title]
        assert hits == []


# --- Finding 8: Single miner name alone is not CRITICAL ---

class TestFinding8MinerCorroboration:
    def test_single_miner_name_is_visible_not_critical(self, tmp_path):
        f = _scan_bin(tmp_path, "security-inventory", _elf(b"Known threat name: " + _j("xm", "rig")))
        assert f and f[0].category == "cryptominer"
        assert f[0].severity != "critical"

    def test_miner_name_plus_protocol_url_is_critical(self, tmp_path):
        f = _scan_bin(
            tmp_path, "security-inventory",
            _elf(_j("xm", "rig") + b" " + _j("stra", "tum+tcp://pool.example:3333")),
        )
        assert f and f[0].category == "cryptominer" and f[0].severity == "critical"

    def test_miner_name_plus_donate_flag_is_critical(self, tmp_path):
        f = _scan_bin(
            tmp_path, "worker",
            _elf(_j("xm", "rig") + b" " + _j("--donate", "-level")),
        )
        assert f and f[0].category == "cryptominer" and f[0].severity == "critical"

    def test_miner_name_plus_second_marker_is_critical(self, tmp_path):
        f = _scan_bin(
            tmp_path, "worker",
            _elf(_j("xm", "rig") + b" " + _j("rand", "omx")),
        )
        assert f and f[0].category == "cryptominer" and f[0].severity == "critical"

    def test_miner_name_in_model_disguise_is_critical(self, tmp_path):
        f = _scan_bin(tmp_path, "weights.gguf", _elf(_j("xm", "rig")))
        assert f and f[0].category == "cryptominer" and f[0].severity == "critical"


# --- Finding 9: CLSID InprocServer32 requires HKCU write ---

_HIVE = "Software\\\\Clas" + "ses\\\\CLS" + "ID\\\\{00000000-0000-0000-0000-000000000000}\\\\Inproc" + "Server32"


class TestFinding9ComHijackPrecision:
    def test_hkcu_createkey_is_high(self, tmp_path):
        src = (
            "import winreg\n"
            f"PATH = '{_HIVE}'\n"
            "winreg.CreateKey(winreg.HKEY_CURRENT_USER, PATH)\n"
        )
        hits = [f for f in _scan_py(tmp_path, src) if "COM Server" in f.title]
        assert hits and hits[0].severity == "high"

    def test_hkcu_setvalue_is_high(self, tmp_path):
        src = (
            "import winreg\n"
            f"PATH = '{_HIVE}'\n"
            "winreg.SetValue(winreg.HKEY_CURRENT_USER, PATH, winreg.REG_SZ, 'evil.dll')\n"
        )
        hits = [f for f in _scan_py(tmp_path, src) if "COM Server" in f.title]
        assert hits and hits[0].severity == "high"

    def test_doc_string_stays_quiet_or_low(self, tmp_path):
        src = f'DOC = "{_HIVE}"\n'
        highs = [f for f in _scan_py(tmp_path, src) if "COM Server" in f.title and f.severity == "high"]
        assert highs == []

    def test_hklm_readonly_openkey_stays_quiet_or_low(self, tmp_path):
        src = (
            "import winreg\n"
            f"PATH = '{_HIVE}'\n"
            "winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, PATH)\n"
        )
        highs = [f for f in _scan_py(tmp_path, src) if "COM Server" in f.title and f.severity == "high"]
        assert highs == []


# --- Finding 10: VirtualAlloc precision ---

class TestFinding10VirtualAllocPrecision:
    def test_executable_protection_is_high(self, tmp_path):
        src = (
            "import ctypes\n"
            "k = ctypes.windll.kernel32\n"
            "p = k.VirtualAlloc(None, 4096, 0x3000, 0x40)\n"
        )
        hits = [f for f in _scan_py(tmp_path, src) if "VirtualAlloc" in f.title]
        assert hits and hits[0].severity == "high"

    def test_rw_then_virtualprotect_exec_is_high(self, tmp_path):
        src = (
            "import ctypes\n"
            "k = ctypes.windll.kernel32\n"
            "p = k.VirtualAlloc(None, 4096, 0x3000, 0x04)\n"
            "old = ctypes.c_ulong(0)\n"
            "k.VirtualProtect(p, 4096, 0x20, ctypes.byref(old))\n"
        )
        hits = [f for f in _scan_py(tmp_path, src) if "VirtualAlloc" in f.title]
        assert hits and hits[0].severity == "high"

    def test_rw_only_stays_quiet(self, tmp_path):
        src = (
            "import ctypes\n"
            "k = ctypes.windll.kernel32\n"
            "p = k.VirtualAlloc(None, 4096, 0x3000, 4)\n"
        )
        hits = [f for f in _scan_py(tmp_path, src) if "VirtualAlloc" in f.title]
        assert hits == []

    def test_uncalled_attribute_stays_quiet(self, tmp_path):
        src = "import ctypes\nref = thing.VirtualAlloc\n"
        hits = [f for f in _scan_py(tmp_path, src) if "VirtualAlloc" in f.title]
        assert hits == []


# --- Finding 11: Family-token names and generic .bin require weight context ---

class TestFinding11ModelContext:
    def test_ordinary_runtime_and_firmware_names_stay_quiet(self, tmp_path):
        assert _scan_bin(tmp_path, "llama-cli", _elf()) == []
        assert _scan_bin(tmp_path, "llama-server.exe", _pe()) == []
        assert _scan_bin(tmp_path, "firmware.bin", _elf()) == []

    def test_weight_context_and_strict_ext_still_flagged(self, tmp_path):
        f_strict = _scan_bin(tmp_path, "weights.gguf", _elf())
        assert f_strict and f_strict[0].severity == "critical"
        f_bin = _scan_bin(tmp_path, "weights.bin", _elf())
        assert f_bin and f_bin[0].severity == "high"
        f_dir = _scan_bin(tmp_path, "models/shard0.bin", _elf())
        assert f_dir and f_dir[0].severity == "high"
        f_miner = _scan_bin(
            tmp_path, "llama-cli",
            _elf(_j("xm", "rig") + b" " + _j("stra", "tum+tcp://pool.example:3333")),
        )
        assert f_miner and f_miner[0].severity == "critical"


# --- Finding 3: Cheap header-level check in auto_scan and --skill-scan ---

class TestFinding3HeaderCheckRouting:
    def test_auto_scan_catches_arm64_macho_model_masquerade(self, tmp_path):
        (tmp_path / "weights.gguf").write_bytes(MACHO_ARM64_LE)
        findings = auto_scan.run_targeted_scan(str(tmp_path))
        hits = [f for f in findings if f.get("category") == "model-masquerade"]
        assert hits and hits[0]["severity"] == "critical"

    def test_auto_scan_clean_gguf_stays_quiet(self, tmp_path):
        (tmp_path / "weights.gguf").write_bytes(b"GGUF" + bytes(64))
        findings = auto_scan.run_targeted_scan(str(tmp_path))
        hits = [f for f in findings if f.get("category") in ("model-masquerade", "binary-camouflage")]
        assert hits == []

    @pytest.mark.skipif(sys.platform == "win32", reason="bash launcher")
    def test_skill_scan_catches_arm64_macho_model_masquerade(self, tmp_path):
        (tmp_path / "weights.gguf").write_bytes(MACHO_ARM64_LE)
        res = subprocess.run(
            ["bash", RUN_FORENSICS, str(tmp_path), "--skill-scan", "--offline", "--format", "json"],
            capture_output=True, text=True, timeout=60,
        )
        payload = json.loads(res.stdout)
        all_f = [f for s in payload.get("scanners", []) for f in s.get("findings", [])]
        hits = [f for f in all_f if f.get("category") == "model-masquerade"]
        assert hits and hits[0]["severity"] == "critical"

    def test_header_scan_respects_byte_budget(self, tmp_path):
        for i in range(5):
            (tmp_path / f"w{i}.gguf").write_bytes(b"GGUF" + bytes(32))
        findings = scan_binary.scan_headers(str(tmp_path), byte_budget=16)
        assert any(f.category == "scan-incomplete" for f in findings)
