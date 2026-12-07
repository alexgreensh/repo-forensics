"""Permanent regression tests for r22 build round 2 (rev-binast2-astra.md).

Covers all 10 findings from rev-binast2-astra.md. Every fixture is inert bytes
or Python source text (never executed).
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
MACHO_ARM64_LE = struct.pack("<IIIIIIII", 0xFEEDFACF, 0x0100000C, 0, 2, 0, 0, 0, 0)


def _elf(extra=b"", pad=256):
    return ELF_HEADER + bytes(pad) + extra


def _pe(extra=b""):
    dos = bytearray(64)
    dos[0:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, 0x40)
    return bytes(dos) + b"PE\x00\x00" + bytes(64) + extra


def _fat_macho32(n_slices, endian=">", align=12):
    """Build a structurally valid 32-bit fat Mach-O container with aligned thin slices."""
    step = 1 << align
    table_end = 8 + n_slices * 20
    first_off = ((table_end + step - 1) // step) * step
    buf = bytearray(first_off + n_slices * step)
    struct.pack_into(f"{endian}II", buf, 0, 0xCAFEBABE, n_slices)
    for i in range(n_slices):
        cputype = 0x0100000C if i % 2 == 0 else 0x01000007  # arm64 / x86_64
        sl_off = first_off + i * step
        thin = struct.pack("<IIIIIIII", 0xFEEDFACF, cputype, 0, 2, 0, 0, 0, 0)
        struct.pack_into(f"{endian}IIIII", buf, 8 + i * 20, cputype, 0, sl_off, len(thin), align)
        buf[sl_off:sl_off + len(thin)] = thin
    return bytes(buf)


def _java_class(major=61):
    """Minimal Java class header: magic, minor=0, major, cp_count=2, UTF8 tag(1)."""
    return struct.pack(">IHHHBH", 0xCAFEBABE, 0, major, 2, 1, 1) + b"A" + bytes(32)


def _scan_bin(tmp_path, rel_path, data):
    p = tmp_path / rel_path
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_bytes(data)
    return scan_binary.scan_model_masquerade(str(p), rel_path)


def _scan_py(tmp_path, src, name="mod.py"):
    p = tmp_path / name
    p.write_text(src, encoding="utf-8")
    return scan_ast.scan_file(str(p), name)


# --- Finding 1: Bounded launch-AST + consistent binary fast-path grading ---

class TestFinding1FastPathCoverage:
    def test_auto_scan_catches_dynamic_stdin_attack(self, tmp_path):
        (tmp_path / "loader.py").write_text(
            "import subprocess, sys\ndata = fetch()\n"
            "subprocess.run([sys.executable, '-'], input=data)\n",
            encoding="utf-8",
        )
        findings = auto_scan.run_targeted_scan(str(tmp_path))
        hits = [f for f in findings if f.get("category") == "payload-staging" and "stdin" in f.get("title", "")]
        assert hits and hits[0]["severity"] == "high"

    @pytest.mark.skipif(sys.platform == "win32", reason="bash launcher")
    def test_skill_scan_catches_dynamic_stdin_attack(self, tmp_path):
        (tmp_path / "loader.py").write_text(
            "import subprocess, sys\ndata = fetch()\n"
            "subprocess.run([sys.executable, '-'], input=data)\n",
            encoding="utf-8",
        )
        res = subprocess.run(
            ["bash", RUN_FORENSICS, str(tmp_path), "--skill-scan", "--offline", "--format", "json"],
            capture_output=True, text=True, timeout=60,
        )
        payload = json.loads(res.stdout)
        all_f = [f for s in payload.get("scanners", []) for f in s.get("findings", [])]
        hits = [f for f in all_f if f.get("category") == "payload-staging" and "stdin" in f.get("title", "")]
        assert hits and hits[0]["severity"] == "high"

    @pytest.mark.parametrize("filename,data", [
        ("qwen-7b", _elf(_j("supr", "miner/1.9.64 neb-datasets.bin"))),
        ("kimi-k3", _elf(_j("Cava", "Miner mines a share of the time"))),
        ("svc.exe", _pe(_j("stra", "tum+tcp://pool.example:3333"))),
    ])
    def test_header_scan_matches_full_binary_severity_for_shipped_examples(self, tmp_path, filename, data):
        (tmp_path / filename).write_bytes(data)
        findings = scan_binary.scan_headers(str(tmp_path))
        crits = [f for f in findings if f.severity == "critical"]
        assert crits, f"Expected CRITICAL for {filename}, got {findings}"


# --- Finding 2: Incompleteness survives limit/sorting; read errors never return [] ---

class TestFinding2IncompletenessVisibility:
    def test_incomplete_notice_survives_15_medium_findings_in_format_output(self):
        findings = [
            {
                "scanner": "sast", "severity": "medium",
                "title": f"Medium issue {i}", "description": f"desc {i}",
                "file": f"f{i}.py", "line": i + 1, "snippet": "", "category": "sast",
            }
            for i in range(15)
        ]
        findings.append({
            "scanner": "binary", "severity": "medium",
            "title": "Binary header scan incomplete: time budget reached",
            "description": "Stopped header scan after 2.0s before walking all files.",
            "file": "weights.gguf", "line": 0, "snippet": "time budget exhausted",
            "category": "scan-incomplete",
        })
        out = auto_scan.format_output(findings, pattern_type="git_clone", scanned_target="/tmp/repo")
        assert "scan incomplete" in out.lower()

    def test_first_header_read_error_returns_incomplete_in_both_modes(self, tmp_path, monkeypatch):
        p = tmp_path / "weights.gguf"
        p.write_bytes(MACHO_ARM64_LE)
        real_open = open

        def fail_open(path, *a, **kw):
            if os.path.abspath(str(path)) == os.path.abspath(str(p)):
                raise OSError("simulated permission denied")
            return real_open(path, *a, **kw)

        monkeypatch.setattr("builtins.open", fail_open)
        full_findings = scan_binary.scan_model_masquerade(str(p), "weights.gguf")
        assert any(f.category == "scan-incomplete" and f.severity != "low" for f in full_findings)

        hdr_findings = scan_binary.scan_headers(str(tmp_path))
        assert any(f.category == "scan-incomplete" and f.severity != "low" for f in hdr_findings)


# --- Finding 3: Accurate byte accounting and read capping ---

class TestFinding3ByteBudgetAccounting:
    def test_two_small_pe_files_both_scanned_within_512_byte_budget(self, tmp_path):
        pe_data = _pe()  # 132 bytes
        assert len(pe_data) == 132
        (tmp_path / "a.gguf").write_bytes(pe_data)
        (tmp_path / "b.gguf").write_bytes(pe_data)
        findings = scan_binary.scan_headers(str(tmp_path), byte_budget=512)
        masquerades = [f for f in findings if f.category == "model-masquerade"]
        assert len(masquerades) == 2

    def test_non_pe_mz_files_respect_32_byte_budget(self, tmp_path, monkeypatch):
        (tmp_path / "a.gguf").write_bytes(b"MZ" + bytes(254))
        (tmp_path / "b.gguf").write_bytes(b"MZ" + bytes(254))
        total_read = {"n": 0}
        real_open = open

        class CountingFile:
            def __init__(self, f):
                self._f = f
            def read(self, n=-1):
                data = self._f.read(n)
                total_read["n"] += len(data)
                return data
            def seek(self, *a, **kw):
                return self._f.seek(*a, **kw)
            def __enter__(self):
                return self
            def __exit__(self, *a):
                return self._f.__exit__(*a)

        def wrapped_open(path, mode="r", *a, **kw):
            f = real_open(path, mode, *a, **kw)
            if "b" in mode and str(tmp_path) in os.path.abspath(str(path)):
                return CountingFile(f)
            return f

        monkeypatch.setattr("builtins.open", wrapped_open)
        findings = scan_binary.scan_headers(str(tmp_path), byte_budget=32)
        assert total_read["n"] <= 32, f"Read {total_read['n']} bytes with 32-byte budget"
        assert any(f.category == "scan-incomplete" for f in findings)


# --- Finding 4: VirtualAlloc receiver, imported constants, per-buffer attribution ---

class TestFinding4VirtualAllocPrecision:
    def test_imported_exec_constant_is_high(self, tmp_path):
        (tmp_path / "flags.py").write_text("RX = 0x20\n", encoding="utf-8")
        src = (
            "import ctypes\n"
            "from flags import RX\n"
            "k = ctypes.windll.kernel32\n"
            "p = k.VirtualAlloc(None, 4096, 0x3000, RX)\n"
        )
        hits = [f for f in _scan_py(tmp_path, src) if "VirtualAlloc" in f.title]
        assert hits and hits[0].severity == "high"

    def test_unresolved_protection_is_medium_not_silent(self, tmp_path):
        src = (
            "import ctypes\n"
            "from external_flags import UNKNOWN_PROT\n"
            "k = ctypes.windll.kernel32\n"
            "p = k.VirtualAlloc(None, 4096, 0x3000, UNKNOWN_PROT)\n"
        )
        hits = [f for f in _scan_py(tmp_path, src) if "VirtualAlloc" in f.title]
        assert hits and hits[0].severity == "medium"

    def test_virtualprotect_blames_only_the_executable_allocation(self, tmp_path):
        src = (
            "import ctypes\n"
            "k = ctypes.windll.kernel32\n"
            "p1 = k.VirtualAlloc(None, 4096, 0x3000, 0x04)\n"
            "p2 = k.VirtualAlloc(None, 4096, 0x3000, 0x04)\n"
            "old = ctypes.c_ulong(0)\n"
            "k.VirtualProtect(p2, 4096, 0x20, ctypes.byref(old))\n"
        )
        hits = [f for f in _scan_py(tmp_path, src) if "VirtualAlloc" in f.title]
        assert len(hits) == 1
        assert hits[0].line == 4
        assert hits[0].severity == "high"

    def test_pure_python_method_named_virtualalloc_ignored_even_with_ctypes(self, tmp_path):
        src = (
            "import ctypes\n"
            "class Arena:\n"
            "    def VirtualAlloc(self, addr, size, alloc_type, prot):\n"
            "        return bytearray(size)\n"
            "a = Arena()\n"
            "a.VirtualAlloc(None, 4096, 0x3000, 0x40)\n"
        )
        hits = [f for f in _scan_py(tmp_path, src) if "VirtualAlloc" in f.title]
        assert hits == []


# --- Finding 5: Registry write-only reporting and with-handle tracking ---

_HIVE = "Software\\\\Clas" + "ses\\\\CLS" + "ID\\\\{00000000-0000-0000-0000-000000000000}\\\\Inproc" + "Server32"


class TestFinding5RegistryWriteOnly:
    def test_openkey_with_write_access_alone_stays_quiet(self, tmp_path):
        src = (
            "import winreg\n"
            f"PATH = '{_HIVE}'\n"
            "h = winreg.OpenKey(winreg.HKEY_CURRENT_USER, PATH, 0, winreg.KEY_WRITE)\n"
            "winreg.CloseKey(h)\n"
        )
        hits = [f for f in _scan_py(tmp_path, src) if "COM Server" in f.title]
        assert hits == []

    def test_aliased_open_and_setvalueex_reports_only_on_write(self, tmp_path):
        src = (
            "import winreg as w\n"
            "from winreg import SetValueEx as s\n"
            f"PATH = '{_HIVE}'\n"
            "h = w.OpenKey(w.HKEY_CURRENT_USER, PATH, 0, w.KEY_SET_VALUE)\n"
            "s(h, '', 0, w.REG_SZ, 'evil.dll')\n"
        )
        hits = [f for f in _scan_py(tmp_path, src) if "COM Server" in f.title]
        assert len(hits) == 1
        assert hits[0].line == 5
        assert hits[0].severity == "high"

    def test_with_handle_reports_only_on_write(self, tmp_path):
        src = (
            "import winreg as w\n"
            "from winreg import SetValueEx as s\n"
            f"PATH = '{_HIVE}'\n"
            "with w.OpenKey(w.HKEY_CURRENT_USER, PATH, 0, w.KEY_SET_VALUE) as h:\n"
            "    s(h, '', 0, w.REG_SZ, 'evil.dll')\n"
        )
        hits = [f for f in _scan_py(tmp_path, src) if "COM Server" in f.title]
        assert len(hits) == 1
        assert hits[0].line == 5
        assert hits[0].severity == "high"


# --- Finding 6: Structural Mach-O fat vs Java validation ---

class TestFinding6MachOJavaStructure:
    def test_truncated_8byte_fat_header_is_not_critical_macho(self, tmp_path):
        truncated = struct.pack(">II", 0xCAFEBABE, 2)  # 8 bytes, slices absent
        findings = _scan_bin(tmp_path, "weights.gguf", truncated)
        assert not any(f.severity == "critical" for f in findings)
        assert any(f.category == "scan-incomplete" for f in findings)

    def test_33_slice_valid_fat_macho_is_classified_macho_not_java(self, tmp_path):
        fat33 = _fat_macho32(33)
        findings = _scan_bin(tmp_path, "weights.gguf", fat33)
        assert findings and findings[0].severity == "critical" and findings[0].category == "model-masquerade"

    def test_valid_java_class_stays_quiet(self, tmp_path):
        assert _scan_bin(tmp_path, "weights.gguf", _java_class(61)) == []

    def test_embedded_fat_macho_with_slices_past_128k_window_detected_in_wav(self, tmp_path):
        # WAV header (44 bytes) + 2-slice fat Mach-O whose slices sit past 128 KB.
        n_slices = 2
        offset1 = 132 * 1024
        offset2 = 136 * 1024
        size = 64
        fat_hdr = (
            struct.pack(">II", 0xCAFEBABE, n_slices)
            + struct.pack(">IIIII", 0x0100000C, 0, offset1, size, 12)
            + struct.pack(">IIIII", 0x01000007, 0, offset2, size, 12)
        )
        wav = bytearray(offset2 + size + 44)
        wav[0:4] = b"RIFF"
        struct.pack_into("<I", wav, 4, 140 * 1024)
        wav[8:12] = b"WAVE"
        wav[44:44 + len(fat_hdr)] = fat_hdr
        thin1 = struct.pack("<IIIIIIII", 0xFEEDFACF, 0x0100000C, 0, 2, 0, 0, 0, 0)
        thin2 = struct.pack("<IIIIIIII", 0xFEEDFACF, 0x01000007, 0, 2, 0, 0, 0, 0)
        wav[44 + offset1:44 + offset1 + len(thin1)] = thin1
        wav[44 + offset2:44 + offset2 + len(thin2)] = thin2
        p = tmp_path / "clip.wav"
        p.write_bytes(bytes(wav))
        findings = scan_binary.scan_audio_steganography(str(p), "clip.wav")
        assert any(f.severity == "critical" and f.category == "audio-steganography" for f in findings)


# --- Finding 7: Miner corroboration & strict model-header mismatch ---

class TestFinding7MinerCorroboration:
    def test_single_donate_level_flag_alone_is_not_critical(self, tmp_path):
        f = _scan_bin(tmp_path, "glossary-tool", _elf(b"CLI flag: " + _j("--donate", "-level")))
        assert f and f[0].category == "cryptominer"
        assert f[0].severity != "critical"

    def test_name_only_elf_plus_sibling_stratum_json_raises_to_critical(self, tmp_path):
        (tmp_path / "config.json").write_text(
            '{"pools": [{"url": "' + _j("stra", "tum+tcp://pool.example:3333").decode() + '"}]}',
            encoding="utf-8",
        )
        f = _scan_bin(tmp_path, "worker", _elf(_j("xm", "rig")))
        assert f and f[0].category == "cryptominer" and f[0].severity == "critical"

    def test_weak_markers_with_strict_model_mismatch_keeps_critical(self, tmp_path):
        f = _scan_bin(tmp_path, "weights.gguf", _elf(_j("rand", "omx ", "crypto", "night")))
        assert any(x.severity == "critical" for x in f), f"Expected CRITICAL, got {f}"


# --- Finding 8: Simple literal bindings for stdin input ---

class TestFinding8LiteralStdinBindings:
    def test_named_empty_bytes_input_stays_quiet(self, tmp_path):
        src = (
            "import subprocess, sys\n"
            "data = b''\n"
            "subprocess.run([sys.executable, '-'], input=data)\n"
        )
        hits = [f for f in _scan_py(tmp_path, src) if "stdin" in f.title]
        assert hits == []

    def test_reassigned_to_dynamic_input_stays_high(self, tmp_path):
        src = (
            "import subprocess, sys\n"
            "data = b''\n"
            "data = fetch()\n"
            "subprocess.run([sys.executable, '-'], input=data)\n"
        )
        hits = [f for f in _scan_py(tmp_path, src) if "stdin" in f.title]
        assert hits and hits[0].severity == "high"


# --- Finding 9: Version suffix alone is not model context ---

class TestFinding9VersionSuffixContext:
    def test_firmware_v2_bin_stays_quiet(self, tmp_path):
        assert _scan_bin(tmp_path, "firmware-v2.bin", _elf()) == []

    def test_models_dir_firmware_v2_bin_still_high(self, tmp_path):
        f = _scan_bin(tmp_path, "models/firmware-v2.bin", _elf())
        assert f and f[0].severity == "high"


# --- Finding 10: Directory inventory cached once per directory ---

class TestFinding10DirectoryCache:
    def test_16_bin_files_list_directory_at_most_once_for_context(self, tmp_path, monkeypatch):
        for i in range(16):
            (tmp_path / f"blob_{i}.bin").write_bytes(b"DATA" + bytes(32))
        real_listdir = os.listdir
        calls = {"n": 0}
        target_dir = os.path.realpath(str(tmp_path))

        def counting_listdir(path="."):
            if os.path.realpath(str(path)) == target_dir:
                calls["n"] += 1
            return real_listdir(path)

        monkeypatch.setattr(os, "listdir", counting_listdir)
        scan_binary.scan_headers(str(tmp_path))
        # At most 1 listing from walk_aux/os.walk (if any) + 1 cached directory context lookup.
        assert calls["n"] <= 2, f"Expected <=2 listdir calls, got {calls['n']}"
