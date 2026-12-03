"""Tests for executables posing as AI model files and miner-marked binaries.

All fixtures are built at runtime from a bare ELF/PE header plus marker text.
None of them is a real program or miner, and no marker is written out whole in
this file (antivirus tools flag some of those names).
"""

import os
import struct

import pytest

import scan_binary as scanner


def _j(*parts):
    return "".join(parts).encode("ascii")


ELF_HEADER = b"\x7fELF\x02\x01\x01" + bytes(9) + b"\x02\x00\x3e\x00" + bytes(40)


def _elf(extra=b"", pad=2048):
    return ELF_HEADER + bytes(pad) + extra


def _pe(extra=b""):
    dos = bytearray(64)
    dos[0:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, 0x40)
    return bytes(dos) + b"PE\x00\x00" + bytes(64) + extra


def _scan(tmp_path, name, data):
    p = tmp_path / name
    p.write_bytes(data)
    return scanner.scan_model_masquerade(str(p), name)


def test_miner_named_like_model_is_critical(tmp_path):
    f = _scan(tmp_path, "qwen-7b", _elf(_j("supr", "miner/1.9.64 neb-datasets.bin")))
    assert len(f) == 1
    assert f[0].severity == "critical" and f[0].category == "cryptominer"
    assert "model" in f[0].description.lower()


def test_second_miner_family_detected(tmp_path):
    f = _scan(tmp_path, "kimi-k3", _elf(_j("Cava", "Miner mines a share of the time")))
    assert [x.severity for x in f] == ["critical"]


def test_miner_marker_found_deep_in_large_file(tmp_path):
    # Marker beyond the first chunk boundary and straddling it.
    chunk = scanner._SCAN_CHUNK
    marker = _j("xm", "rig")
    data = _elf(pad=chunk - len(ELF_HEADER) - 2) + marker + bytes(100)
    f = _scan(tmp_path, "worker", data)
    assert any(x.category == "cryptominer" for x in f)


def test_pe_miner_without_model_name_is_critical(tmp_path):
    f = _scan(tmp_path, "svc.exe", _pe(_j("stra", "tum+tcp://pool.example:3333")))
    assert [x.category for x in f] == ["cryptominer"]


def test_elf_with_weight_extension_is_critical(tmp_path):
    f = _scan(tmp_path, "model.gguf", _elf())
    assert f and f[0].severity == "critical" and f[0].category == "model-masquerade"


def test_elf_dot_bin_is_high(tmp_path):
    f = _scan(tmp_path, "weights.bin", _elf())
    assert f and f[0].severity == "high"


def test_elf_with_model_family_name_only_is_medium(tmp_path):
    f = _scan(tmp_path, "llama-7b", _elf())
    assert f and f[0].severity == "medium"


def test_upx_packed_model_named_elf_adds_packed_finding(tmp_path):
    f = _scan(tmp_path, "gemma-2b", _elf(_j("UP", "X!")))
    assert {x.title for x in f} >= {"Packed executable posing as an AI model file"}


def test_plain_extensionless_elf_is_clean(tmp_path):
    assert _scan(tmp_path, "mytool", _elf()) == []


def test_plain_elf_with_one_weak_word_is_clean(tmp_path):
    assert _scan(tmp_path, "bench", _elf(_j("rand", "omx"))) == []


def test_real_weights_are_clean(tmp_path):
    # GGUF / safetensors-style data files, even with a miner word in metadata.
    assert _scan(tmp_path, "model.gguf", b"GGUF" + bytes(100) + _j("xm", "rig")) == []
    assert _scan(tmp_path, "qwen-7b.safetensors", struct.pack("<Q", 2) + b"{}" + bytes(64)) == []


def test_text_named_like_model_is_clean(tmp_path):
    assert _scan(tmp_path, "qwen-7b", b"# notes about the model\n") == []
    assert _scan(tmp_path, "llama.py", b"#!/usr/bin/env python3\nprint(1)\n") == []


def test_bare_mz_without_pe_header_is_clean(tmp_path):
    assert _scan(tmp_path, "qwen.bin", b"MZ" + bytes(200)) == []


def test_name_token_not_substring(tmp_path):
    assert _scan(tmp_path, "bertrand", _elf()) == []


def test_main_not_blocked_by_size_cap(tmp_path, monkeypatch, capsys):
    """The CLI walk must reach files above the normal scanner size cap."""
    p = tmp_path / "qwen-7b"
    p.write_bytes(_elf(_j("supr", "miner/1.9"), pad=11 * 1024 * 1024))
    import sys
    monkeypatch.setattr(sys, "argv", ["scan_binary.py", str(tmp_path), "--format", "json"])
    scanner.main()
    out = capsys.readouterr().out
    assert "cryptominer" in out.lower()


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="no FIFOs on this platform")
def test_fifo_is_skipped_without_blocking(tmp_path):
    fifo = tmp_path / "qwen-7b"
    os.mkfifo(str(fifo))
    assert scanner.scan_model_masquerade(str(fifo), "qwen-7b") == []


def test_utf16_marker_detected(tmp_path):
    f = _scan(tmp_path, "worker.exe", _pe(_j("xm", "rig").decode().encode("utf-16-le")))
    assert [x.category for x in f] == ["cryptominer"]


def test_name_variants_with_digits_and_separators(tmp_path):
    for n in ("qwen2.5-7b", "Qwen_7B", "gemma3", "llama-3.1-8b-instruct"):
        f = _scan(tmp_path, n, _elf())
        assert f and f[0].severity == "medium", n


def test_double_extension_executable(tmp_path):
    f = _scan(tmp_path, "model.gguf.exe", _pe())
    assert f and f[0].severity == "critical"
    f = _scan(tmp_path, "qwen-7b.exe", _pe())
    assert f and f[0].severity == "medium"


def test_unrelated_names_stay_clean(tmp_path):
    for n in ("albert", "bertrand", "modelview", "mytool.exe", "libfoo.so"):
        assert _scan(tmp_path, n, _elf()) == [], n


def test_weak_markers_alone_are_high_not_critical(tmp_path):
    f = _scan(tmp_path, "wallet", _elf(_j("rand", "omx ", "crypto", "night")))
    assert [x.severity for x in f] == ["high"]
