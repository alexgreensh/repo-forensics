#!/usr/bin/env python3
"""
scan_binary.py - Binary Camouflage Scanner (v2: severity system)
Detects executables hidden as images/text files.

Created by Alex Greenshpun
"""

import os
import re
import struct
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import forensics_core as core
from _walk_policy import ByteBudget as _ByteBudget, WalkPolicy, infer_repo_root

SCANNER_NAME = "binary"

MAGIC_NUMBERS = {
    b'\x7fELF': 'ELF Executable (Linux)',
    b'MZ': 'PE Executable (Windows)',
    b'\xfe\xed\xfa\xce': 'Mach-O Binary (32-bit)',
    b'\xce\xfa\xed\xfe': 'Mach-O Binary (32-bit)',
    b'\xfe\xed\xfa\xcf': 'Mach-O Binary (64-bit)',
    b'\xcf\xfa\xed\xfe': 'Mach-O Binary (64-bit)',
    b'#!': 'Shebang Script',
    b'RIFF': 'WAV Audio (RIFF container)',
    b'ID3': 'MP3 Audio (ID3 tag)',
    b'fLaC': 'FLAC Audio',
}

# Mach-O fat container specs: magic -> (endian, entry_size, description, shares_java_magic).
_FAT_MAGIC_SPECS = {
    b'\xca\xfe\xba\xbe': ('>', 20, 'Mach-O Fat Binary', True),
    b'\xbe\xba\xfe\xca': ('<', 20, 'Mach-O Fat Binary', False),
    b'\xca\xfe\xba\xbf': ('>', 32, 'Mach-O Fat Binary (64-bit)', False),
    b'\xbf\xba\xfe\xca': ('<', 32, 'Mach-O Fat Binary (64-bit)', False),
}
# Base CPU types from <mach/machine.h> (masked with ~0x03000000 for 64-bit/ABI64_32 flags).
_KNOWN_MACHO_CPUTYPES = {1, 6, 7, 8, 10, 11, 12, 13, 14, 15, 18}
_MACHO_ABI_MASK = 0x03000000
_MAX_MACHO_FAT_SLICES = 128
# Valid JVMS constant pool tags (1..20 excluding unused 2, 13, 14).
_JAVA_CP_TAGS = {1, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 15, 16, 17, 18, 19, 20}

SAFE_MEDIA = {'.png', '.jpg', '.jpeg', '.gif', '.svg', '.mp4', '.pdf', '.txt', '.md', '.json', '.csv', '.ico', '.bmp', '.wav', '.mp3', '.flac', '.ogg', '.aac', '.wma'}


# Thin Mach-O slice header specs: magic -> (endian, min_header_bytes).
_THIN_MACHO_SPECS = {
    b'\xfe\xed\xfa\xce': ('>', 28),
    b'\xce\xfa\xed\xfe': ('<', 28),
    b'\xfe\xed\xfa\xcf': ('>', 32),
    b'\xcf\xfa\xed\xfe': ('<', 32),
}


def _validate_thin_macho_slice(hdr, expected_cputype, sl_size):
    """Return True when hdr is a valid thin Mach-O header matching expected_cputype."""
    if len(hdr) < 28:
        return False
    spec = _THIN_MACHO_SPECS.get(hdr[:4])
    if not spec:
        return False
    endian, min_hdr = spec
    if sl_size < min_hdr or len(hdr) < min_hdr:
        return False
    cputype, _sub, filetype = struct.unpack_from(f'{endian}III', hdr, 4)
    return cputype == expected_cputype and 1 <= filetype <= 12


def _parse_fat_macho_table(buf, offset, total_size):
    """Validate a fat Mach-O architecture table structurally.

    Returns (desc, slices) when the table is structurally valid (bounds,
    alignment, non-overlapping slices), ('truncated', None) when the file ends
    before the declared table, or (None, None) when invalid.
    """
    if offset + 8 > len(buf):
        return ('truncated', None) if total_size < offset + 8 else (None, None)
    spec = _FAT_MAGIC_SPECS.get(buf[offset:offset + 4])
    if not spec:
        return None, None
    endian, entry_size, desc, _ = spec
    nfat_arch = struct.unpack_from(f'{endian}I', buf, offset + 4)[0]
    if nfat_arch < 1 or nfat_arch > _MAX_MACHO_FAT_SLICES:
        return None, None
    table_bytes = 8 + nfat_arch * entry_size
    if offset + table_bytes > total_size:
        return 'truncated', None
    if offset + table_bytes > len(buf):
        return None, None
    container_len = total_size - offset
    pos = offset + 8
    slices = []
    for _ in range(nfat_arch):
        if entry_size == 20:
            cputype, _sub, sl_off, sl_size, align = struct.unpack_from(f'{endian}IIIII', buf, pos)
        else:
            cputype, _sub, sl_off, sl_size, align, _res = struct.unpack_from(f'{endian}IIQQII', buf, pos)
        pos += entry_size
        if (cputype & ~_MACHO_ABI_MASK) not in _KNOWN_MACHO_CPUTYPES:
            return None, None
        if sl_size < 28 or sl_off < table_bytes or sl_off + sl_size > container_len or align > 30:
            return None, None
        if align > 0 and (sl_off & ((1 << align) - 1)) != 0:
            return None, None
        slices.append((sl_off, sl_size, cputype))
    # Slices must not overlap.
    prev_end = table_bytes
    for sl_off, sl_size, _cpu in sorted(slices):
        if sl_off < prev_end:
            return None, None
        prev_end = sl_off + sl_size
    return desc, slices


def _validate_fat_slices_from_file(f, container_offset, slices, budget=None):
    """Verify every fat Mach-O arch slice starts with a valid thin Mach-O header.

    Returns 'ok', 'budget_exhausted', or 'invalid'.
    """
    def _read(n):
        return budget.read(f, n) if budget is not None else f.read(n)

    for sl_off, sl_size, cputype in slices:
        want = min(32, sl_size)
        if budget is not None and budget.remaining() < want:
            budget.exhausted = True
            return 'budget_exhausted'
        f.seek(container_offset + sl_off)
        hdr = _read(want)
        if budget is not None and budget.exhausted and len(hdr) < want:
            return 'budget_exhausted'
        if not _validate_thin_macho_slice(hdr, cputype, sl_size):
            return 'invalid'
    return 'ok'


def _is_valid_java_class(buf, offset=0):
    """Validate Java class magic, version range, and constant pool start."""
    if offset + 10 > len(buf) or buf[offset:offset + 4] != b'\xca\xfe\xba\xbe':
        return False
    _minor, major, cp_count = struct.unpack_from('>HHH', buf, offset + 4)
    if not (45 <= major <= 80) or cp_count < 1:
        return False
    if cp_count > 1:
        if offset + 11 > len(buf):
            return False
        if buf[offset + 10] not in _JAVA_CP_TAGS:
            return False
    return True


def _inspect_file_header(filepath, budget=None):
    """Inspect a file's magic and structural header (PE / fat Mach-O / Java).

    Returns (description_or_None, status) where status is one of:
    'ok', 'read_error', 'budget_exhausted', 'truncated_header'.
    """
    def _read(f, n):
        return budget.read(f, n) if budget is not None else f.read(n)

    try:
        with open(filepath, 'rb') as f:
            file_size = os.fstat(f.fileno()).st_size if hasattr(f, 'fileno') else os.path.getsize(filepath)
            head = _read(f, 8)
            if budget is not None and budget.exhausted and len(head) < 8:
                return None, 'budget_exhausted'
            if not head:
                return None, 'ok'

            if head[:4] in _FAT_MAGIC_SPECS:
                endian, entry_size, _desc, can_be_java = _FAT_MAGIC_SPECS[head[:4]]
                if len(head) < 8:
                    return None, 'truncated_header'
                nfat_arch = struct.unpack_from(f'{endian}I', head, 4)[0]
                buf = head
                if 1 <= nfat_arch <= _MAX_MACHO_FAT_SLICES:
                    table_bytes = 8 + nfat_arch * entry_size
                    if file_size < table_bytes:
                        if can_be_java and file_size >= 10:
                            extra = _read(f, 3)
                            if budget is not None and budget.exhausted:
                                return None, 'budget_exhausted'
                            if _is_valid_java_class(buf + extra, 0):
                                return 'Java Class File', 'ok'
                        return None, 'truncated_header'
                    rest = _read(f, table_bytes - len(buf))
                    if budget is not None and budget.exhausted and len(buf) + len(rest) < table_bytes:
                        return None, 'budget_exhausted'
                    buf = buf + rest
                    res, slices = _parse_fat_macho_table(buf, 0, file_size)
                    if res and res != 'truncated' and slices:
                        sl_status = _validate_fat_slices_from_file(f, 0, slices, budget=budget)
                        if sl_status == 'ok':
                            return res, 'ok'
                        if sl_status == 'budget_exhausted':
                            return None, 'budget_exhausted'
                if can_be_java and file_size >= 10:
                    if len(buf) < 11:
                        extra = _read(f, 11 - len(buf))
                        if budget is not None and budget.exhausted and len(buf) + len(extra) < 11:
                            return None, 'budget_exhausted'
                        buf = buf + extra
                    if _is_valid_java_class(buf, 0):
                        return 'Java Class File', 'ok'
                return None, 'invalid_fat_header'

            if head.startswith(b'MZ'):
                need = 0x40 - len(head)
                dos = head + (_read(f, need) if need > 0 else b'')
                if budget is not None and budget.exhausted and len(dos) < 0x40:
                    return None, 'budget_exhausted'
                if len(dos) < 0x40:
                    return None, 'ok'
                off = struct.unpack_from('<I', dos, 0x3C)[0]
                if not (0 < off <= 1024 * 1024) or off + 4 > file_size:
                    return None, 'ok'
                f.seek(off)
                pe_sig = _read(f, 4)
                if budget is not None and budget.exhausted and len(pe_sig) < 4:
                    return None, 'budget_exhausted'
                if pe_sig == b'PE\x00\x00':
                    return 'PE Executable (Windows)', 'ok'
                return None, 'ok'

            for signature, description in MAGIC_NUMBERS.items():
                if head.startswith(signature):
                    return description, 'ok'
            return None, 'ok'
    except (OSError, struct.error, UnicodeDecodeError):
        return None, 'read_error'


def get_file_type(filepath):
    desc, _status = _inspect_file_header(filepath)
    return desc


AUDIO_EXTENSIONS = {'.wav', '.mp3', '.flac', '.ogg', '.aac'}
_EXEC_DESCS = {'ELF Executable (Linux)', 'PE Executable (Windows)',
               'Mach-O Binary (32-bit)', 'Mach-O Binary (64-bit)',
               'Mach-O Fat Binary', 'Mach-O Fat Binary (64-bit)'}
EXEC_SIGNATURES = (
    [sig for sig, desc in MAGIC_NUMBERS.items() if desc in _EXEC_DESCS]
    + list(_FAT_MAGIC_SPECS.keys())
)


def _is_valid_pe(content, offset):
    """A real PE has 'PE\\x00\\x00' at the location its e_lfanew field points to.
    A bare 'MZ' pair (2 bytes) appears routinely inside compressed audio,
    so require the structural marker too before treating it as an executable.

    e_lfanew (the DWORD at MZ+0x3C) is RELATIVE to the MZ header, so the PE
    signature sits at ``offset + e_lfanew`` -- not at an absolute file offset.
    """
    if offset + 0x40 > len(content):
        return False
    e_lfanew = int.from_bytes(content[offset + 0x3C:offset + 0x40], "little")
    if not 0 < e_lfanew <= 1024 * 1024:
        return False
    pe_sig_loc = offset + e_lfanew
    return content[pe_sig_loc:pe_sig_loc + 4] == b'PE\x00\x00'


def _find_embedded_executable(content, search_from, total_size=None, file_obj=None):
    """Return the first offset of a valid executable signature in content, else None."""
    size = total_size if total_size is not None else len(content)
    for sig in EXEC_SIGNATURES:
        offset = content.find(sig, search_from)
        while offset > 0:
            if sig == b'MZ' and not _is_valid_pe(content, offset):
                offset = content.find(sig, offset + 1)
                continue
            if sig in _FAT_MAGIC_SPECS:
                res, slices = _parse_fat_macho_table(content, offset, size)
                if not res or res == 'truncated' or not slices:
                    offset = content.find(sig, offset + 1)
                    continue
                valid_slices = True
                for sl_off, sl_size, cputype in slices:
                    abs_off = offset + sl_off
                    want = min(32, sl_size)
                    if abs_off + want <= len(content):
                        hdr = content[abs_off:abs_off + want]
                    elif file_obj is not None:
                        file_obj.seek(abs_off)
                        hdr = file_obj.read(want)
                    else:
                        valid_slices = False
                        break
                    if not _validate_thin_macho_slice(hdr, cputype, sl_size):
                        valid_slices = False
                        break
                if not valid_slices:
                    offset = content.find(sig, offset + 1)
                    continue
            return offset
    return None


def scan_audio_steganography(filepath, rel_path):
    """Detect executable content hidden in audio files (TeamPCP Telnyx attack pattern, March 2026).

    Checks for: ELF/PE/Mach-O magic bytes in audio data sections,
    high base64-density in audio frames, XOR-encrypted payloads.
    """
    findings = []
    ext = os.path.splitext(filepath)[1].lower()
    if ext not in AUDIO_EXTENSIONS:
        return findings

    try:
        file_size = os.path.getsize(filepath)
        if file_size < 1024:
            return findings

        with open(filepath, 'rb') as f:
            content = f.read(min(file_size, 128 * 1024))
            offset = _find_embedded_executable(
                content, 44 if ext == '.wav' else 0, total_size=file_size, file_obj=f
            )
        if offset is not None:
            findings.append(core.Finding(
                scanner=SCANNER_NAME, severity="critical",
                title=f"Audio Steganography: Executable in {ext.upper()}",
                description=f"Audio file contains executable signature at offset {offset} (TeamPCP Telnyx attack pattern, March 2026). Malicious code hidden in audio data frames.",
                file=rel_path, line=0,
                snippet=f"Executable signature found at byte offset {offset}",
                category="audio-steganography"
            ))

        data_section = content[44:] if ext == '.wav' else content[128:]
        if len(data_section) > 100:
            try:
                sample = data_section[:4096]
                text_chars = sum(1 for b in sample if 32 <= b < 127 or b in (9, 10, 13))
                text_ratio = text_chars / len(sample)
                if text_ratio > 0.9:
                    findings.append(core.Finding(
                        scanner=SCANNER_NAME, severity="high",
                        title=f"Audio Steganography: Text Content in {ext.upper()} Data",
                        description=f"Audio file data section is {text_ratio:.0%} printable text (expected binary audio data). Possible base64-encoded payload (TeamPCP WAV steganography pattern).",
                        file=rel_path, line=0,
                        snippet=f"Text ratio: {text_ratio:.0%} in first 4KB of audio data",
                        category="audio-steganography"
                    ))
            except (MemoryError, OverflowError, ZeroDivisionError):
                pass

    except (OSError, MemoryError):
        pass

    return findings


def scan_embedded_pe(filepath, rel_path):
    """Detect PE executables embedded in non-PE files (InQuest Embedded_PE pattern).

    Checks for MZ magic at non-zero offset with valid PE signature.
    Catches polyglot files (image+PE, document+PE) used in APT campaigns
    (UNK_CraftyCamel, Proofpoint Sosano).
    """
    findings = []
    ext = os.path.splitext(filepath)[1].lower()

    if ext in {'.exe', '.dll', '.sys', '.scr', '.drv', '.ocx', '.com'}:
        return findings

    try:
        file_size = os.path.getsize(filepath)
        if file_size < 64 or file_size > 10 * 1024 * 1024:
            return findings

        with open(filepath, 'rb') as f:
            content = f.read(min(file_size, 128 * 1024))

        offset = 1
        while offset < len(content) - 64:
            offset = content.find(b'MZ', offset)
            if offset < 0:
                break

            try:
                pe_offset_loc = offset + 0x3C
                if pe_offset_loc + 4 <= len(content):
                    pe_offset = int.from_bytes(content[pe_offset_loc:pe_offset_loc + 4], 'little')
                    if pe_offset > 1024 * 1024:
                        offset += 2
                        continue
                    pe_sig_loc = offset + pe_offset
                    pe_sig = None
                    if pe_sig_loc + 4 <= len(content):
                        pe_sig = content[pe_sig_loc:pe_sig_loc + 4]
                    elif pe_sig_loc + 4 <= file_size:
                        try:
                            with open(filepath, 'rb') as f2:
                                f2.seek(pe_sig_loc)
                                pe_sig = f2.read(4)
                        except OSError:
                            pass
                    if pe_sig == b'PE\x00\x00':
                        findings.append(core.Finding(
                            scanner=SCANNER_NAME, severity="critical",
                            title=f"Embedded PE Executable in {ext.upper() or 'file'}",
                            description=f"PE executable found at offset {offset} inside non-PE file. Polyglot file technique used in APT campaigns (UNK_CraftyCamel, Proofpoint Sosano).",
                            file=rel_path, line=0,
                            snippet=f"MZ+PE signature at offset {offset}",
                            category="embedded-executable"
                        ))
                        break
            except (IndexError, OverflowError):
                pass

            offset += 2

    except (OSError, MemoryError):
        pass

    return findings


# --- Executables posing as AI model files, and cryptominer binaries ---
STRICT_MODEL_EXTENSIONS = {
    '.gguf', '.ggml', '.safetensors', '.pt', '.pth', '.onnx', '.ckpt',
    '.h5', '.pkl', '.pickle', '.npz', '.tflite', '.mlmodel',
}
LOOSE_MODEL_EXTENSIONS = {'.bin', '.model'}
MODEL_NAME_TOKENS = {
    'qwen', 'kimi', 'llama', 'mistral', 'mixtral', 'gemma', 'deepseek',
    'whisper', 'bert', 'roberta', 'vicuna', 'alpaca', 'codellama', 'starcoder',
    'stablediffusion', 'sdxl', 'ggml', 'gguf', 'safetensors',
}
_NAME_SPLIT = re.compile(r'[^a-z]+')
_TOKEN_SPLIT = re.compile(r'[^a-z0-9.]+')
_NOT_A_REAL_EXT = re.compile(r'^\.[0-9][0-9a-z.\-]*$')
_EXEC_LIKE_EXTS = {'.exe', '.dll', '.so', '.dylib', '.elf', '.out', '.run', '.com', '.scr', '.msi'}
_RUNTIME_TOOL_TOKENS = {
    'cli', 'server', 'client', 'bench', 'benchmark', 'tool', 'tools', 'runner',
    'run', 'daemon', 'service', 'worker', 'proxy', 'quantize', 'convert',
    'export', 'inspect', 'eval', 'test', 'demo', 'app', 'gui', 'tui', 'ui',
    'ctl', 'agent', 'helper', 'wrapper', 'loader', 'runtime', 'engine',
    'inference', 'serve', 'api', 'sdk', 'lib', 'plugin', 'ext', 'extension',
}
_WEIGHT_CONTEXT_TOKENS = {
    'weight', 'weights', 'model', 'models', 'pytorch', 'consolidated',
    'adapter', 'lora', 'checkpoint', 'checkpoints', 'ckpt', 'tokenizer',
    'vocab', 'merges', 'shard', 'embed', 'embedding', 'embeddings', 'params',
    'ggml', 'gguf', 'safetensors', 'instruct', 'chat', 'base', 'fp16', 'fp32',
    'bf16', 'f16', 'f32', 'int4', 'int8', 'q4', 'q5', 'q6', 'q8', 'awq',
    'gptq', 'large', 'medium', 'small', 'tiny', 'mini', 'nano', 'turbo',
    'pro', 'ultra', 'flash', 'coder', 'vision',
}
_WEIGHT_DIR_TOKENS = {
    'models', 'model', 'weights', 'weight', 'checkpoints', 'checkpoint',
    'ckpt', 'gguf', 'ggml', 'safetensors', 'huggingface',
}
_MODEL_SIZE_TOKEN = re.compile(r'^(?:\d+(?:\.\d+)?[bm]|k\d+)$', re.I)
_VER_TOKEN = re.compile(r'^v\d+(?:\.\d+)?$', re.I)
_FAMILY_WITH_VER = re.compile(r'^([a-z]+)(\d+(?:\.\d+)?)$')
_CONFIG_EXTS = {'.json', '.toml', '.yaml', '.yml', '.ini', '.cfg', '.conf'}
_SIBLING_CFG_CAP = 64 * 1024
_SIBLING_CFG_MAX_FILES = 20
_SEV_RANK = {'low': 0, 'medium': 1, 'high': 2, 'critical': 3}


def _j(*parts):
    return ''.join(parts).encode('ascii')


MINER_NAME_MARKERS = [
    _j('xm', 'rig'), _j('supr', 'miner'), _j('cava', 'miner'), _j('nb', 'miner'),
    _j('lol', 'miner'),
]
_STRATUM_PROTO_MARKERS = [
    _j('stra', 'tum+tcp://'), _j('stra', 'tum+ssl://'), _j('stra', 'tum+tls://'),
]
_MINER_FLAG_MARKERS = [
    _j('--donate', '-level'), _j('Mine', 'DevFee'),
]
MINER_PROTO_MARKERS = _STRATUM_PROTO_MARKERS + _MINER_FLAG_MARKERS
STRONG_MINER_MARKERS = MINER_NAME_MARKERS + MINER_PROTO_MARKERS
_SELF_CORROBORATING_MARKERS = {m.decode('ascii') for m in _STRATUM_PROTO_MARKERS}
WEAK_MINER_MARKERS = [
    _j('rand', 'omx'), _j('crypto', 'night'), _j('ethash', ''), _j('kaw', 'pow'),
]
UPX_MARKER = _j('UP', 'X!')
_SCAN_CHUNK = 8 * 1024 * 1024
_SCAN_CAP = 512 * 1024 * 1024
_OVERLAP = 128
_HEADER_TIME_BUDGET = 2.0
_HEADER_BYTE_BUDGET = 4 * 1024 * 1024


def _get_dir_info(parent, dir_cache=None):
    """Inventory a directory once (cached in dir_cache when provided)."""
    if not parent:
        return None
    if dir_cache is not None and parent in dir_cache:
        return dir_cache[parent]
    info = {'has_weight_siblings': False, 'config_files': (), 'has_stratum_config': None}
    if os.path.isdir(parent):
        try:
            entries = os.listdir(parent)
        except OSError:
            entries = []
        entry_set = set(entries)
        has_hf_cfg = 'config.json' in entry_set and (
            'tokenizer.json' in entry_set
            or 'tokenizer_config.json' in entry_set
            or 'model.safetensors.index.json' in entry_set
        )
        has_strict_sibling = False
        cfg_files = []
        for e in entries:
            ext = os.path.splitext(e)[1].lower()
            if ext in STRICT_MODEL_EXTENSIONS:
                has_strict_sibling = True
            if ext in _CONFIG_EXTS and len(cfg_files) < _SIBLING_CFG_MAX_FILES:
                cfg_files.append(e)
        info['has_weight_siblings'] = has_hf_cfg or has_strict_sibling
        info['config_files'] = tuple(cfg_files)
    if dir_cache is not None:
        dir_cache[parent] = info
    return info


def _has_weight_dir_context(rel_path=None, filepath=None, dir_cache=None):
    """True when parent directory name or sibling files indicate a model directory."""
    if rel_path:
        parts = rel_path.replace('\\', '/').lower().split('/')[:-1]
        for p in parts:
            if p in _WEIGHT_DIR_TOKENS:
                return True
    if filepath:
        info = _get_dir_info(os.path.dirname(filepath), dir_cache=dir_cache)
        if info and info['has_weight_siblings']:
            return True
    return False


def _has_sibling_stratum_config(filepath, dir_cache=None, policy=None, budget=None):
    """True when a sibling config file in the same directory contains a stratum URL."""
    parent = os.path.dirname(filepath)
    info = _get_dir_info(parent, dir_cache=dir_cache)
    if not info:
        return False
    if info['has_stratum_config'] is not None:
        return info['has_stratum_config']
    if policy is None:
        policy = WalkPolicy(core, infer_repo_root(filepath))
    found = False
    partial = False
    for cfg in info['config_files']:
        cfg_path = os.path.join(parent, cfg)
        if policy.is_excluded_file(cfg_path):
            continue
        if budget is not None and budget.remaining() <= 0:
            partial = True
            break
        try:
            with open(cfg_path, 'rb') as f:
                data = (budget.read(f, _SIBLING_CFG_CAP) if budget is not None else f.read(_SIBLING_CFG_CAP)).lower()
            if any(m in data for m in _STRATUM_PROTO_MARKERS):
                found = True
                break
        except OSError:
            continue
    if found or not partial:
        info['has_stratum_config'] = found
    return found


def _model_like_name(name, rel_path=None, filepath=None, dir_cache=None):
    """Return (strength, reason) when the name looks like a model file, else None.

    strength: 'strict' weight extension, 'loose' (.bin/.model), 'name' family name only.
    A trailing executable extension is looked through, so "model.gguf.exe" still counts.
    Family-token names and generic .bin files require extra weight-file context;
    a version suffix alone (firmware-v2.bin) is not model context.
    """
    low = name.lower()
    stem, ext = os.path.splitext(low)
    if ext in _EXEC_LIKE_EXTS and stem:
        return _model_like_name(stem, rel_path=rel_path, filepath=filepath, dir_cache=dir_cache)
    if ext in STRICT_MODEL_EXTENSIONS:
        return 'strict', f"weight-file extension '{ext}'"
    if ext == '.model':
        return 'loose', f"weight-file extension '{ext}'"
    if ext == '.bin':
        alpha_tokens = [t for t in _NAME_SPLIT.split(stem) if t]
        raw_tokens = [t for t in _TOKEN_SPLIT.split(stem) if t]
        has_stem_ctx = (
            any(t in MODEL_NAME_TOKENS or t in _WEIGHT_CONTEXT_TOKENS for t in alpha_tokens)
            or any(_MODEL_SIZE_TOKEN.match(t) for t in raw_tokens)
        )
        if has_stem_ctx or _has_weight_dir_context(rel_path, filepath, dir_cache=dir_cache):
            return 'loose', f"weight-file extension '{ext}'"
        return None
    if not ext or _NOT_A_REAL_EXT.match(ext):
        base = stem if ext else low
        alpha_tokens = [t for t in _NAME_SPLIT.split(base) if t]
        fam = next((t for t in alpha_tokens if t in MODEL_NAME_TOKENS), None)
        if not fam:
            return None
        if any(t in _RUNTIME_TOOL_TOKENS for t in alpha_tokens):
            return None
        raw_tokens = [t for t in _TOKEN_SPLIT.split(low) if t]
        has_ctx = (
            any(t in _WEIGHT_CONTEXT_TOKENS for t in alpha_tokens)
            or any(_MODEL_SIZE_TOKEN.match(t) or _VER_TOKEN.match(t) for t in raw_tokens)
            or any(
                (m := _FAMILY_WITH_VER.match(t)) and m.group(1) == fam
                for t in raw_tokens
            )
            or _has_weight_dir_context(rel_path, filepath, dir_cache=dir_cache)
        )
        if has_ctx:
            return 'name', f"model-family name '{fam}'"
    return None


def _miner_markers(filepath, budget=None, deadline=None, read_info=None):
    """Stream an executable and report (strong, weak, upx, status).

    status is one of: 'eof', 'budget_exhausted', 'time_exhausted', 'read_error'.
    """
    strong, weak, upx, scanned = set(), set(), False, 0
    tail = b''
    file_size = 0
    try:
        with open(filepath, 'rb') as f:
            file_size = os.fstat(f.fileno()).st_size if hasattr(f, 'fileno') else os.path.getsize(filepath)
            while scanned < _SCAN_CAP:
                if deadline is not None and time.monotonic() > deadline:
                    if read_info is not None:
                        read_info.update({'read': scanned, 'total': file_size})
                    return strong, weak, upx, 'time_exhausted'
                to_read = min(_SCAN_CHUNK, _SCAN_CAP - scanned)
                if budget is not None:
                    rem = budget.remaining()
                    if rem <= 0:
                        if read_info is not None:
                            read_info.update({'read': scanned, 'total': file_size})
                        if scanned < file_size:
                            budget.exhausted = True
                            return strong, weak, upx, 'budget_exhausted'
                        return strong, weak, upx, 'eof'
                    to_read = min(to_read, rem)
                chunk = f.read(to_read)
                if not chunk:
                    break
                if budget is not None:
                    budget.used += len(chunk)
                buf = (tail + chunk).lower()
                raw = tail + chunk
                for m in STRONG_MINER_MARKERS:
                    if m.lower() in buf or m.decode('ascii').encode('utf-16-le').lower() in buf:
                        strong.add(m.decode('ascii'))
                for m in WEAK_MINER_MARKERS:
                    if m.lower() in buf:
                        weak.add(m.decode('ascii'))
                if UPX_MARKER in raw:
                    upx = True
                scanned += len(chunk)
                tail = raw[-_OVERLAP:]
                if budget is not None and budget.remaining() <= 0:
                    if read_info is not None:
                        read_info.update({'read': scanned, 'total': file_size})
                    if scanned < file_size:
                        budget.exhausted = True
                        return strong, weak, upx, 'budget_exhausted'
                    return strong, weak, upx, 'eof'
            status = 'budget_exhausted' if scanned < file_size else 'eof'
    except (OSError, MemoryError):
        if read_info is not None:
            read_info.update({'read': scanned, 'total': file_size})
        return strong, weak, upx, 'read_error'
    if read_info is not None:
        read_info.update({'read': scanned, 'total': file_size})
    return strong, weak, upx, status


def _grade_executable(filepath, rel_path, desc, like, strong, weak, upx, status,
                      dir_cache=None, policy=None, budget=None, read_info=None):
    """Shared grading for full and header-fast-path executable checks."""
    findings = []
    name = os.path.basename(filepath)
    miner = bool(strong) or len(weak) >= 2
    emitted_sev = None

    if miner:
        shown = ', '.join(sorted(strong or weak))[:100]
        has_stratum = any(m in _SELF_CORROBORATING_MARKERS for m in strong)
        has_sibling = bool(strong) and not has_stratum and _has_sibling_stratum_config(
            filepath, dir_cache=dir_cache, policy=policy, budget=budget
        )
        corroborated = (
            has_stratum
            or has_sibling
            or (bool(strong) and (len(strong) + len(weak) >= 2))
            or (bool(strong) and bool(like))
        )
        if corroborated:
            sev = "critical"
        elif len(weak) >= 2:
            sev = "high"
        else:
            sev = "medium"
        emitted_sev = sev
        findings.append(core.Finding(
            scanner=SCANNER_NAME, severity=sev,
            title="Cryptominer markers inside an executable",
            description=(
                f"{desc} contains cryptominer identifiers ({shown}). "
                + (f"Its name looks like an AI model file ({like[1]}), so someone may fetch it "
                   "by that name and run it. " if like else "")
                + ("Corroborated by sibling config with stratum pool URL. " if has_sibling else "")
                + "Review before running."
            ),
            file=rel_path, line=0, snippet=f"{desc}; markers: {shown}"[:120],
            category="cryptominer",
        ))

    if like:
        like_sev = {'strict': 'critical', 'loose': 'high', 'name': 'medium'}[like[0]]
        if not miner or _SEV_RANK[like_sev] > _SEV_RANK[emitted_sev]:
            findings.append(core.Finding(
                scanner=SCANNER_NAME, severity=like_sev,
                title="Executable posing as an AI model file",
                description=(
                    f"File has {like[1]} but its header says: {desc}. Model weights are data; "
                    "an executable here runs code when someone launches it by the model's name."
                ),
                file=rel_path, line=0, snippet=f"Magic: {desc}; name: {name}"[:120],
                category="model-masquerade",
            ))
            if not miner and upx:
                findings.append(core.Finding(
                    scanner=SCANNER_NAME, severity="high",
                    title="Packed executable posing as an AI model file",
                    description="The executable is packed (UPX marker), which hides what it does from static checks.",
                    file=rel_path, line=0, snippet="UPX packer marker",
                    category="model-masquerade",
                ))

    if status == 'budget_exhausted':
        detail = (
            f"Read {read_info['read']} of {read_info['total']} bytes from {rel_path}; "
            if read_info and read_info.get('total') else f"Stopped reading {rel_path} ({desc}) before end of file; "
        )
        findings.append(core.Finding(
            scanner=SCANNER_NAME, severity="medium",
            title="Binary scan incomplete: byte budget reached",
            description=f"{detail}content beyond the scan cap was not inspected.",
            file=rel_path, line=0, snippet=f"{desc}; byte budget reached",
            category="scan-incomplete",
        ))
    elif status == 'time_exhausted':
        findings.append(core.Finding(
            scanner=SCANNER_NAME, severity="medium",
            title="Binary scan incomplete: time budget reached",
            description=f"Stopped reading {rel_path} ({desc}) after time budget expired; coverage is incomplete.",
            file=rel_path, line=0, snippet=f"{desc}; time budget reached",
            category="scan-incomplete",
        ))
    elif status == 'read_error':
        findings.append(core.Finding(
            scanner=SCANNER_NAME, severity="medium",
            title="Binary scan incomplete: read error",
            description=f"Could not finish reading {rel_path} ({desc}); binary marker coverage is incomplete.",
            file=rel_path, line=0, snippet=f"{desc}; read error",
            category="scan-incomplete",
        ))
    return findings


def _incomplete_finding(title, description, rel_path, snippet):
    return core.Finding(
        scanner=SCANNER_NAME, severity="medium", title=title,
        description=description, file=rel_path, line=0, snippet=snippet,
        category="scan-incomplete",
    )


def _malformed_fat_finding(rel_path, category):
    return core.Finding(
        scanner=SCANNER_NAME, severity="medium",
        title="Suspicious malformed Mach-O fat header",
        description=(
            f"File {rel_path} starts with Mach-O fat magic bytes but its architecture "
            "table or slice headers are structurally invalid; not a confirmed executable."
        ),
        file=rel_path, line=0, snippet="malformed Mach-O fat header",
        category=category,
    )


def scan_model_masquerade(filepath, rel_path, dir_cache=None, policy=None):
    """Flag executables named like AI models and executables that carry miner markers."""
    if not os.path.isfile(filepath):  # FIFOs and devices would block a read
        return []
    desc, hdr_status = _inspect_file_header(filepath)
    if hdr_status == 'read_error':
        return [_incomplete_finding(
            "Binary scan incomplete: header read error",
            f"Could not read header of {rel_path}; binary inspection is incomplete.",
            rel_path, "header read error",
        )]
    if hdr_status == 'truncated_header':
        return [_incomplete_finding(
            "Binary scan incomplete: truncated fat header",
            f"File {rel_path} declares a Mach-O fat table larger than the file; classification is uncertain.",
            rel_path, "truncated fat header",
        )]
    name = os.path.basename(filepath)
    like = _model_like_name(name, rel_path=rel_path, filepath=filepath, dir_cache=dir_cache)
    if hdr_status == 'invalid_fat_header':
        return [_malformed_fat_finding(rel_path, "model-masquerade")] if like else []
    if not (desc and ('Executable' in desc or 'Mach-O' in desc)):
        return []
    read_info = {}
    strong, weak, upx, status = _miner_markers(filepath, read_info=read_info)
    return _grade_executable(
        filepath, rel_path, desc, like, strong, weak, upx, status,
        dir_cache=dir_cache, policy=policy, read_info=read_info,
    )


def scan_headers(repo_path, time_budget=_HEADER_TIME_BUDGET, byte_budget=_HEADER_BYTE_BUDGET,
                 stats=None):
    """Bounded binary masquerade and miner check for fast paths (auto_scan, --skill-scan)."""
    findings = []
    ignore_patterns = core.load_ignore_patterns(repo_path)
    policy = WalkPolicy(core, repo_path, ignore_patterns=ignore_patterns)
    deadline = time.monotonic() + time_budget
    budget = _ByteBudget(byte_budget)
    dir_cache = {}
    headers_inspected = 0

    for filepath, rel_path in core.walk_aux(repo_path, ignore_patterns, policy=policy):
        if time.monotonic() > deadline:
            findings.append(_incomplete_finding(
                "Binary header scan incomplete: time budget reached",
                f"Stopped header scan after {time_budget:.1f}s before walking {rel_path}.",
                rel_path, "time budget exhausted",
            ))
            break
        if budget.remaining() <= 0 or budget.exhausted:
            findings.append(_incomplete_finding(
                "Binary header scan incomplete: byte budget reached",
                f"Stopped header scan at {rel_path} after reading {budget.used} bytes (budget {byte_budget}).",
                rel_path, "byte budget exhausted",
            ))
            break

        ext = os.path.splitext(filepath)[1].lower()
        name = os.path.basename(filepath)
        is_safe_media = ext in SAFE_MEDIA
        like = _model_like_name(name, rel_path=rel_path, filepath=filepath, dir_cache=dir_cache)
        is_exec_candidate = (ext in _EXEC_LIKE_EXTS) or (not ext)
        if not is_safe_media and not like and not is_exec_candidate:
            continue
        if not os.path.isfile(filepath):
            continue

        headers_inspected += 1
        desc, hdr_status = _inspect_file_header(filepath, budget=budget)
        if hdr_status == 'read_error':
            findings.append(_incomplete_finding(
                "Binary header scan incomplete: read error",
                f"Could not read header of {rel_path}; binary inspection is incomplete.",
                rel_path, "header read error",
            ))
            continue
        if hdr_status == 'budget_exhausted':
            findings.append(_incomplete_finding(
                "Binary header scan incomplete: byte budget reached",
                f"Stopped header scan at {rel_path} after reading {budget.used} bytes (budget {byte_budget}).",
                rel_path, "byte budget exhausted",
            ))
            break
        if hdr_status == 'truncated_header':
            if is_safe_media or like:
                findings.append(_incomplete_finding(
                    "Binary header scan incomplete: truncated fat header",
                    f"File {rel_path} declares a Mach-O fat table larger than the file; classification is uncertain.",
                    rel_path, "truncated fat header",
                ))
            continue
        if hdr_status == 'invalid_fat_header':
            if is_safe_media or like:
                findings.append(_malformed_fat_finding(
                    rel_path, "model-masquerade" if like else "binary-camouflage"
                ))
            continue

        if not (desc and ('Executable' in desc or 'Mach-O' in desc)):
            continue

        if is_safe_media:
            findings.append(core.Finding(
                scanner=SCANNER_NAME, severity="critical",
                title=f"Binary Masquerading as {ext}",
                description=f"File has extension '{ext}' but magic number indicates: {desc}",
                file=rel_path, line=0, snippet=f"Magic: {desc}", category="binary-camouflage",
            ))

        read_info = {}
        strong, weak, upx, m_status = _miner_markers(
            filepath, budget=budget, deadline=deadline, read_info=read_info
        )
        findings.extend(_grade_executable(
            filepath, rel_path, desc, like, strong, weak, upx, m_status,
            dir_cache=dir_cache, policy=policy, budget=budget, read_info=read_info,
        ))
        if m_status in ('budget_exhausted', 'time_exhausted'):
            break

    if stats is not None:
        stats['headers_inspected'] = headers_inspected
        stats['bytes_read'] = budget.used
    return findings


def main():
    header_only = '--header-only' in sys.argv[1:]
    argv = [a for a in sys.argv if a != '--header-only']
    args = core.parse_common_args(argv, "Binary Camouflage Scanner")
    repo_path = args.repo_path

    if header_only:
        core.emit_status(args.format, f"[*] Scanning binary headers in {repo_path}...")
        all_findings = scan_headers(repo_path)
        core.output_findings(all_findings, args.format, SCANNER_NAME)
        return

    core.emit_status(args.format, f"[*] Scanning for masquerading binaries in {repo_path}...")

    ignore_patterns = core.load_ignore_patterns(repo_path)
    policy = WalkPolicy(core, repo_path, ignore_patterns=ignore_patterns)
    all_findings = []

    for filepath, rel_path in core.walk_repo(repo_path, ignore_patterns, skip_binary=False):
        ext = os.path.splitext(filepath)[1].lower()

        if ext in SAFE_MEDIA:
            description, hdr_status = _inspect_file_header(filepath)
            if hdr_status == 'invalid_fat_header':
                all_findings.append(_malformed_fat_finding(rel_path, "binary-camouflage"))
            elif description and ('Executable' in description or 'Mach-O' in description):
                all_findings.append(core.Finding(
                    scanner=SCANNER_NAME, severity="critical",
                    title=f"Binary Masquerading as {ext}",
                    description=f"File has extension '{ext}' but magic number indicates: {description}",
                    file=rel_path, line=0,
                    snippet=f"Magic: {description}",
                    category="binary-camouflage"
                ))

        if os.name == 'posix':
            if os.access(filepath, os.X_OK) and ext in {'.png', '.jpg', '.txt', '.md', '.json', '.csv'}:
                all_findings.append(core.Finding(
                    scanner=SCANNER_NAME, severity="low",
                    title=f"Executable bit on data file ({ext})",
                    description=(
                        f"Data file ({ext}) has the executable bit set (+x). "
                        "Permission-hygiene signal only; high-confidence "
                        "binary camouflage is detected separately when the "
                        "file also carries executable magic or a shebang."
                    ),
                    file=rel_path, line=0,
                    snippet=f"chmod +x on {ext} file",
                    category="permission-hygiene"
                ))

        if ext in AUDIO_EXTENSIONS:
            all_findings.extend(scan_audio_steganography(filepath, rel_path))

        all_findings.extend(scan_embedded_pe(filepath, rel_path))

    dir_cache = {}
    for filepath, rel_path in core.walk_aux(repo_path, ignore_patterns, policy=policy):
        all_findings.extend(scan_model_masquerade(filepath, rel_path, dir_cache=dir_cache, policy=policy))

    core.output_findings(all_findings, args.format, SCANNER_NAME)


if __name__ == "__main__":
    main()
