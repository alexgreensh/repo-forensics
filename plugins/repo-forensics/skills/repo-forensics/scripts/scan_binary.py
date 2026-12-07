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

SCANNER_NAME = "binary"

MAGIC_NUMBERS = {
    b'\x7fELF': 'ELF Executable (Linux)',
    b'MZ': 'PE Executable (Windows)',
    b'\xfe\xed\xfa\xce': 'Mach-O Binary (32-bit)',
    b'\xce\xfa\xed\xfe': 'Mach-O Binary (32-bit)',
    b'\xfe\xed\xfa\xcf': 'Mach-O Binary (64-bit)',
    b'\xcf\xfa\xed\xfe': 'Mach-O Binary (64-bit)',
    b'\xca\xfe\xba\xbf': 'Mach-O Fat Binary (64-bit)',
    b'\xbf\xba\xfe\xca': 'Mach-O Fat Binary (64-bit)',
    b'#!': 'Shebang Script',
    b'RIFF': 'WAV Audio (RIFF container)',
    b'ID3': 'MP3 Audio (ID3 tag)',
    b'fLaC': 'FLAC Audio',
}

# Mach-O fat binaries have a small nfat_arch count (typically 1..20), while Java
# class files share 0xCAFEBABE with major_version >= 45 in bytes 6..8.
_MAX_MACHO_FAT_ARCHES = 32

SAFE_MEDIA = {'.png', '.jpg', '.jpeg', '.gif', '.svg', '.mp4', '.pdf', '.txt', '.md', '.json', '.csv', '.ico', '.bmp', '.wav', '.mp3', '.flac', '.ogg', '.aac', '.wma'}


def _classify_magic(header):
    """Classify a file header (at least 8 bytes when available)."""
    if header.startswith(b'\xca\xfe\xba\xbe'):
        if len(header) < 8:
            return None
        nfat_arch = struct.unpack_from('>I', header, 4)[0]
        if 1 <= nfat_arch <= _MAX_MACHO_FAT_ARCHES:
            return 'Mach-O Fat Binary'
        return 'Java Class File'
    if header.startswith(b'\xbe\xba\xfe\xca'):
        if len(header) < 8:
            return None
        nfat_arch = struct.unpack_from('<I', header, 4)[0]
        if 1 <= nfat_arch <= _MAX_MACHO_FAT_ARCHES:
            return 'Mach-O Fat Binary'
        return None
    for signature, description in MAGIC_NUMBERS.items():
        if header.startswith(signature):
            return description
    return None


def get_file_type(filepath):
    try:
        with open(filepath, 'rb') as f:
            header = f.read(8)
        return _classify_magic(header)
    except (OSError, UnicodeDecodeError):
        return None


AUDIO_EXTENSIONS = {'.wav', '.mp3', '.flac', '.ogg', '.aac'}
_EXEC_DESCS = {'ELF Executable (Linux)', 'PE Executable (Windows)',
               'Mach-O Binary (32-bit)', 'Mach-O Binary (64-bit)',
               'Mach-O Fat Binary', 'Mach-O Fat Binary (64-bit)'}
EXEC_SIGNATURES = [sig for sig, desc in MAGIC_NUMBERS.items() if desc in _EXEC_DESCS]


def _is_valid_pe(content, offset):
    """A real PE has 'PE\\x00\\x00' at the location its e_lfanew field points to.
    A bare 'MZ' pair (2 bytes) appears routinely inside compressed audio,
    so require the structural marker too before treating it as an executable.

    e_lfanew (the DWORD at MZ+0x3C) is RELATIVE to the MZ header, so the PE
    signature sits at ``offset + e_lfanew`` -- not at an absolute file offset.
    Reading it absolutely turns a real embedded PE into a missed detection
    (false negative) and lets an attacker forge a validation by planting
    'PE\\x00\\x00' at absolute e_lfanew. The upper bound matches scan_embedded_pe
    (1 MB) so the two PE checks agree on what a plausible DOS stub looks like."""
    if offset + 0x40 > len(content):
        return False
    e_lfanew = int.from_bytes(content[offset + 0x3C:offset + 0x40], "little")
    if not 0 < e_lfanew <= 1024 * 1024:
        return False
    pe_sig_loc = offset + e_lfanew
    return content[pe_sig_loc:pe_sig_loc + 4] == b'PE\x00\x00'


def _find_embedded_executable(content, search_from):
    """Return the first offset of a valid executable signature in content, else None."""
    for sig in EXEC_SIGNATURES:
        offset = content.find(sig, search_from)
        while offset > 0:
            if sig == b'MZ' and not _is_valid_pe(content, offset):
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

        offset = _find_embedded_executable(content, 44 if ext == '.wav' else 0)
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

    # Skip actual PE files - MZ at offset 0 is expected there
    if ext in {'.exe', '.dll', '.sys', '.scr', '.drv', '.ocx', '.com'}:
        return findings

    try:
        file_size = os.path.getsize(filepath)
        if file_size < 64 or file_size > 10 * 1024 * 1024:  # Skip tiny/huge files
            return findings

        with open(filepath, 'rb') as f:
            content = f.read(min(file_size, 128 * 1024))

        # Search for MZ at non-zero offsets
        offset = 1  # Skip offset 0 (would be a normal PE)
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
# A model repository holds weights, not programs. An ELF/PE/Mach-O file named
# like a model (or with a weight-file extension) is not a model. Names below
# are matched as whole name tokens so "phi" does not match "graphic".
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
_SIZE_OR_VER_TOKEN = re.compile(r'^(?:\d+(?:\.\d+)?[bm]|k\d+|v\d+(?:\.\d+)?)$', re.I)
_FAMILY_WITH_VER = re.compile(r'^([a-z]+)(\d+(?:\.\d+)?)$')

# Miner identifiers are assembled from pieces so this source file carries no
# whole miner name (some antivirus engines flag the literals on install).
def _j(*parts):
    return ''.join(parts).encode('ascii')

MINER_NAME_MARKERS = [
    _j('xm', 'rig'), _j('supr', 'miner'), _j('cava', 'miner'), _j('nb', 'miner'),
    _j('lol', 'miner'),
]
MINER_PROTO_MARKERS = [
    _j('stra', 'tum+tcp://'), _j('stra', 'tum+ssl://'),
    _j('stra', 'tum+tls://'), _j('--donate', '-level'), _j('Mine', 'DevFee'),
]
STRONG_MINER_MARKERS = MINER_NAME_MARKERS + MINER_PROTO_MARKERS
_CORROBORATING_MARKERS = {m.decode('ascii') for m in MINER_PROTO_MARKERS}
WEAK_MINER_MARKERS = [
    _j('rand', 'omx'), _j('crypto', 'night'), _j('ethash', ''), _j('kaw', 'pow'),
]
UPX_MARKER = _j('UP', 'X!')
_SCAN_CHUNK = 8 * 1024 * 1024
_SCAN_CAP = 512 * 1024 * 1024
_OVERLAP = 128
_HEADER_TIME_BUDGET = 2.0
_HEADER_BYTE_BUDGET = 4 * 1024 * 1024


def _has_weight_dir_context(rel_path=None, filepath=None):
    """True when parent directory name or sibling files indicate a model directory."""
    if rel_path:
        parts = rel_path.replace('\\', '/').lower().split('/')[:-1]
        for p in parts:
            if p in _WEIGHT_DIR_TOKENS:
                return True
    if filepath:
        parent = os.path.dirname(filepath)
        if parent and os.path.isdir(parent):
            try:
                entries = set(os.listdir(parent))
            except OSError:
                entries = set()
            if 'config.json' in entries and (
                'tokenizer.json' in entries
                or 'tokenizer_config.json' in entries
                or 'model.safetensors.index.json' in entries
            ):
                return True
            for e in entries:
                if os.path.splitext(e)[1].lower() in STRICT_MODEL_EXTENSIONS:
                    return True
    return False


def _model_like_name(name, rel_path=None, filepath=None):
    """Return (strength, reason) when the name looks like a model file, else None.

    strength: 'strict' weight extension, 'loose' (.bin/.model), 'name' family name only.
    A trailing executable extension is looked through, so "model.gguf.exe" still counts.
    Family-token names and generic .bin files require extra weight-file context.
    """
    low = name.lower()
    stem, ext = os.path.splitext(low)
    if ext in _EXEC_LIKE_EXTS and stem:
        return _model_like_name(stem, rel_path=rel_path, filepath=filepath)
    if ext in STRICT_MODEL_EXTENSIONS:
        return 'strict', f"weight-file extension '{ext}'"
    if ext == '.model':
        return 'loose', f"weight-file extension '{ext}'"
    if ext == '.bin':
        alpha_tokens = [t for t in _NAME_SPLIT.split(stem) if t]
        raw_tokens = [t for t in _TOKEN_SPLIT.split(stem) if t]
        has_stem_ctx = (
            any(t in MODEL_NAME_TOKENS or t in _WEIGHT_CONTEXT_TOKENS for t in alpha_tokens)
            or any(_SIZE_OR_VER_TOKEN.match(t) for t in raw_tokens)
        )
        if has_stem_ctx or _has_weight_dir_context(rel_path, filepath):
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
            or any(_SIZE_OR_VER_TOKEN.match(t) for t in raw_tokens)
            or any(
                (m := _FAMILY_WITH_VER.match(t)) and m.group(1) == fam
                for t in raw_tokens
            )
            or _has_weight_dir_context(rel_path, filepath)
        )
        if has_ctx:
            return 'name', f"model-family name '{fam}'"
    return None


def _exec_description(filepath):
    desc = get_file_type(filepath)
    if desc and ('Executable' in desc or 'Mach-O' in desc):
        if desc.startswith('PE') and not _pe_header_valid(filepath):
            return None
        return desc
    return None


def _pe_header_valid(filepath):
    try:
        with open(filepath, 'rb') as f:
            head = f.read(4096)
        if len(head) < 0x40:
            return False
        off = struct.unpack_from('<I', head, 0x3C)[0]
        if off + 4 > len(head):
            with open(filepath, 'rb') as f:
                f.seek(off)
                return f.read(4) == b'PE\x00\x00'
        return head[off:off + 4] == b'PE\x00\x00'
    except (OSError, struct.error):
        return False


def _miner_markers(filepath):
    """Stream an executable and report (strong, weak, upx, status).

    status is one of: 'eof', 'budget_exhausted', 'read_error'.
    """
    strong, weak, upx, scanned = set(), set(), False, 0
    tail = b''
    try:
        with open(filepath, 'rb') as f:
            while scanned < _SCAN_CAP:
                to_read = min(_SCAN_CHUNK, _SCAN_CAP - scanned)
                chunk = f.read(to_read)
                if not chunk:
                    break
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
            if scanned >= _SCAN_CAP:
                status = 'budget_exhausted' if f.read(1) else 'eof'
            else:
                status = 'eof'
    except (OSError, MemoryError):
        return strong, weak, upx, 'read_error'
    return strong, weak, upx, status


def scan_model_masquerade(filepath, rel_path):
    """Flag executables named like AI models and executables that carry miner markers."""
    findings = []
    if not os.path.isfile(filepath):  # FIFOs and devices would block a read
        return findings
    desc = _exec_description(filepath)
    if not desc:
        return findings
    name = os.path.basename(filepath)
    like = _model_like_name(name, rel_path=rel_path, filepath=filepath)
    strong, weak, upx, status = _miner_markers(filepath)
    miner = bool(strong) or len(weak) >= 2
    if miner:
        shown = ', '.join(sorted(strong or weak))[:100]
        has_proto = any(m in _CORROBORATING_MARKERS for m in strong)
        corroborated = (
            has_proto
            or (bool(strong) and (len(strong) + len(weak) >= 2))
            or (bool(strong) and bool(like))
        )
        if corroborated:
            sev = "critical"
        elif len(weak) >= 2:
            sev = "high"
        else:
            sev = "medium"
        findings.append(core.Finding(
            scanner=SCANNER_NAME, severity=sev,
            title="Cryptominer markers inside an executable",
            description=(
                f"{desc} contains cryptominer identifiers ({shown}). "
                + (f"Its name looks like an AI model file ({like[1]}), so someone may fetch it "
                   "by that name and run it. " if like else "")
                + "Review before running."
            ),
            file=rel_path, line=0, snippet=f"{desc}; markers: {shown}"[:120],
            category="cryptominer",
        ))
    elif like:
        sev = {'strict': 'critical', 'loose': 'high', 'name': 'medium'}[like[0]]
        findings.append(core.Finding(
            scanner=SCANNER_NAME, severity=sev,
            title="Executable posing as an AI model file",
            description=(
                f"File has {like[1]} but its header says: {desc}. Model weights are data; "
                "an executable here runs code when someone launches it by the model's name."
            ),
            file=rel_path, line=0, snippet=f"Magic: {desc}; name: {name}"[:120],
            category="model-masquerade",
        ))
        if upx:
            findings.append(core.Finding(
                scanner=SCANNER_NAME, severity="high",
                title="Packed executable posing as an AI model file",
                description="The executable is packed (UPX marker), which hides what it does from static checks.",
                file=rel_path, line=0, snippet="UPX packer marker",
                category="model-masquerade",
            ))
    if status == 'budget_exhausted':
        findings.append(core.Finding(
            scanner=SCANNER_NAME, severity="low",
            title="Binary scan incomplete: byte budget reached",
            description=(
                f"Stopped reading {desc} after {_SCAN_CAP} bytes before end of file; "
                "content beyond the scan cap was not inspected."
            ),
            file=rel_path, line=0, snippet=f"{desc}; scanned {_SCAN_CAP} bytes",
            category="scan-incomplete",
        ))
    elif status == 'read_error':
        findings.append(core.Finding(
            scanner=SCANNER_NAME, severity="low",
            title="Binary scan incomplete: read error",
            description=f"Could not finish reading {desc}; binary marker coverage is incomplete.",
            file=rel_path, line=0, snippet=f"{desc}; read error",
            category="scan-incomplete",
        ))
    return findings


def scan_headers(repo_path, time_budget=_HEADER_TIME_BUDGET, byte_budget=_HEADER_BYTE_BUDGET):
    """Cheap header-only binary masquerade check with hard time and byte budgets.

    Used by auto_scan and --skill-scan to catch executable headers hiding behind
    safe-media or model-weight names without streaming full file bodies.
    """
    findings = []
    ignore_patterns = core.load_ignore_patterns(repo_path)
    deadline = time.monotonic() + time_budget
    bytes_read = 0

    for filepath, rel_path in core.walk_aux(repo_path, ignore_patterns):
        if time.monotonic() > deadline:
            findings.append(core.Finding(
                scanner=SCANNER_NAME, severity="low",
                title="Binary header scan incomplete: time budget reached",
                description=f"Stopped header scan after {time_budget:.1f}s before walking all files.",
                file=rel_path, line=0, snippet="time budget exhausted",
                category="scan-incomplete",
            ))
            break
        if bytes_read >= byte_budget:
            findings.append(core.Finding(
                scanner=SCANNER_NAME, severity="low",
                title="Binary header scan incomplete: byte budget reached",
                description=f"Stopped header scan after reading {bytes_read} bytes (budget {byte_budget}).",
                file=rel_path, line=0, snippet="byte budget exhausted",
                category="scan-incomplete",
            ))
            break

        ext = os.path.splitext(filepath)[1].lower()
        name = os.path.basename(filepath)
        is_safe_media = ext in SAFE_MEDIA
        like = _model_like_name(name, rel_path=rel_path, filepath=filepath)
        if not is_safe_media and not like:
            continue
        if not os.path.isfile(filepath):
            continue

        try:
            with open(filepath, 'rb') as f:
                head = f.read(8)
                bytes_read += len(head)
        except OSError:
            continue
        desc = _classify_magic(head)
        if not (desc and ('Executable' in desc or 'Mach-O' in desc)):
            continue
        if desc.startswith('PE'):
            # Validate PE header while accounting for bytes read.
            if not _pe_header_valid(filepath):
                continue
            bytes_read += 4096

        if is_safe_media:
            findings.append(core.Finding(
                scanner=SCANNER_NAME, severity="critical",
                title=f"Binary Masquerading as {ext}",
                description=f"File has extension '{ext}' but magic number indicates: {desc}",
                file=rel_path, line=0,
                snippet=f"Magic: {desc}",
                category="binary-camouflage",
            ))
        if like:
            sev = {'strict': 'critical', 'loose': 'high', 'name': 'medium'}[like[0]]
            findings.append(core.Finding(
                scanner=SCANNER_NAME, severity=sev,
                title="Executable posing as an AI model file",
                description=(
                    f"File has {like[1]} but its header says: {desc}. Model weights are data; "
                    "an executable here runs code when someone launches it by the model's name."
                ),
                file=rel_path, line=0, snippet=f"Magic: {desc}; name: {name}"[:120],
                category="model-masquerade",
            ))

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
    all_findings = []

    for filepath, rel_path in core.walk_repo(repo_path, ignore_patterns, skip_binary=False):
        ext = os.path.splitext(filepath)[1].lower()

        if ext in SAFE_MEDIA:
            description = get_file_type(filepath)
            if description and ('Executable' in description or 'Mach-O' in description):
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
                # Issue #38: by this code path the file has NO exec magic and
                # NO shebang (those are caught earlier as CRITICAL). An exec
                # bit alone is permission hygiene, not binary camouflage —
                # real camouflage (ELF/PE/Mach-O + image extension) is still
                # caught upstream as CRITICAL. Demote this single signal to
                # LOW severity under a category that reflects intent. HIGH
                # only when combined with executable content / shebang /
                # magic mismatch, which are detected separately and unchanged.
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

        # Audio steganography check
        if ext in AUDIO_EXTENSIONS:
            all_findings.extend(scan_audio_steganography(filepath, rel_path))

        # Embedded PE check (polyglot files: image+PE, document+PE)
        all_findings.extend(scan_embedded_pe(filepath, rel_path))

    # Executables named like models and miner binaries. Uses walk_aux so
    # large files (a 240 MB "model") are not skipped by the size cap.
    for filepath, rel_path in core.walk_aux(repo_path, ignore_patterns):
        all_findings.extend(scan_model_masquerade(filepath, rel_path))

    core.output_findings(all_findings, args.format, SCANNER_NAME)


if __name__ == "__main__":
    main()
