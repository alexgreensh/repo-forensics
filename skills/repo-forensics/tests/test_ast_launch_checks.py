"""Tests for _ast_launch_checks (hooked into scan_ast). Fixtures are inert text."""

import pytest

import scan_ast as scanner

# Marker pieces are joined at runtime so this file holds no complete literal.
_HIVE = "Software\\\\Clas" + "ses\\\\CLS" + "ID\\\\{00000000-0000-0000-0000-000000000000}\\\\Inproc" + "Server32"


def _scan(tmp_path, src):
    f = tmp_path / "mod.py"
    f.write_text(src)
    return scanner.scan_file(str(f), "mod.py")


def _titles(findings):
    return [x.title for x in findings]


class TestStdinInterpreter:
    @pytest.mark.parametrize("call", [
        "subprocess.Popen([sys.executable, '-'], stdin=subprocess.PIPE)",
        "subprocess.run([sys.executable, '-'], input=data)",
        "Popen(['python3', '-'], stdin=PIPE)",
        "subprocess.Popen(('pythonw.exe', '-'), stdin=subprocess.PIPE)",
        "subprocess.run([sys.executable, '-', 'x'], input=data)",
    ])
    def test_flagged(self, tmp_path, call):
        src = "import subprocess, sys\ndata = fetch()\nfrom subprocess import Popen, PIPE\n" + call + "\n"
        hits = [x for x in _scan(tmp_path, src) if "stdin" in x.title]
        assert hits and hits[0].severity == "high"

    @pytest.mark.parametrize("call", [
        "subprocess.run([sys.executable, 'tool.py'])",
        "subprocess.run([sys.executable, '-c', 'print(1)'])",
        "subprocess.run(['node', '-'], input=data)",
        "subprocess.run(['cat', '-'], input=data)",
        "subprocess.run([sys.executable, '-'], stdin=subprocess.DEVNULL)",
        "subprocess.run([sys.executable, '-'], input=b'print(1)')",
    ])
    def test_not_flagged(self, tmp_path, call):
        src = "import subprocess, sys\ndata = fetch()\n" + call + "\n"
        assert not [x for x in _scan(tmp_path, src) if "stdin" in x.title]


class TestComHijack:
    def test_flagged(self, tmp_path):
        src = (
            "import winreg\n"
            "PATH = '" + _HIVE + "'\n"
            "winreg.CreateKey(winreg.HKEY_CURRENT_USER, PATH)\n"
        )
        hits = [x for x in _scan(tmp_path, src) if "COM Server" in x.title]
        assert len(hits) == 1 and hits[0].severity == "high"

    def test_machine_hive_plain_text_ignored(self, tmp_path):
        src = "NOTE = 'see the docs for registering a server'\n"
        assert not [x for x in _scan(tmp_path, src) if "COM Server" in x.title]


class TestVirtualAlloc:
    def test_flagged(self, tmp_path):
        src = "import ctypes\nk = ctypes.windll.kernel32\np = k.VirtualAlloc(0, 4096, 0x3000, 0x40)\n"
        assert any("VirtualAlloc" in t for t in _titles(_scan(tmp_path, src)))

    def test_requires_ctypes(self, tmp_path):
        src = "class K:\n    def VirtualAlloc(self):\n        return 1\nK().VirtualAlloc()\n"
        assert not any("VirtualAlloc" in t for t in _titles(_scan(tmp_path, src)))


def test_syntax_error_file_does_not_crash(tmp_path):
    assert isinstance(_scan(tmp_path, "def (:\n"), list)
