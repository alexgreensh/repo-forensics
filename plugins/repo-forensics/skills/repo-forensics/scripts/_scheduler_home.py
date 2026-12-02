"""OS-scheduler helpers for refresh_controller: trusted binaries and the home guard.

launchctl (gui/<uid>), systemctl --user and schtasks all act on the logged-in
account, not on $HOME.  A run whose HOME (USERPROFILE on Windows) points at a
throwaway directory (a test, a sandbox, a CI rig) must therefore never manage
the fixed refresh label/unit/task, or it would unload or replace the user's real
scheduled refresh.  ``is_account_home`` is the single guard every scheduler
operation consults; when it says no, callers report ``SKIP_DETAIL`` instead.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Optional

SKIP_DETAIL = "skipped: HOME is not the account home (OS scheduler left untouched)"
_CSIDL_PROFILE = 0x0028


def account_home() -> Optional[str]:
    """The account's real home from the OS, never from HOME/USERPROFILE."""
    try:
        if os.name == "nt":
            import ctypes
            buffer = ctypes.create_unicode_buffer(32768)
            # Shell API reads the profile from the user token/registry, so an
            # overridden USERPROFILE cannot spoof it.
            if ctypes.windll.shell32.SHGetFolderPathW(None, _CSIDL_PROFILE, None, 0, buffer) != 0:
                return None
            return buffer.value or None
        import pwd
        return pwd.getpwuid(os.getuid()).pw_dir or None
    except (ImportError, KeyError, AttributeError, OSError, ValueError):
        return None


def _canonical(path) -> str:
    return os.path.normcase(os.path.realpath(os.fspath(path)))


def is_account_home(home) -> bool:
    """True only when ``home`` resolves to the account's real home.

    Fails closed: if the real home cannot be determined, the scheduler is
    treated as foreign and left alone.
    """
    real = account_home()
    if not real:
        return False
    try:
        return _canonical(home) == _canonical(real)
    except (OSError, ValueError, TypeError):
        return False


def trusted_command(name: str) -> Optional[str]:
    candidates = []
    if os.name == "nt":
        try:
            import ctypes
            buffer = ctypes.create_unicode_buffer(32768)
            length = ctypes.windll.kernel32.GetSystemWindowsDirectoryW(buffer, len(buffer))
            if not length or length >= len(buffer):
                return None
            candidates.append(Path(buffer.value) / "System32" / f"{name}.exe")
        except (AttributeError, OSError):
            return None
    else:
        # FHS first, then NixOS roots: system profiles are root-owned
        # (/usr/bin-equivalent trust); per-user Nix/XDG profiles are
        # user-owned, same trust as a user-writable Homebrew prefix. NixOS
        # has no /usr/bin or /bin, so systemctl only resolves via these.
        home = Path.home()
        prefixes = ["/usr/bin", "/bin", "/usr/sbin", "/sbin",
                    "/run/current-system/sw/bin", "/nix/var/nix/profiles/default/bin",
                    str(home / ".nix-profile" / "bin"), str(home / ".local" / "bin")]
        user = os.environ.get("USER") or home.name
        if user:
            prefixes.append(f"/etc/profiles/per-user/{user}/bin")
        candidates.extend(Path(prefix) / name for prefix in prefixes)
    for candidate in candidates:
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return str(candidate)
    return None
