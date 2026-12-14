"""Cross-platform helpers (Linux, macOS and native Windows)."""
from __future__ import annotations

import os
import shutil
import stat
import sys
from pathlib import Path
from urllib.parse import urlparse
from urllib.request import url2pathname

IS_WINDOWS = sys.platform == "win32"
DEVNULL = os.devnull  # "/dev/null" on POSIX, "nul" on Windows

# Variables Windows processes need to start correctly; harmless elsewhere.
_WINDOWS_KEEP = ("SYSTEMROOT", "WINDIR", "PATHEXT", "COMSPEC", "TEMP", "TMP", "SYSTEMDRIVE", "PROGRAMDATA",
                 "LOCALAPPDATA", "APPDATA", "USERPROFILE")


def minimal_env(home: str, extra: dict[str, str] | None = None) -> dict[str, str]:
    """A scrubbed environment for child processes: no credentials, only what the OS needs."""
    env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": home, "LANG": "C.UTF-8", "PYTHONUTF8": "1"}
    if IS_WINDOWS:
        for k in _WINDOWS_KEEP:
            if os.environ.get(k):
                env[k] = os.environ[k]
        env["USERPROFILE"] = home  # tools that look for a home dir on Windows use USERPROFILE
    env.update(extra or {})
    return env


def file_url_to_path(url: str) -> Path:
    """file:///tmp/x -> /tmp/x ; file:///C:/Users/x -> C:\\Users\\x"""
    return Path(url2pathname(urlparse(url).path))


def path_to_file_url(path: Path) -> str:
    return path.resolve().as_uri()


def rmtree(path: Path) -> None:
    """shutil.rmtree that also removes read-only files (git objects are read-only on Windows)."""
    def _onexc(func, p, _exc):
        try:
            os.chmod(p, stat.S_IWRITE)
            func(p)
        except OSError:
            pass

    if path.exists():
        shutil.rmtree(path, onexc=_onexc)
