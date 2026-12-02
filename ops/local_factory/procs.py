"""Run an argv safely: no shell, env allowlist, bounded output, hard timeout with process-tree kill."""
from __future__ import annotations

import os
import signal
import subprocess
import tempfile
import time
from dataclasses import dataclass
from typing import Dict, Iterable, Optional, Sequence

SAFE_ENV = ("PATH", "SYSTEMROOT", "SystemRoot", "WINDIR", "TEMP", "TMP", "TMPDIR", "HOME", "USERPROFILE",
            "APPDATA", "LOCALAPPDATA", "PROGRAMDATA", "PROGRAMFILES", "COMSPEC", "PATHEXT", "LANG", "USERNAME")
TAIL_BYTES = 16 * 1024


@dataclass
class ProcResult:
    exit_code: Optional[int]
    timed_out: bool
    tail: str
    duration_s: float
    error: str = ""


def build_env(passthrough: Iterable[str] = (), base: Optional[Dict[str, str]] = None) -> Dict[str, str]:
    """Only an allowlist of OS variables plus names a step explicitly declares. Secrets never leak by default."""
    src = os.environ if base is None else base
    env = {k: src[k] for k in SAFE_ENV if k in src}
    for k in passthrough:
        if k in src:
            env[k] = src[k]
    env["PYTHONUTF8"] = "1"
    env["PYTHONIOENCODING"] = "utf-8"
    return env


def _kill_tree(proc: subprocess.Popen) -> None:
    try:
        if os.name == "nt":  # pragma: no cover - windows
            subprocess.run(["taskkill", "/PID", str(proc.pid), "/T", "/F"], capture_output=True, timeout=30)
        else:
            os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
    except (ProcessLookupError, PermissionError, OSError, subprocess.SubprocessError):
        try:
            proc.kill()
        except OSError:
            pass


def run_argv(argv: Sequence[str], timeout_s: float, cwd: Optional[str] = None,
             env: Optional[Dict[str, str]] = None) -> ProcResult:
    if isinstance(argv, str) or not argv:
        raise ValueError("argv must be a non-empty list; shell strings are not allowed")
    started = time.monotonic()
    kwargs = {}
    if os.name == "nt":  # pragma: no cover - windows
        kwargs["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP | getattr(subprocess, "CREATE_NO_WINDOW", 0)
    else:
        kwargs["start_new_session"] = True
    with tempfile.TemporaryFile() as out:
        try:
            proc = subprocess.Popen(list(argv), stdout=out, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL,
                                    cwd=cwd, env=env if env is not None else build_env(), shell=False, **kwargs)
        except (OSError, ValueError) as exc:
            return ProcResult(None, False, "", time.monotonic() - started, f"cannot start: {exc}")
        timed_out = False
        try:
            proc.wait(timeout=timeout_s)
        except subprocess.TimeoutExpired:
            timed_out = True
            _kill_tree(proc)
            try:
                proc.wait(timeout=30)
            except subprocess.TimeoutExpired:  # pragma: no cover
                pass
        out.flush()
        size = out.seek(0, os.SEEK_END)
        out.seek(max(0, size - TAIL_BYTES))
        tail = out.read().decode("utf-8", errors="replace")
    return ProcResult(None if timed_out else proc.returncode, timed_out, tail, time.monotonic() - started)
