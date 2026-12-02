"""Cross-process, crash-safe file locks (OS releases them when the process dies).

Not used for the release publisher's shared lock: that lock belongs to the certified publisher and the
factory must never create a competing one. These locks only serialise the factory's own jobs.
"""
from __future__ import annotations

import os
from pathlib import Path

try:  # pragma: no cover - platform branch
    import msvcrt  # type: ignore
    _WINDOWS = True
except ImportError:  # pragma: no cover
    import fcntl  # type: ignore
    _WINDOWS = False


class FileLock:
    def __init__(self, path: Path):
        self.path = Path(path)
        self._fd = None

    def try_acquire(self) -> bool:
        if self._fd is not None:
            return True
        self.path.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(str(self.path), os.O_RDWR | os.O_CREAT, 0o600)
        try:
            if _WINDOWS:  # pragma: no cover
                os.lseek(fd, 0, os.SEEK_SET)
                msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
            else:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            os.close(fd)
            return False
        self._fd = fd
        return True

    def release(self) -> None:
        if self._fd is None:
            return
        try:
            if _WINDOWS:  # pragma: no cover
                os.lseek(self._fd, 0, os.SEEK_SET)
                msvcrt.locking(self._fd, msvcrt.LK_UNLCK, 1)
            else:
                fcntl.flock(self._fd, fcntl.LOCK_UN)
        finally:
            os.close(self._fd)
            self._fd = None

    def __enter__(self):
        if not self.try_acquire():
            raise BlockingIOError(str(self.path))
        return self

    def __exit__(self, *exc):
        self.release()
