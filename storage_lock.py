"""Lifecycle exclusion and bounded, reentrant control-plane mutations."""

from __future__ import annotations

import fcntl
import os
import stat
import threading
import time
from collections.abc import Generator
from contextlib import ExitStack, contextmanager
from pathlib import Path

from errors import StorageError


@contextmanager
def directory_lock(path: Path, *, exclusive: bool = False) -> Generator[int]:
    """Hold the directory inode across startup, service life or replacement."""
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        mode = fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH
        try:
            fcntl.flock(fd, mode | fcntl.LOCK_NB)
        except BlockingIOError:
            raise StorageError(
                "Node is running or maintenance is in progress"
            ) from None
        if not os.path.samestat(os.fstat(fd), path.stat(follow_symlinks=False)):
            raise StorageError("Data directory changed during lock acquisition")
        yield fd
    finally:
        os.close(fd)


class StorageLock:
    def __init__(self, path: Path, timeout: float) -> None:
        if not 0 <= timeout < float("inf"):
            raise StorageError("Invalid storage lock timeout")
        self.path = path
        self.timeout = timeout
        self._thread_lock = threading.RLock()
        self._held = False

    def _lock_file(self, fd: int, deadline: float, *, read_only: bool) -> None:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise StorageError("Invalid storage lock file")
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise StorageError("Storage lock timed out") from None
                time.sleep(min(0.01, remaining))
        if not os.path.samestat(info, self.path.stat(follow_symlinks=False)):
            raise StorageError("Storage lock changed during acquisition")
        if not read_only and stat.S_IMODE(info.st_mode) != 0o600:
            os.fchmod(fd, 0o600)

    @contextmanager
    def acquire(self, *, read_only: bool = False) -> Generator[None]:
        """Keep the flock inode stable; closing the descriptor releases the lock."""
        deadline = time.monotonic() + self.timeout
        with ExitStack() as cleanup:
            if not self._thread_lock.acquire(timeout=self.timeout):
                raise StorageError("Storage lock timed out")
            cleanup.callback(self._thread_lock.release)
            if self._held:
                # The RLock guarantees this is the same owning thread.
                yield
                return
            try:
                flags = os.O_RDONLY if read_only else os.O_RDWR | os.O_CREAT
                if not read_only:
                    self.path.parent.mkdir(parents=True, exist_ok=True)
                fd = os.open(self.path, flags | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
                cleanup.callback(os.close, fd)
                self._lock_file(fd, deadline, read_only=read_only)
            except OSError as exc:
                raise StorageError("Storage lock unavailable") from exc
            self._held = True
            try:
                yield
            finally:
                self._held = False
