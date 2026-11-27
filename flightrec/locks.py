from __future__ import annotations

import hashlib
import sys
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

if sys.platform == "win32":
    import msvcrt
else:
    import fcntl


class ResourceLockManager:
    """Re-entrant per-resource lock safe across both threads and OS processes."""

    def __init__(self, lock_dir: str | Path | None = None) -> None:
        self.lock_dir = Path(lock_dir) if lock_dir is not None else None
        if self.lock_dir is not None:
            self.lock_dir.mkdir(parents=True, exist_ok=True)
        self._guard = threading.Lock()
        self._thread_locks: dict[str, threading.RLock] = {}
        self._local = threading.local()

    def _get_thread_lock(self, resource: str) -> threading.RLock:
        with self._guard:
            lock = self._thread_locks.get(resource)
            if lock is None:
                lock = threading.RLock()
                self._thread_locks[resource] = lock
            return lock

    def _depths(self) -> dict[str, int]:
        depths: dict[str, int] | None = getattr(self._local, "depths", None)
        if depths is None:
            depths = {}
            self._local.depths = depths
        return depths

    @contextmanager
    def acquire(self, resource: str) -> Iterator[None]:
        key = resource or "__global__"
        t_lock = self._get_thread_lock(key)
        t_lock.acquire()
        depths = self._depths()
        depth = depths.get(key, 0)
        depths[key] = depth + 1

        fh = None
        try:
            if depth == 0 and self.lock_dir is not None:
                digest = hashlib.sha256(key.encode("utf-8")).hexdigest()[:24]
                lock_path = self.lock_dir / f"{digest}.lock"
                fh = open(lock_path, "a+b")  # noqa: SIM115
                fh.seek(0)
                fh.write(b"\0")
                fh.flush()
                fh.seek(0)
                self._acquire_os_lock(fh.fileno())
            yield
        finally:
            try:
                if depth == 0 and fh is not None:
                    try:
                        fh.seek(0)
                        self._release_os_lock(fh.fileno())
                    finally:
                        fh.close()
            finally:
                new_depth = depths.get(key, 1) - 1
                if new_depth <= 0:
                    depths.pop(key, None)
                else:
                    depths[key] = new_depth
                t_lock.release()

    @staticmethod
    def _acquire_os_lock(fd: int) -> None:
        if sys.platform == "win32":
            while True:
                try:
                    msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
                    return
                except OSError:
                    time.sleep(0.002)
        else:
            fcntl.flock(fd, fcntl.LOCK_EX)

    @staticmethod
    def _release_os_lock(fd: int) -> None:
        if sys.platform == "win32":
            msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
        else:
            fcntl.flock(fd, fcntl.LOCK_UN)
