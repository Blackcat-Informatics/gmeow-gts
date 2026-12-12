# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""POSIX locked working file for a host that guarantees isolated durable writes."""

import os
import stat
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

from .state_image import UnsupportedState


@dataclass(slots=True)
class _Locked:
    fd: int
    exclusive: bool
    allowed: Callable[[int, int, int], bool]
    extent: int

    def snapshot(self, expected_size: int) -> bytes:
        if self.extent < expected_size:
            raise EOFError("missing working file extent")
        if self.extent != expected_size:
            raise PermissionError("working extent changed or certified")
        raw = os.pread(self.fd, expected_size, 0)
        if len(raw) != expected_size:
            raise OSError("short working file read")
        return raw

    def permitted(self, offset: int, size: int) -> bool:
        return self.exclusive and self.allowed(self.fd, offset, size)

    def write(self, offset: int, data: bytes) -> None:
        if (
            not self.exclusive
            or offset < 0
            or offset + len(data) > self.extent
            or os.fstat(self.fd).st_size != self.extent
            or not self.allowed(self.fd, offset, len(data))
        ):
            raise PermissionError("unauthorized or certified working extent")
        if os.pwrite(self.fd, data, offset) != len(data):
            raise OSError("short working file write")

    def flush(self) -> None:
        os.fsync(self.fd)


@dataclass(frozen=True, slots=True)
class StateFile:
    """Acquire a new open file description for each cooperating reader or writer.

    The host must own the directory, prevent path replacement and confirm that
    the filesystem supplies stable identity, isolated writes and durable fsync.
    The grant must reject every range protected by an exact-byte certification.
    """

    path: Path
    supports_publication: Callable[[int], bool]
    allowed: Callable[[int, int, int], bool]

    @contextmanager
    def locked(self, *, exclusive: bool) -> Iterator[_Locked]:
        if os.name != "posix":
            raise UnsupportedState("POSIX locking required")
        import fcntl

        flags = os.O_RDWR if exclusive else os.O_RDONLY
        fd = os.open(self.path, flags | os.O_NOFOLLOW | os.O_NONBLOCK)
        try:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                raise UnsupportedState("regular file required")
            fcntl.flock(fd, fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH)
            if not self.supports_publication(fd):
                raise UnsupportedState("storage contract unavailable")
            yield _Locked(fd, exclusive, self.allowed, os.fstat(fd).st_size)
        finally:
            os.close(fd)
