"""Linux-only fail-closed inspection of a fixed, owner-managed runtime marker.

No mutation and no authorization beyond its exact transport token. Directory
components and file are opened relative to pinned descriptors without following
symlinks. An O_PATH handle allows regular-file validation before opening for read,
even if a caller supplies a FIFO, device or other nonregular file.
"""
from __future__ import annotations

import os
from pathlib import Path
import stat

AUTHORIZED = "authorized"
ABSENT = "absent"
INVALID = "invalid"
VALID_TOKENS = frozenset((b"AUTHORIZED", b"AUTHORIZED\n", b"AUTHORIZED\r\n"))


def authorization_marker_status(path: str | os.PathLike[str]) -> str:
    """Return authorized, absent in a real parent, or invalid; no contents logged."""
    dfd = record = readfd = None
    try:
        p = Path(path)
        if not p.is_absolute() or ".." in p.parts or len(p.parts) < 2:
            return INVALID
        # All edge host/container callers are Linux. Unsupported secure open
        # primitives must fail closed rather than use a weaker portable path.
        directory_flags = os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_PATH
        dfd = os.open("/", directory_flags)
        for part in p.parts[1:-1]:
            child = os.open(part, directory_flags, dir_fd=dfd)
            os.close(dfd)
            dfd = child
        try:
            record = os.open(p.name, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=dfd)
        except FileNotFoundError:
            return ABSENT
        seen = os.fstat(record)
        if not stat.S_ISREG(seen.st_mode):
            return INVALID
        # Read the pinned regular inode, not a name that can be substituted.
        readfd = os.open(f"/proc/self/fd/{record}", os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC)
        observed = os.fstat(readfd)
        if (not stat.S_ISREG(observed.st_mode)
                or (observed.st_dev, observed.st_ino) != (seen.st_dev, seen.st_ino)):
            return INVALID
        with os.fdopen(readfd, "rb") as stream:
            readfd = None
            token = stream.read(13)  # AUTHORIZED + CRLF + one extra-byte sentinel.
        return AUTHORIZED if token in VALID_TOKENS else INVALID
    except (OSError, AttributeError, NotImplementedError, TypeError, ValueError):
        return INVALID
    finally:
        for fd in (readfd, record, dfd):
            if fd is not None:
                os.close(fd)
