"""Linux-only fail-closed inspection of a fixed, owner-managed runtime marker.

No mutation and no authorization beyond its exact transport token. Directory
components and file are opened relative to pinned descriptors without following
symlinks. An O_PATH handle allows regular-file validation before opening for read,
even if a caller supplies a FIFO, device or other nonregular file.
"""
from __future__ import annotations

import os
import stat

AUTHORIZED = "authorized"
ABSENT = "absent"
INVALID = "invalid"
VALID_TOKENS = frozenset((b"AUTHORIZED", b"AUTHORIZED\n", b"AUTHORIZED\r\n"))


HOST_MARKER = "/srv/queen-califia/app/cutover/SOVEREIGN_EDGE_RUNTIME_AUTHORIZED"
CONTAINER_MARKER = "/var/lib/queen-califia/cutover/SOVEREIGN_EDGE_RUNTIME_AUTHORIZED"


def authorization_marker_status(path: str | os.PathLike[str]) -> str:
    """Select exactly one fixed deployment marker, never forward caller path bytes.

    Path strings are selectors, not filesystem inputs; unsupported selectors are
    invalid even if their target exists, contains the token, or is absent.
    """
    try:
        selector = os.fspath(path)
    except (TypeError, ValueError, OSError):
        return INVALID
    if selector == HOST_MARKER:
        return _inspect_marker(("srv", "queen-califia", "app", "cutover"),
                               "SOVEREIGN_EDGE_RUNTIME_AUTHORIZED")
    if selector == CONTAINER_MARKER:
        return _inspect_marker(("var", "lib", "queen-califia", "cutover"),
                               "SOVEREIGN_EDGE_RUNTIME_AUTHORIZED")
    return INVALID


def _inspect_marker(parts: tuple[str, ...], name: str) -> str:
    """Private descriptor walker; deployment callers supply only literal names."""
    dfd = record = readfd = None
    try:
        if not parts or any(not part or part in (".", "..") or "/" in part or "\x00" in part
                            for part in (*parts, name)):
            return INVALID
        # All edge host/container callers are Linux. Unsupported secure open
        # primitives must fail closed rather than use a weaker portable path.
        directory_flags = os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_PATH
        dfd = os.open("/", directory_flags)
        for part in parts:
            child = os.open(part, directory_flags, dir_fd=dfd)
            os.close(dfd)
            dfd = child
        try:
            record = os.open(name, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=dfd)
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
