"""Conservative Linux guest memory policy for sensitive backup candidates.

No swap settings are changed here. This cannot attest to the hypervisor,
host paging, crash dumps, privileged actors, or swap enabled between samples.
"""
import os
from pathlib import Path
import resource
import stat
import subprocess

MIB = 1024 * 1024
GIB = 1024 * MIB


class ResourcePolicyError(RuntimeError):
    pass


def require(ok, message):
    if not ok:
        raise ResourcePolicyError(message)


def meminfo(raw):
    out = {}
    for line in raw.splitlines():
        key, sep, rest = line.partition(":")
        fields = rest.split()
        if sep and len(fields) == 2 and fields[1] == "kB":
            out[key] = int(fields[0]) * 1024
    require(all(k in out for k in ("MemAvailable", "MemTotal", "SwapTotal")),
            "memory counters unavailable")
    return out


def check_memory(raw, swaps, reserve):
    m = meminfo(raw)
    lines = swaps.splitlines()
    require(lines and lines[0].split()[:2] == ["Filename", "Type"],
            "swap inventory unavailable")
    require(m["SwapTotal"] == 0 and len(lines) == 1,
            "active guest swap is not permitted for sensitive capture")
    require(m["MemAvailable"] >= reserve, "insufficient guest memory headroom")
    return m


def guard(reserve=GIB):
    return check_memory(Path("/proc/meminfo").read_text(),
                        Path("/proc/swaps").read_text(), reserve)


def protect_process():
    # RLIMIT_CORE is inherited by subprocesses; piped core collectors and
    # hypervisor/host memory capture require separate platform controls.
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))


def scratch_guard(limit, path="/dev/shm"):
    require(0 < limit <= GIB, "scratch bound outside policy")
    guard(GIB + limit)
    fs = subprocess.check_output(["/usr/bin/findmnt", "-n", "-o", "FSTYPE",
                                  "--target", path], text=True, timeout=10)
    require(fs.strip() == "tmpfs", "tmpfs scratch required")
    s = os.statvfs(path)
    require(s.f_bavail * s.f_frsize >= limit, "insufficient tmpfs capacity")


def docker_limits(memory_mib=256):
    require(128 <= memory_mib <= 768, "candidate memory limit outside policy")
    return ["--memory", f"{memory_mib}m", "--memory-swap", f"{memory_mib}m",
            "--cpus", "1.0", "--pids-limit", "64", "--ulimit", "core=0:0"]


# Linux descriptor-walk policy for candidate inputs and private output roots.
# Same-UID processes and root are trusted; this is not a sandbox. A root-owned
# sticky scratch directory can contain trusted, non-writable child directories.
class PathPolicyError(ValueError):
    pass


def path_require(ok, message):
    if not ok:
        raise PathPolicyError(message)


def trusted_parts(path):
    path = Path(path)
    path_require(path.anchor == "/" and ".." not in path.parts,
                 "absolute non-traversing path required")
    return path


def check_directory_stat(st, path):
    path_require(stat.S_ISDIR(st.st_mode) and st.st_uid in (0, os.geteuid()),
                 "untrusted directory owner or type")
    sticky_scratch = (str(path) in ("/tmp", "/var/tmp", "/dev/shm")
                      and st.st_uid == 0 and bool(st.st_mode & stat.S_ISVTX))
    path_require(not st.st_mode & 0o022 or sticky_scratch,
                 "writable directory ancestor rejected")


def open_trusted_directory(path, readable=False):
    """Walk components relative to directory FDs; never follow symlinks."""
    path = trusted_parts(path)
    flags = os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    fd = os.open("/", flags)
    current = Path("/")
    try:
        check_directory_stat(os.fstat(fd), current)
        for part in path.parts[1:]:
            current = current / part
            child = os.open(part, flags, dir_fd=fd)
            try:
                check_directory_stat(os.fstat(child), current)
            except BaseException:
                os.close(child)
                raise
            os.close(fd)
            fd = child
        if readable:
            result = os.open(".", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC, dir_fd=fd)
        else:
            result = os.dup(fd)
        return result
    finally:
        os.close(fd)


def open_trusted_regular_at(parent, name):
    """Open a single regular child of an already trusted, live directory FD.

    The caller must establish ancestor trust before obtaining parent.
    Pin and check the leaf before the first read-open, including special files.
    """
    if (not isinstance(name, str) or not name or name in (".", "..")
            or "/" in name or "\x00" in name):
        raise PathPolicyError("single regular input component required")
    parent_stat = os.fstat(parent)
    path_require(stat.S_ISDIR(parent_stat.st_mode)
                 and parent_stat.st_uid in (0, os.geteuid()),
                 "trusted directory descriptor required")
    # The caller already validated ancestry (including the exact sticky
    # scratch exception). Recheck the live parent for permission changes.
    sticky_root = parent_stat.st_uid == 0 and bool(parent_stat.st_mode & stat.S_ISVTX)
    path_require(not parent_stat.st_mode & 0o022 or sticky_root,
                 "writable input parent rejected")
    pin = os.open(name, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=parent)
    try:
        st = os.fstat(pin)
        path_require(stat.S_ISREG(st.st_mode) and st.st_uid in (0, os.geteuid())
                     and not st.st_mode & 0o022, "untrusted regular input")
        # The only procfs component is the kernel-issued live FD number.
        # Intentional procfs reopen of the pinned inode, never the input name.
        proc_fd = os.open("/proc/self/fd", os.O_PATH | os.O_DIRECTORY | os.O_CLOEXEC)
        try:
            fd = os.open(str(pin), os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC,
                         dir_fd=proc_fd)
        finally:
            os.close(proc_fd)
        try:
            path_require(os.path.samestat(st, os.fstat(fd)), "input inode changed")
            return fd
        except BaseException:
            os.close(fd)
            raise
    finally:
        os.close(pin)


def open_trusted_regular(path):
    """Check type and ownership before opening a pinned inode for reading."""
    path = trusted_parts(path)
    path_require(bool(path.name), "regular input name required")
    parent = open_trusted_directory(path.parent)
    try:
        return open_trusted_regular_at(parent, path.name)
    finally:
        os.close(parent)


def open_trusted_executable(path):
    """Resolve ordinary executable aliases without following untrusted paths.

    All traversed directories and symlink inodes must belong to the existing
    root/same-UID trust domain. Link targets are read from pinned Linux
    O_PATH descriptors; kernel magic-link traversal is never requested.
    Return a pinned regular inode, not a reopened canonical pathname.
    """
    path = trusted_parts(path)
    pending = list(path.parts[1:])
    flags = os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC
    stack = [(os.open("/", flags | os.O_DIRECTORY), Path("/"))]
    links = steps = 0
    try:
        check_directory_stat(os.fstat(stack[0][0]), stack[0][1])
        while pending:
            steps += 1
            path_require(steps <= 256, "executable path exceeds walk budget")
            part = pending.pop(0)
            if part == "..":
                path_require(len(stack) > 1, "executable alias escapes root")
                os.close(stack.pop()[0])
                continue
            parent, current = stack[-1]
            pin = os.open(part, flags, dir_fd=parent)
            try:
                st = os.fstat(pin)
                if stat.S_ISLNK(st.st_mode):
                    path_require(st.st_uid in (0, os.geteuid()),
                                 "untrusted executable alias owner")
                    links += 1
                    path_require(links <= 40, "executable alias limit exceeded")
                    target = Path(os.readlink("", dir_fd=pin))
                    path_require(target.anchor in ("", "/"), "invalid executable alias")
                    if target.is_absolute():
                        while len(stack) > 1:
                            os.close(stack.pop()[0])
                        pending = list(target.parts[1:]) + pending
                    else:
                        pending = list(target.parts) + pending
                    continue
                if pending:
                    child = current / part
                    check_directory_stat(st, child)
                    stack.append((os.dup(pin), child))
                    continue
                path_require(stat.S_ISREG(st.st_mode) and st.st_uid in (0, os.geteuid())
                             and not st.st_mode & 0o022, "untrusted executable inode")
                return os.dup(pin)
            finally:
                os.close(pin)
        raise PathPolicyError("regular executable required")
    finally:
        for fd, _ in reversed(stack):
            os.close(fd)
