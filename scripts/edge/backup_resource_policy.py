"""Conservative Linux guest memory policy for sensitive backup candidates.

No swap settings are changed here. This cannot attest to the hypervisor,
host paging, crash dumps, privileged actors, or swap enabled between samples.
"""
import os
from pathlib import Path
import resource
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
