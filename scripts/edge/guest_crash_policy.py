"""Read-only guest crash-policy observation; no system settings are changed."""
import json
import os
import stat
from pathlib import Path

MAX_VALUE = 4096


def classify(pattern, dumpable, limits, *, uses_pid, null_device):
    # This matches only the reviewed interim policy, not arbitrary non-pipe paths.
    pattern_ok = type(pattern) is str and pattern == "/dev/null"
    pid_ok = type(uses_pid) is str and uses_pid == "0"
    device_ok = null_device is True
    dumpable_ok = type(dumpable) is str and dumpable == "0"
    limits_ok = (type(limits) is tuple and len(limits) == 2
                 and all(type(x) is int and x == 0 for x in limits))
    return {"nonpiped_reviewed_pattern": pattern_ok,
            "privileged_dump_denial": dumpable_ok,
            "no_pid_suffix": pid_ok,
            "collector_null_device_verified": device_ok,
            "observed_process_zero_core_limits": limits_ok,
            "candidate_policy_match": pattern_ok and pid_ok and device_ok and dumpable_ok and limits_ok,
            "independent_acceptance": False, "production_authorized": False}


def read_setting(path):
    try:
        with Path(path).open("rb") as stream:
            raw = stream.read(MAX_VALUE + 1)
        if len(raw) > MAX_VALUE:
            return None
        return raw.decode("ascii").rstrip("\n")
    except (OSError, UnicodeError):
        return None


def is_null_device(st):
    return (stat.S_ISCHR(st.st_mode)
            and os.major(st.st_rdev) == 1 and os.minor(st.st_rdev) == 3)


def observe_null_device():
    try:
        return is_null_device(os.lstat("/dev/null"))
    except OSError:
        return False


def main():
    import resource
    result = classify(read_setting("/proc/sys/kernel/core_pattern"),
                      read_setting("/proc/sys/fs/suid_dumpable"),
                      resource.getrlimit(resource.RLIMIT_CORE),
                      uses_pid=read_setting("/proc/sys/kernel/core_uses_pid"),
                      null_device=observe_null_device())
    print(json.dumps({"schema": "qc-guest-crash-observation-v2",
                      "process_scope": "collector-only",
                      "result": result}, sort_keys=True))
    return 0 if result["candidate_policy_match"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
