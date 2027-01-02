"""Disposable CI authority checks, not remote runner attestation."""
from contextlib import contextmanager
import os
from pathlib import Path
import re
import stat
import sys

# Reuse the production candidate's Linux descriptor-walk policy rather
# than resolve environment-supplied paths before checking their authority.
sys.path.insert(0, str(Path(__file__).absolute().parents[1] / "edge"))
from backup_resource_policy import open_trusted_directory, open_trusted_regular_at, PathPolicyError


def require(ok, message):
    if not ok:
        raise ValueError(message)


@contextmanager
def runner_scope(env):
    """Yield the validated fixture FD only for the lifetime of this scope."""
    require(env.get("GITHUB_ACTIONS") == "true" and
            env.get("RUNNER_ENVIRONMENT") == "github-hosted",
            "hosted GitHub Actions runner required")
    run = env.get("GITHUB_RUN_ID", "")
    attempt = env.get("GITHUB_RUN_ATTEMPT", "")
    if not (re.fullmatch(r"[1-9][0-9]{0,19}", run)
            and re.fullmatch(r"[1-9][0-9]{0,9}", attempt)):
        raise ValueError("invalid workflow identity")
    # Reconstruct names from numeric run identity, never from a supplied path.
    run_id = f"{int(run)}-{int(attempt)}"
    name = "qc-snapshot-ci-" + run_id
    require(env.get("QC_CI_PG_CONTAINER") == name, "container name not bound to run")
    raw_port = env.get("QC_CI_PG_PORT", "")
    require(re.fullmatch(r"[1-9][0-9]{0,4}", raw_port), "invalid loopback port")
    port = int(raw_port)
    require(port <= 65535, "invalid loopback port")
    root = Path(env.get("RUNNER_TEMP", ""))
    candidate = Path(env.get("QC_TEST_DIR", ""))
    fixture_name = "pq-test." + run_id
    # Bind the fixture to this run and attempt, not just a plausible basename.
    require(root.is_absolute() and candidate.is_absolute()
            and candidate == root / fixture_name,
            "invalid disposable fixture root")
    try:
        root_fd = open_trusted_directory(root)
        try:
            root_st = os.fstat(root_fd)
            require(stat.S_ISDIR(root_st.st_mode) and root_st.st_uid == os.getuid()
                    and not (stat.S_IMODE(root_st.st_mode) & 0o022),
                    "runner temp ownership or mode mismatch")
            # Open the fixture relative to the validated root, not by a
            # second absolute lookup. Reject symlinks at the final component.
            fixture_fd = os.open(fixture_name, os.O_PATH | os.O_DIRECTORY |
                                 os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=root_fd)
            try:
                st = os.fstat(fixture_fd)
                require(stat.S_ISDIR(st.st_mode) and st.st_uid == os.getuid()
                        and stat.S_IMODE(st.st_mode) == 0o700,
                        "fixture ownership or mode mismatch")
            except BaseException:
                os.close(fixture_fd)
                raise
        finally:
            os.close(root_fd)
    except (PathPolicyError, OSError):
        raise ValueError("untrusted disposable fixture path") from None
    # Keep the exact validated directory alive across the consumer read.
    # The runner, root and same-UID processes remain trusted.
    try:
        yield name, port, fixture_fd, run_id
    finally:
        os.close(fixture_fd)


def read_disposable_identity(fixture_fd):
    """Read the fixed synthetic CI identity relative to a live fixture FD."""
    try:
        st = os.fstat(fixture_fd)
        require(stat.S_ISDIR(st.st_mode) and st.st_uid == os.getuid()
                and stat.S_IMODE(st.st_mode) == 0o700,
                "private disposable identity directory required")
        fd = open_trusted_regular_at(fixture_fd, "identity.txt")
        with os.fdopen(fd, "rb") as stream:
            before = os.fstat(stream.fileno())
            require(before.st_uid == os.getuid()
                    and stat.S_IMODE(before.st_mode) == 0o600
                    and 0 < before.st_size <= 8192,
                    "private bounded CI identity required")
            raw = stream.read(8193)
            after = os.fstat(stream.fileno())
            require(len(raw) == before.st_size and
                    (after.st_size, after.st_mtime_ns, after.st_ctime_ns,
                     after.st_uid, after.st_mode) ==
                    (before.st_size, before.st_mtime_ns, before.st_ctime_ns,
                     before.st_uid, before.st_mode),
                    "CI identity changed while reading")
            return raw
    except (PathPolicyError, OSError):
        raise ValueError("untrusted disposable identity") from None


def check_container(rows, name, port, run_id):
    require(isinstance(rows, list) and len(rows) == 1, "exact container inspection required")
    row = rows[0]
    require(row["Name"] == "/" + name and row["State"]["Running"] is True,
            "container not running under expected name")
    require(row["Config"]["Labels"].get("org.queen-califia.ci-run") == run_id,
            "container run label mismatch")
    require(row["HostConfig"]["Privileged"] is False
            and row["HostConfig"]["NetworkMode"] != "host", "unsafe container mode")
    require(row["NetworkSettings"]["Ports"] == {
        "5432/tcp": [{"HostIp": "127.0.0.1", "HostPort": str(port)}]
    }, "unexpected container port exposure")
    ident = row["Id"]
    require(re.fullmatch(r"[0-9a-f]{64}", ident), "invalid container identity")
    return ident
