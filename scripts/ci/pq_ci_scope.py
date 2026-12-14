"""Disposable CI authority checks, not remote runner attestation."""
import os
from pathlib import Path
import re
import stat


def require(ok, message):
    if not ok:
        raise ValueError(message)


def runner_scope(env):
    require(env.get("GITHUB_ACTIONS") == "true" and
            env.get("RUNNER_ENVIRONMENT") == "github-hosted",
            "hosted GitHub Actions runner required")
    run = env.get("GITHUB_RUN_ID", "")
    attempt = env.get("GITHUB_RUN_ATTEMPT", "")
    require(re.fullmatch(r"[1-9][0-9]{0,19}", run) and
            re.fullmatch(r"[1-9][0-9]{0,9}", attempt), "invalid workflow identity")
    run_id = run + "-" + attempt
    name = "qc-snapshot-ci-" + run_id
    require(env.get("QC_CI_PG_CONTAINER") == name, "container name not bound to run")
    raw_port = env.get("QC_CI_PG_PORT", "")
    require(re.fullmatch(r"[1-9][0-9]{0,4}", raw_port), "invalid loopback port")
    port = int(raw_port)
    require(port <= 65535, "invalid loopback port")
    root = Path(env.get("RUNNER_TEMP", ""))
    candidate = Path(env.get("QC_TEST_DIR", ""))
    # Check lexical containment and the exact mktemp naming contract before
    # touching the candidate on disk; never resolve an arbitrary fixture path.
    require(root.is_absolute() and candidate.is_absolute()
            and candidate.parent == root
            and re.fullmatch(r"pq-test\.[A-Za-z0-9]{8}", candidate.name),
            "invalid disposable fixture root")
    require(root.resolve(strict=True) == root, "noncanonical runner temp root")
    root_st = root.lstat()
    require(stat.S_ISDIR(root_st.st_mode) and root_st.st_uid == os.getuid()
            and not (stat.S_IMODE(root_st.st_mode) & 0o022),
            "runner temp ownership or mode mismatch")
    fixture = root / candidate.name
    st = fixture.lstat()
    require(stat.S_ISDIR(st.st_mode) and st.st_uid == os.getuid()
            and stat.S_IMODE(st.st_mode) == 0o700, "fixture ownership or mode mismatch")
    return name, port, fixture, run_id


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
