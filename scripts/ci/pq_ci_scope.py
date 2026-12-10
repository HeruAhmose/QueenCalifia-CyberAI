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
    root = Path(env["RUNNER_TEMP"]).resolve(strict=True)
    fixture = Path(env["QC_TEST_DIR"])
    require(fixture.is_absolute() and fixture.resolve(strict=True) == fixture
            and fixture.parent == root and fixture.name.startswith("pq-test."),
            "invalid disposable fixture root")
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
