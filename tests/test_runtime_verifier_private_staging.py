"""Exercise private Compose staging and cleanup without invoking Docker."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/edge/verify-runtime.sh"


@pytest.mark.skipif(sys.platform != "linux" or not shutil.which("bash"), reason="Linux operator script")
@pytest.mark.parametrize(("case", "expected"), [("config_failure", 17), ("published_ports", 3), ("up_failure", 41)])
def test_runtime_verifier_private_staging(tmp_path, case, expected):
    fakebin = tmp_path / "bin"
    fakebin.mkdir()
    docker = fakebin / "docker"
    docker.write_text("#!" + sys.executable + "\n" + '''
import json, os, pathlib, stat, sys
args = sys.argv[1:]
if args[-1] == "config":
    target = pathlib.Path(os.readlink("/proc/self/fd/1"))
    record = {"path": str(target), "file_mode": stat.S_IMODE(target.stat().st_mode),
              "dir_mode": stat.S_IMODE(target.parent.stat().st_mode)}
    pathlib.Path(os.environ["MOCK_CAPTURE"]).write_text(json.dumps(record))
    if os.environ["MOCK_CASE"] == "config_failure":
        print("synthetic-secret")
        sys.exit(17)
    print("services: {}" if os.environ["MOCK_CASE"] != "published_ports" else "    ports:")
    sys.exit(0)
if args[-3:] == ["up", "-d", "valkey"]:
    sys.exit(41)
sys.exit(99)
''', encoding="utf-8")
    docker.chmod(0o700)
    env_file = tmp_path / "env"
    env_file.write_text("", encoding="utf-8")
    capture = tmp_path / "capture.json"
    env = dict(os.environ, PATH=str(fakebin) + os.pathsep + os.environ["PATH"],
               QC_EDGE_STATE_ROOT=str(tmp_path / "state"),
               QC_EDGE_ENV_FILE=str(env_file),
               QC_EDGE_COMPOSE_FILE=str(tmp_path / "compose.yml"),
               MOCK_CAPTURE=str(capture), MOCK_CASE=case)
    result = subprocess.run(["bash", str(SCRIPT), "--preauth"], env=env,
                            capture_output=True, text=True, timeout=20)
    assert result.returncode == expected, result.stderr
    record = json.loads(capture.read_text())
    target = Path(record["path"])
    assert target.parent.name.startswith("qc-runtime.")
    assert record["file_mode"] == 0o600
    assert record["dir_mode"] == 0o700
    assert not target.parent.exists()
    assert "synthetic-secret" not in result.stdout + result.stderr
