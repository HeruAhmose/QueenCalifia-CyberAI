"""Exercise private Compose staging and cleanup without invoking Docker."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/edge/verify-runtime.sh"


def private_marker_checker_repo(tmp_path):
    """Only the mock wrapper tests use this synthetic repository/checker.

    The production checker rejects these temporary-root paths. The mock
    checker delegates the exact private walker to the test fixture path, so
    the staging tests can still drive all later branches without actual
    service actions. A separate test uses the real deployment checker and
    proves this temporary root is held before Docker. Native fixed-path
    integration qualification remains independently required.
    """
    repo=tmp_path/"fixture-checker-repo"
    target=repo/"scripts"/"edge"/"check-runtime-marker.py"
    target.parent.mkdir(parents=True)
    source_root=SCRIPT.parents[2]
    marker=tmp_path/"state"/"app"/"cutover"/"SOVEREIGN_EDGE_RUNTIME_AUTHORIZED"
    target.write_text(
        "import pathlib, sys\n"
        f"sys.path.insert(0, {str(source_root)!r})\n"
        "from core.runtime_marker import ABSENT, AUTHORIZED, _inspect_marker\n"
        f"fixture = {str(marker)!r}\n"
        "if len(sys.argv) != 3 or sys.argv[2] != fixture or sys.argv[1] not in ('--absent','--authorized'): raise SystemExit(78)\n"
        "p=pathlib.Path(fixture)\n"
        "expected=ABSENT if sys.argv[1]=='--absent' else AUTHORIZED\n"
        "raise SystemExit(0 if _inspect_marker(p.parts[1:-1],p.name)==expected else 78)\n",encoding="utf-8")
    return str(repo)


@pytest.mark.skipif(sys.platform != "linux" or not shutil.which("bash"), reason="Linux operator script")
@pytest.mark.parametrize("marker_kind", ["absent", "authorized", "dangling", "malformed"])
@pytest.mark.parametrize("mode", ["--preauth", "--authorized"])
def test_actual_runtime_verifier_rejects_custom_root_before_docker(tmp_path,marker_kind,mode):
    fakebin=tmp_path/"bin";fakebin.mkdir()
    trace=tmp_path/"trace"
    docker=fakebin/"docker"
    docker.write_text("#!"+sys.executable+"\nimport pathlib\npathlib.Path("+repr(str(trace))+").write_text('unexpected docker')\nraise SystemExit(99)\n")
    docker.chmod(0o700)
    state=tmp_path/"state"; marker=state/"app"/"cutover"/"SOVEREIGN_EDGE_RUNTIME_AUTHORIZED"
    marker.parent.mkdir(parents=True)
    if marker_kind=="authorized":marker.write_bytes(b"AUTHORIZED")
    elif marker_kind=="dangling":marker.symlink_to(tmp_path/"absent")
    elif marker_kind=="malformed":marker.write_bytes(b"AUTH\nORIZED")
    env_file=tmp_path/"env";env_file.write_text("")
    env={"PATH":str(fakebin)+os.pathsep+os.environ["PATH"],"QC_EDGE_STATE_ROOT":str(state),
         "QC_EDGE_REPO_ROOT":str(SCRIPT.parents[2]),"QC_EDGE_ENV_FILE":str(env_file)}
    r=subprocess.run(["bash",str(SCRIPT),mode],env=env,capture_output=True,text=True,timeout=10)
    assert r.returncode==6 and not trace.exists()
    assert not (state/"evidence").exists()
    assert "invalid" in r.stderr and "SOVEREIGN_EDGE_RUNTIME_EVIDENCE=" not in r.stdout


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
    (tmp_path / "state" / "app" / "cutover").mkdir(parents=True)
    env = dict(os.environ, PATH=str(fakebin) + os.pathsep + os.environ["PATH"],
               QC_EDGE_STATE_ROOT=str(tmp_path / "state"),
               QC_EDGE_REPO_ROOT=private_marker_checker_repo(tmp_path),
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


@pytest.mark.skipif(sys.platform != "linux" or not shutil.which("bash"), reason="Linux operator script")
@pytest.mark.parametrize("stage", ["initial", "during_proof", "before_evidence"])
@pytest.mark.parametrize("kind", ["authorized", "dangling", "malformed"])
def test_runtime_verifier_marker_appearance_fails_closed(tmp_path, stage, kind):
    fakebin = tmp_path / "bin"
    fakebin.mkdir()
    marker = tmp_path / "state" / "app" / "cutover" / "SOVEREIGN_EDGE_RUNTIME_AUTHORIZED"
    marker.parent.mkdir(parents=True)
    trace = tmp_path / "trace"
    trace.write_text("")
    def appear():
        if kind == "authorized":
            marker.write_bytes(b"AUTHORIZED")
        elif kind == "dangling":
            marker.symlink_to(tmp_path / "absent")
        else:
            marker.write_bytes(b"AUTH\nORIZED")
    if stage == "initial":
        appear()
    docker = fakebin / "docker"
    docker.write_text("#!" + sys.executable + "\n" + '''
import json,os,pathlib,sys
args = sys.argv[1:]
trace=pathlib.Path(os.environ["MOCK_TRACE"])
with trace.open("a") as f:f.write(" ".join(args)+"\\n")
marker=pathlib.Path(os.environ["MOCK_MARKER"])
stage=os.environ["MOCK_STAGE"]
kind=os.environ["MOCK_KIND"]
def appear():
    if kind=="authorized":marker.write_bytes(b"AUTHORIZED")
    elif kind=="dangling":marker.symlink_to(marker.parent/"missing")
    else:marker.write_bytes(b"AUTH\\nORIZED")
if args[-1]=="config":print("services: {}")
elif args[-3:]==["up","-d","valkey"]:pass
elif args[0]=="inspect" and args[1]=="-f":
    if "Health" in args[2]:print("healthy")
    else:print("false")
elif args[0]=="exec":
    if "--cert" in args:print("PONG")
    else:
        if "--tls" not in args and stage=="during_proof":appear()
        sys.exit(5)
elif args[0]=="inspect" and len(args)==2:
    if args[1]=="queen-califia-cloudflared" and stage=="before_evidence":appear()
    print(json.dumps([{"NetworkSettings":{"Ports":{}}}]))
else:sys.exit(99)
''', encoding="utf-8")
    docker.chmod(0o700)
    envfile = tmp_path / "env"
    envfile.write_text("")
    env = {"PATH":str(fakebin)+os.pathsep+os.environ["PATH"],
           "QC_EDGE_STATE_ROOT":str(tmp_path/"state"),"QC_EDGE_REPO_ROOT":private_marker_checker_repo(tmp_path),"QC_EDGE_ENV_FILE":str(envfile),
           "QC_EDGE_COMPOSE_FILE":str(tmp_path/"compose.yml"),
           "MOCK_TRACE":str(trace),"MOCK_MARKER":str(marker),"MOCK_STAGE":stage,"MOCK_KIND":kind}
    result=subprocess.run(["bash",str(SCRIPT),"--preauth"],env=env,capture_output=True,text=True,timeout=20)
    assert result.returncode==6, result.stderr
    assert not (tmp_path/"state"/"evidence").exists()
    if stage=="initial":
        assert trace.read_text()==""
    elif stage=="during_proof":
        assert "inspect queen-califia-cloudflared" not in trace.read_text()
    else:
        assert "inspect queen-califia-cloudflared" in trace.read_text()
    assert "SOVEREIGN_EDGE_RUNTIME_EVIDENCE=" not in result.stdout
    if kind=="authorized":
        assert {"initial":"preauthorization proof refused: runtime authorization marker already exists",
                "during_proof":"preauthorization proof invalidated: runtime authorization marker appeared during proof",
                "before_evidence":"preauthorization evidence refused: runtime authorization marker appeared before evidence write"}[stage] in result.stderr
    else:
        assert "malformed, inaccessible" in result.stderr
        assert "runtime authorization marker already exists" not in result.stderr


@pytest.mark.skipif(sys.platform != "linux" or not hasattr(os, "O_PATH"), reason="Linux secure marker predicate")
def test_embedded_evidence_writer_uses_secure_final_recheck(tmp_path):
    """Execute exact embedded predicate; no host fingerprint or evidence operation."""
    import ast
    from core.runtime_marker import ABSENT, AUTHORIZED, HOST_MARKER, INVALID, _inspect_marker
    code = SCRIPT.read_text().rsplit("python3 - <<'PY'\n", 1)[1].split("\nPY", 1)[0]
    tree = ast.parse(code)
    fn = next(x for x in tree.body if isinstance(x, ast.FunctionDef) and x.name == "require_evidence_marker_absent")
    marker = tmp_path / "marker"
    def fixture_status(selector):
        return _inspect_marker(marker.parts[1:-1],marker.name) if os.fspath(selector)==HOST_MARKER else INVALID
    namespace = {"gate": Path(HOST_MARKER), "ABSENT": ABSENT, "AUTHORIZED": AUTHORIZED,
                 "authorization_marker_status": fixture_status}
    exec(compile(ast.Module(body=[fn], type_ignores=[]), str(SCRIPT), "exec"), namespace)
    check = namespace["require_evidence_marker_absent"]
    check()
    marker.symlink_to(tmp_path / "missing")
    with pytest.raises(SystemExit, match="marker malformed, inaccessible"):
        check()
    marker.unlink()
    marker.write_bytes(b"AUTHORIZED")
    with pytest.raises(SystemExit, match="runtime authorization marker appeared before evidence write"):
        check()
    statements = tree.body
    write = next(i for i, x in enumerate(statements)
                 if isinstance(x, ast.Expr) and isinstance(x.value, ast.Call)
                 and isinstance(x.value.func, ast.Attribute) and x.value.func.attr == "write_text")
    preceding = statements[write - 1]
    assert isinstance(preceding, ast.Expr) and isinstance(preceding.value, ast.Call)
    assert isinstance(preceding.value.func, ast.Name) and preceding.value.func.id == "require_evidence_marker_absent"
