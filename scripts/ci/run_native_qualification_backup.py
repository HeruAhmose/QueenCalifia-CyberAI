"""Run existing PostgreSQL backup contract against the contained synthetic DBs."""
import contextlib, hashlib, json, os, pathlib, runpy, sys
import qc_native_full_guard as guard
from qc_native_pytest_guard import DENIED
ROOT = pathlib.Path.cwd()
assert ROOT == pathlib.Path("/tmp/qc-run")
sys.path.insert(0,str(ROOT))
assert len(sys.argv) == 2 and sys.argv[1] in ("seed", "verify")
mode = sys.argv[1]
os.environ["QC_NATIVE_SCOPE"] = "backup"
os.environ["QC_PRODUCTION"] = "0"
os.environ["QC_NO_AUTH"] = "0"
os.environ["HOME"] = "/tmp"
guard.pytest_configure(None)
source = "postgresql://queen:queen-ci@127.0.0.1:5432/queen_backup_ci"
restore = "postgresql://queen:queen-ci@127.0.0.1:5432/queen_restore_ci"
def run(path, args=(), output=None, input_path=None):
    sys.argv = [path, *args]
    with contextlib.ExitStack() as stack:
        if output:
            stack.enter_context(contextlib.redirect_stdout(stack.enter_context(open(output,"w"))))
        if input_path:
            previous = sys.stdin
            sys.stdin = stack.enter_context(open(input_path))
            stack.callback(setattr, sys, "stdin", previous)
        try:
            runpy.run_path(path,run_name="__main__")
        except SystemExit as e:
            if e.code not in (None,0):
                raise
runtime = "/tmp/qc-runtime-manifest.json"
whole = "/tmp/qc-database-manifest.json"
if mode == "seed":
    os.environ["QC_BACKUP_SOURCE_URL"] = source
    run("scripts/ci/seed_backup_restore_contract.py", output=runtime)
    os.environ["QC_DATABASE_URL"] = source
    run("scripts/postgres_database_manifest.py", output=whole)
    for p in [runtime,whole]:
        data=pathlib.Path(p).read_bytes()
        parsed=json.loads(data)
        assert isinstance(parsed,dict) and parsed
        print("QC_NATIVE_BACKUP_MANIFEST",pathlib.Path(p).name,len(data),hashlib.sha256(data).hexdigest())
else:
    run("scripts/migrate_runtime_state_to_postgres.py", ["--database-url",restore,"--verify-manifest-stdin"],input_path=runtime)
    os.environ["QC_DATABASE_URL"] = restore
    run("scripts/postgres_database_manifest.py",["--verify-stdin"],input_path=whole)
assert not DENIED, DENIED
print("QC_NATIVE_BACKUP_GUARD_DENIED_COUNT=0")
print("QC_NATIVE_BACKUP_"+mode.upper()+"=PASS")
