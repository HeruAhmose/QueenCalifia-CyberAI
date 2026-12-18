#!/usr/bin/env python3
"""Operator-host acceptance of the exact review commit, not a cutover tool.

Preflight by default; --capture explicitly permits bounded read-only Neon
snapshot and mTLS replication capture. No database restore, recipient change,
service restart, swap change, package install, timer, cloud upload or RBAC.
Private report and candidate ciphertexts remain in a unique local directory.
"""
import argparse
import datetime
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import signal
import shutil
import subprocess
import sys
import tempfile
import time

import backup_resource_policy as policy

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
ENV = {"PATH": "/usr/bin:/bin", "LC_ALL": "C"}
MIB = policy.MIB
MAX_OUTPUT = 64 * MIB
RESERVE = policy.GIB
require = policy.require


def load(name, filename):
    spec = importlib.util.spec_from_file_location(name, HERE / filename)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


logical = load("logical", "produce-postgres-logical.py")
valkey = load("valkey", "produce-valkey-rdb.py")
adapter = load("adapter", "encrypt-backup-pq.py")


def utc():
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def git(*args):
    return subprocess.check_output(["/usr/bin/git", "-C", str(REPO), *args],
                                   env=ENV, text=True, timeout=15).strip()


def sample():
    m = policy.meminfo(Path("/proc/meminfo").read_text())
    vm = dict(line.split() for line in Path("/proc/vmstat").read_text().splitlines())
    cpu = [int(x) for x in Path("/proc/stat").read_text().splitlines()[0].split()[1:9]]
    require(len(cpu) == 8, "CPU counters unavailable")
    swaps = Path("/proc/swaps").read_text()
    return {"at_utc": utc(), "monotonic": time.monotonic(),
            "mem_available_bytes": m["MemAvailable"], "swap_total_bytes": m["SwapTotal"],
            "swap_devices": max(0, len(swaps.splitlines()) - 1),
            "swap_in_pages": int(vm["pswpin"]), "swap_out_pages": int(vm["pswpout"]),
            "oom_kills": int(vm["oom_kill"]), "cpu_total_ticks": sum(cpu),
            "cpu_idle_ticks": cpu[3] + cpu[4], "load1": os.getloadavg()[0]}


def check_sample(first, current):
    require(current["swap_total_bytes"] == 0 and current["swap_devices"] == 0,
            "guest swap became active")
    require(current["mem_available_bytes"] >= RESERVE, "guest memory floor breached")
    require(all(current[k] == first[k] for k in ("swap_in_pages", "swap_out_pages", "oom_kills")),
            "swap or OOM counter changed")


def summarize(samples):
    start, end = samples[0], samples[-1]
    total = end["cpu_total_ticks"] - start["cpu_total_ticks"]
    idle = end["cpu_idle_ticks"] - start["cpu_idle_ticks"]
    return {"samples": len(samples), "duration_seconds": round(end["monotonic"]-start["monotonic"], 3),
            "min_mem_available_bytes": min(x["mem_available_bytes"] for x in samples),
            "peak_load1": max(x["load1"] for x in samples),
            "mean_guest_cpu_busy_pct": round(100 * (total-idle)/total, 2) if total > 0 else None,
            "swap_in_delta_pages": end["swap_in_pages"]-start["swap_in_pages"],
            "swap_out_delta_pages": end["swap_out_pages"]-start["swap_out_pages"],
            "oom_kill_delta": end["oom_kills"]-start["oom_kills"]}


def observe(seconds):
    samples = [sample()]
    check_sample(samples[0], samples[0])
    for _ in range(seconds):
        time.sleep(1)
        samples.append(sample())
        check_sample(samples[0], samples[-1])
    return summarize(samples)


def valkey_metrics(image):
    fp = valkey.fingerprint(image)
    out = {}
    for section, fields in (
        ("memory", ("used_memory", "used_memory_rss", "used_memory_peak")),
        ("persistence", ("loading", "rdb_bgsave_in_progress", "aof_rewrite_in_progress",
                         "rdb_last_cow_size", "rdb_last_bgsave_status", "aof_last_write_status")),
        ("stats", ("latest_fork_usec", "total_forks")),
    ):
        raw = valkey.query("exec", fp[2], "valkey-cli", "--raw", *valkey.TLS, "INFO", section)
        for field in fields:
            values = re.findall(r"^" + field + r":([0-9]+|ok|err)\r?$", raw, re.M)
            require(len(values) == 1, "required Valkey metric unavailable")
            out[field] = int(values[0]) if values[0].isdigit() else values[0]
    return fp, out


def docker_capabilities():
    # JSON API field spelling is independent of Go template struct names.
    data = json.loads(valkey.query("info", "--format", "{{json .}}"))
    names = ("MemoryLimit", "SwapLimit", "CpuCfsQuota", "PidsLimit")
    require(isinstance(data, dict) and all(data.get(n) is True for n in names),
            "Docker resource controllers unavailable or unverified")
    return {n: data[n] for n in names}


def preflight(a):
    require(os.geteuid() != 0, "operator must be unprivileged")
    require(re.fullmatch(r"[0-9a-f]{40}", a.commit) is not None, "exact commit required")
    require(git("rev-parse", "HEAD") == a.commit and not git("status", "--porcelain"),
            "review worktree commit or cleanliness mismatch")
    policy.protect_process()
    policy.scratch_guard(MAX_OUTPUT)
    logical.marker_closed()
    adapter.toolchain()
    require(adapter.digest(adapter.ROOT / "policy-stage.json") == a.stage_sha256,
            "accepted stage manifest mismatch")
    require(adapter.digest(adapter.ROOT / adapter.PUBLIC) == a.recipient_sha256,
            "accepted recipient mismatch")
    params = logical.load_params(a.env_file)
    require(params[0] == a.expected_neon_host, "unexpected direct Neon authority")
    import psycopg
    require(psycopg.__version__ == "3.3.4", "reviewed psycopg version required")
    require(not any(k.startswith("PG") for k in os.environ), "inherited libpq environment forbidden")
    for image in (a.pg_image, a.valkey_image):
        require(re.fullmatch(r"sha256:[0-9a-f]{64}", image) is not None, "pinned local image required")
        require(valkey.query("image", "inspect", "--format", "{{.Id}}", image) == image,
                "pinned local image missing")
    # Check the actual daemon's advertised resource controller capability.
    docker_capabilities()
    fp, metrics = valkey_metrics(a.valkey_image)
    require(metrics["used_memory"] <= 128 * MIB
            and all(metrics[k] == 0 for k in ("loading", "rdb_bgsave_in_progress", "aof_rewrite_in_progress"))
            and metrics["rdb_last_bgsave_status"] == "ok" and metrics["aof_last_write_status"] == "ok",
            "Valkey source is busy or outside initial budget")
    policy.guard(RESERVE + 2 * metrics["used_memory"] + MAX_OUTPUT)
    require(shutil.disk_usage(Path.home()).free >= 2 * policy.GIB,
            "insufficient candidate disk capacity")
    require(not valkey.query("ps", "-a", "--filter", "label=org.queen-califia.rdb-candidate", "--format", "{{.Names}}")
            and not valkey.query("ps", "-a", "--filter", "label=org.queen-califia.snapshot-candidate", "--format", "{{.Names}}"),
            "existing candidate container requires review")
    return fp, metrics


def run_capture(a, directory, name, command, report):
    output = directory / (name + ".age")
    full = [sys.executable, str(HERE / "encrypt-backup-pq.py"),
            "--output", str(output), "--max-output-bytes", str(MAX_OUTPUT),
            "--timeout-seconds", "1000" if name == "postgres" else "400",
            "--", sys.executable, *command]
    samples = [sample()]
    check_sample(samples[0], samples[0])
    child = None
    start = time.monotonic()
    try:
        # Only synthetic/status output is expected; do not persist raw process
        # diagnostics or connection details. Child uses existing sudo context.
        with tempfile.TemporaryFile(dir="/dev/shm") as diagnostics, subprocess.Popen(
                full, stdout=subprocess.DEVNULL, stderr=diagnostics) as child:
            try:
                while child.poll() is None:
                    time.sleep(1)
                    s = sample()
                    samples.append(s)
                    check_sample(samples[0], s)
                    require(time.monotonic() - start <= (1120 if name == "postgres" else 520),
                            "operator capture deadline exceeded")
                if child.returncode != 0:
                    diagnostics.seek(max(0, os.fstat(diagnostics.fileno()).st_size - 32768))
                    raw = diagnostics.read(32768).decode("utf-8", errors="replace")
                    # Only known constant markers and policy categories, not raw logs.
                    safe = ("QC_PG_SNAPSHOT_BUNDLE_STOP", "QC_VALKEY_NATIVE_RDB_STOP",
                            "QC_PQ_CANDIDATE_STOP")
                    report.setdefault("failure_markers", {})[name] = [
                        marker for marker in safe if re.search(r"(?m)^" + marker + "=", raw)]
                    raise policy.ResourcePolicyError("candidate producer or encryption failed: " + name)
            finally:
                if child.poll() is None:
                    child.terminate()
                    try:
                        child.wait(timeout=110)
                    except subprocess.TimeoutExpired:
                        child.kill()
                        child.wait(timeout=10)
        final = sample()
        samples.append(final)
        check_sample(samples[0], final)
        logical.marker_closed()
        require(output.is_file() and 0 < output.stat().st_size <= MAX_OUTPUT,
                "candidate ciphertext missing or oversized")
        report["captures"][name] = {"accepted": True, "ciphertext_sha256": adapter.digest(output),
                                     "ciphertext_bytes": output.stat().st_size,
                                     "started_utc": samples[0]["at_utc"], "completed_utc": samples[-1]["at_utc"],
                                     "resources": summarize(samples)}
        print("QC_HOST_CAPTURE_ACCEPTED=" + name, flush=True)
    except BaseException:
        report["captures"][name] = {"accepted": False, "resources": summarize(samples),
                                     "candidate_retained": output.exists()}
        raise


def publish(directory, report):
    path = directory / "verification.json"
    with path.open("x", encoding="utf-8") as f:
        json.dump(report, f, sort_keys=True, indent=2)
        f.write("\n")
    names = [path, *sorted(directory.glob("*.age"))]
    sums = directory / "SHA256SUMS"
    with sums.open("x", encoding="ascii") as f:
        for entry in names:
            f.write(adapter.digest(entry) + "  " + entry.name + "\n")
    print("QC_HOST_CANDIDATE_MANIFEST_SHA256=" + adapter.digest(sums))
    print("QC_HOST_CANDIDATE_EVIDENCE_DIRECTORY=" + str(directory))


def interrupted(signum, frame):
    raise policy.ResourcePolicyError("operator capture interrupted")


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--commit", required=True)
    p.add_argument("--stage-sha256", required=True)
    p.add_argument("--recipient-sha256", required=True)
    p.add_argument("--env-file", type=Path, required=True)
    p.add_argument("--expected-neon-host", required=True)
    p.add_argument("--pg-image", required=True)
    p.add_argument("--valkey-image", required=True)
    p.add_argument("--capture", action="store_true")
    a = p.parse_args()
    os.umask(0o077)
    for sig in (signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, interrupted)
    directory = None
    report = {"schema": "queen-califia-operator-candidate-capture-v1", "started_utc": utc(),
              "commit": a.commit, "captures": {}, "accepted": False,
              "production_configuration_changed": False, "active_recipient_changed": False,
              "isolated_restore_verified": False, "full_host_restore_verified": False,
              "remote_neon_resource_impact_verified": False, "hypervisor_paging_verified": False,
              "continuous_workload_impact_verified": False}
    try:
        fp, before = preflight(a)
        print("QC_HOST_CANDIDATE_PREFLIGHT=PASS", flush=True)
        print("QC_HOST_GUEST_SWAP_TOTAL_BYTES=0", flush=True)
        if not a.capture:
            print("QC_HOST_REAL_CAPTURE_PERFORMED=NO")
            return
        directory = Path(tempfile.mkdtemp(prefix="qc-pq-host-candidate.", dir=Path.home()))
        report["valkey_before"] = before
        report["stage_manifest_sha256"] = a.stage_sha256
        report["public_recipient_sha256"] = a.recipient_sha256
        report["client_image_ids"] = {"postgres": a.pg_image, "valkey": a.valkey_image}
        report["direct_neon_authority_matched"] = True
        session_start = sample()
        report["baseline"] = observe(10)
        print("QC_HOST_CANDIDATE_EVIDENCE_DIRECTORY=" + str(directory), flush=True)
        run_capture(a, directory, "postgres", [str(HERE / "produce-postgres-snapshot.py"),
                    "--env-file", str(a.env_file), "--client-image-id", a.pg_image], report)
        current, _ = valkey_metrics(a.valkey_image)
        require(current == fp, "Valkey identity changed before capture")
        run_capture(a, directory, "valkey", [str(HERE / "produce-valkey-rdb.py"),
                    "--image-id", a.valkey_image, "--max-mib", "64"], report)
        report["post_capture"] = observe(10)
        after_fp, after = valkey_metrics(a.valkey_image)
        report["valkey_after"] = after
        require(after_fp == fp and after["rdb_last_bgsave_status"] == "ok"
                and after["aof_last_write_status"] == "ok"
                and all(after[k] == 0 for k in ("loading", "rdb_bgsave_in_progress", "aof_rewrite_in_progress")),
                "source identity or persistence status changed")
        session_end = sample()
        check_sample(session_start, session_end)
        report["session_resource_deltas"] = summarize([session_start, session_end])
        require(not valkey.query("ps", "-a", "--filter", "label=org.queen-califia.rdb-candidate", "--format", "{{.Names}}")
                and not valkey.query("ps", "-a", "--filter", "label=org.queen-califia.snapshot-candidate", "--format", "{{.Names}}"),
                "candidate container cleanup unverified")
        logical.marker_closed()
        require(git("rev-parse", "HEAD") == a.commit and not git("status", "--porcelain"),
                "candidate source changed")
        report["accepted"] = True
    except Exception as exc:
        # Only policy errors from the local guard are fixed safe messages.
        if type(exc) is policy.ResourcePolicyError:
            print("QC_HOST_CANDIDATE_STOP=" + str(exc), file=sys.stderr)
        else:
            # Do not include exception text, subprocess argv, or environment values.
            print("QC_HOST_CANDIDATE_STOP=preflight or capture failed; no acceptance", file=sys.stderr)
            import traceback
            print("QC_HOST_CANDIDATE_EXCEPTION_TYPE=" + type(exc).__name__, file=sys.stderr)
            print("QC_HOST_CANDIDATE_TRACE=" + " -> ".join(
                Path(frame.filename).name + ":" + str(frame.lineno) + ":" + frame.name
                for frame in traceback.extract_tb(exc.__traceback__)), file=sys.stderr)
        if directory is not None:
            report["completed_utc"] = utc()
            publish(directory, report)
        return 2
    report["completed_utc"] = utc()
    publish(directory, report)
    print("QC_HOST_REAL_CAPTURE_PERFORMED=YES")
    print("QC_HOST_CANDIDATE_CAPTURE_ACCEPTED=2/2")
    print("QC_HOST_ISOLATED_RESTORE_VERIFIED=NO")
    print("QC_HOST_FULL_RESTORE_VERIFIED=NO")
    print("QC_HOST_REMOTE_NEON_RESOURCE_IMPACT_VERIFIED=NO")
    print("QC_HOST_HYPERVISOR_PAGING_VERIFIED=NO")


if __name__ == "__main__":
    sys.exit(main())
