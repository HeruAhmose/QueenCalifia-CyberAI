"""Read-only Linux observations and bounded scanner trace ingestion.

The collector emits private candidate observations, never PASS or attestation.
No sudo, service start, credential read, cloud/network access or host mutation.
"""
import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import resource
import stat
import sys

import independent_evidence_contract as E

MARKER = Path("/srv/queen-califia/app/cutover/SOVEREIGN_EDGE_RUNTIME_AUTHORIZED")
DOCKER = Path("/var/run/docker.sock")
MAX_PROC = 65536


def bounded_proc(path):
    with path.open("rb") as stream:
        raw = stream.read(MAX_PROC + 1)
    E.require(len(raw) <= MAX_PROC, "proc observation too large")
    return raw.decode("ascii")


def swap_count(raw):
    lines = raw.splitlines()
    E.require(lines and lines[0].split()[:2] == ["Filename", "Type"],
              "invalid swap inventory")
    return len([line for line in lines[1:] if line.strip()])


def metadata(path):
    s = path.lstat()
    return {"uid": s.st_uid, "gid": s.st_gid,
            "mode": format(stat.S_IMODE(s.st_mode), "04o"),
            "socket": stat.S_ISSOCK(s.st_mode), "symlink": stat.S_ISLNK(s.st_mode)}


def observe(fn):
    try:
        return {"status": "observed", "value": fn()}
    except (OSError, ValueError, UnicodeError):
        return {"status": "unknown", "value": None}


def marker_observation():
    # ENOENT can also mean a missing ancestor. Never infer authorization.
    try:
        return {"entry_observed": True, "metadata": metadata(MARKER)}
    except FileNotFoundError:
        return {"entry_observed": False, "metadata": None}


def collect_linux(commit, scope, now):
    E.require(type(commit) is str and re.fullmatch(r"[0-9a-f]{40}", commit),
              "exact claimed source commit required")
    E.identifier(scope)
    E.require(type(now) is datetime and now.utcoffset().total_seconds() == 0,
              "UTC observation time required")
    return {"schema": "qc-host-observation-v1", "platform": "linux",
            "scope": scope, "claimed_commit": commit,
            "observed_utc": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "origin": "collector-reported", "independently_verified": False,
            "production_authorized": False,
            "observations": {
                "guest_swap_entries": observe(lambda: swap_count(bounded_proc(Path("/proc/swaps")))),
                "collector_core_limits": observe(lambda: list(resource.getrlimit(resource.RLIMIT_CORE))),
                "collector_identity": observe(lambda: {"uid": os.getuid(), "euid": os.geteuid(),
                    "gid": os.getgid(), "egid": os.getegid(), "groups": sorted(os.getgroups())}),
                "docker_socket_metadata": observe(lambda: metadata(DOCKER)),
                "marker_entry": observe(marker_observation),
            },
            "not_established": ["actual_deployed_service_identity", "effective_sudo_denial",
                "docker_access_denial", "credential_access_denial", "host_memory_protection",
                "filesystem_acl_and_mount_authority", "source_commit_provenance"]}


def trace_inventory(raw, expected_sha):
    """Extract bounded SARIF path locations, no file access or URI following.

    SHA pin is external; caller must independently bind original export to
    repository, analyzed commit and alert inventory. This is not an alert API.
    """
    sarif = E.strict_json(raw)
    E.require(E.digest(raw) == E.hex_digest(expected_sha), "SARIF digest mismatch")
    E.require(type(sarif) is dict and sarif.get("version") == "2.1.0",
              "unsupported SARIF")
    runs = sarif.get("runs")
    E.require(type(runs) is list and 0 < len(runs) <= 16, "invalid SARIF runs")
    traces = []
    for run in runs:
        E.require(type(run) is dict, "invalid SARIF run")
        results = run.get("results", [])
        E.require(type(results) is list and len(results) <= 256, "invalid SARIF results")
        for result in results:
            E.require(type(result) is dict and type(result.get("ruleId")) is str
                      and 0 < len(result["ruleId"]) <= 128, "invalid SARIF rule")
            flows = result.get("codeFlows", [])
            E.require(type(flows) is list and len(flows) <= 32, "invalid code flows")
            paths = []
            for flow in flows:
                E.require(type(flow) is dict, "invalid code flow")
                threads = flow.get("threadFlows", [])
                E.require(type(threads) is list and len(threads) <= 32, "invalid thread flows")
                for thread in threads:
                    E.require(type(thread) is dict, "invalid thread flow")
                    locations = thread.get("locations", [])
                    E.require(type(locations) is list and 0 < len(locations) <= 256,
                              "invalid trace locations")
                    steps = []
                    for loc in locations:
                        E.require(type(loc) is dict, "invalid trace location")
                        physical = loc.get("location", {}).get("physicalLocation", {})
                        uri = physical.get("artifactLocation", {}).get("uri")
                        line = physical.get("region", {}).get("startLine")
                        E.require(type(uri) is str and 0 < len(uri) <= 512
                                  and not any(ord(c) < 32 for c in uri)
                                  and type(line) is int and line > 0, "missing trace location")
                        steps.append({"uri": uri, "line": line})
                    paths.append(steps)
            traces.append({"rule_id": result["ruleId"], "paths": paths})
    return {"schema": "qc-sarif-trace-inventory-v1", "sha256": expected_sha,
            "results": traces, "original_export_provenance_verified": False,
            "alert_instance_mapping_verified": False, "production_authorized": False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--claimed-commit", required=True)
    parser.add_argument("--scope", required=True)
    args = parser.parse_args()
    if not sys.platform.startswith("linux"):
        parser.exit(2, "Linux required\n")
    # No output file chosen by this script; stdout is private candidate evidence.
    print(json.dumps(collect_linux(args.claimed_commit, args.scope, datetime.now(timezone.utc)),
                     sort_keys=True, allow_nan=False))


if __name__ == "__main__":
    main()
