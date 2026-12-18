#!/usr/bin/env python3
"""Review-only Azure Files delivery of two accepted candidate ciphertexts.

No capture, restore, cloud policy change, role grant, timer, or recipient
change. Certificate SPN only. Provisioning and live acceptance are separate.
The service must have read/traverse access to the real cutover marker parent.
No sudo or fallback to user sessions, account keys, SAS or client secrets.
"""
import argparse
from contextlib import contextmanager
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import resource
import signal
import shutil
import stat
import subprocess
import tempfile
import uuid
from datetime import datetime, timezone, timedelta

spec = importlib.util.spec_from_file_location(
    "adapter", Path(__file__).with_name("encrypt-backup-pq.py"))
adapter = importlib.util.module_from_spec(spec)
spec.loader.exec_module(adapter)
MARKER = Path("/srv/queen-califia/app/cutover/SOVEREIGN_EDGE_RUNTIME_AUTHORIZED")
LIMIT = 64 * 1024 * 1024
HEX = re.compile(r"[0-9a-f]{64}")
NAMES = ("postgres.age", "valkey.age")
CANARY_SHARE = "qc-delivery-canary"


class PolicyError(ValueError):
    pass


def require(ok, message):
    if not ok:
        raise PolicyError(message)


def utc():
    return datetime.now(timezone.utc).isoformat()


def digest(path):
    fd = adapter.resources.open_trusted_regular(path)
    with os.fdopen(fd, "rb") as f:
        require(stat.S_ISREG(os.fstat(f.fileno()).st_mode), "regular digest input required")
        return hashlib.file_digest(f, "sha256").hexdigest()


def directory(path):
    # The descriptor walk rejects traversal, symlinks and unsafe ancestors.
    # Do not resolve an operator-supplied path before applying that policy.
    try:
        fd = adapter.resources.open_trusted_directory(path)
    except (adapter.resources.PathPolicyError, OSError):
        raise PolicyError("canonical trusted directory required") from None
    try:
        s = os.fstat(fd)
        require(stat.S_ISDIR(s.st_mode) and s.st_uid == os.getuid()
                and stat.S_IMODE(s.st_mode) == 0o700, "private directory required")
    finally:
        os.close(fd)
    return path


def create_private_child(root_fd, root, prefix):
    require(prefix in ("delivery-", "work-"), "unexpected directory prefix")
    st = os.fstat(root_fd)
    require(st.st_uid == os.getuid() and stat.S_IMODE(st.st_mode) == 0o700
            and os.path.samestat(st, root.lstat()), "private parent changed")
    name = prefix + str(uuid.uuid4())
    os.mkdir(name, 0o700, dir_fd=root_fd)
    child = root / name
    fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=root_fd)
    try:
        s = os.fstat(fd)
        require(s.st_uid == os.getuid() and stat.S_IMODE(s.st_mode) == 0o700
                and os.path.samestat(s, child.lstat()), "private child changed")
        os.fsync(root_fd)
    finally:
        os.close(fd)
    return child


@contextmanager
def private_work_directory(root):
    fd = adapter.resources.open_trusted_directory(root, readable=True)
    try:
        child = create_private_child(fd, root, "work-")
        try:
            yield child
        finally:
            # Linux descriptor-relative, symlink-resistant rmtree.
            require(shutil.rmtree.avoids_symlink_attacks, "safe cleanup unavailable")
            shutil.rmtree(child.name, dir_fd=fd)
            os.fsync(fd)
    finally:
        os.close(fd)


def require_live_scope(cfg, synthetic):
    require(synthetic is True and cfg.get("share") == CANARY_SHARE,
            "live delivery restricted to isolated synthetic canary share")


def private_file(path, limit, modes=(0o600,)):
    # Pin and validate the inode via the trusted descriptor walk, rather
    # than following an unvalidated path with resolve() first.
    try:
        fd = adapter.resources.open_trusted_regular(path)
    except (adapter.resources.PathPolicyError, OSError):
        raise PolicyError("canonical trusted private file required") from None
    with os.fdopen(fd, "rb") as f:
        s = os.fstat(f.fileno())
        require(stat.S_ISREG(s.st_mode) and s.st_uid == os.getuid()
                and stat.S_IMODE(s.st_mode) in modes and 0 < s.st_size <= limit,
                "private owner-controlled file required")
        data = f.read(limit + 1)
        after = os.fstat(f.fileno())
        require(len(data) == s.st_size and
                (after.st_size, after.st_mtime_ns, after.st_ctime_ns, after.st_mode, after.st_uid) ==
                (s.st_size, s.st_mtime_ns, s.st_ctime_ns, s.st_mode, s.st_uid),
                "private file changed")
    return data


def unique_json(raw):
    def pairs(items):
        out = {}
        for k, v in items:
            require(k not in out, "duplicate JSON key")
            out[k] = v
        return out
    value = json.loads(raw, object_pairs_hook=pairs,
                       parse_constant=lambda _: (_ for _ in ()).throw(PolicyError("invalid JSON constant")))
    require(isinstance(value, dict), "JSON object required")
    return value


def require_closed():
    require(MARKER.parent.resolve(strict=True) == MARKER.parent
            and MARKER.parent.is_dir(), "cutover parent unavailable")
    try:
        MARKER.lstat()
    except FileNotFoundError:
        return
    raise PolicyError("production marker present")


def endpoint(account, share):
    require(re.fullmatch(r"[a-z0-9]{3,24}", account) is not None,
            "invalid storage account")
    require(re.fullmatch(r"[a-z0-9][a-z0-9-]{1,61}[a-z0-9]", share) is not None
            and "--" not in share, "invalid file share")
    return f"https://{account}.file.core.windows.net/{share}"


def config(path):
    value = unique_json(private_file(path, 16384))
    keys = {"schema", "account", "share", "tenant_id", "application_id",
            "azcopy_path", "azcopy_sha256", "certificate_path",
            "certificate_sha256", "stage_sha256", "recipient_sha256", "allowed_ips"}
    require(set(value) == keys and value["schema"] == "qc-azure-delivery-v1",
            "unexpected configuration")
    endpoint(value["account"], value["share"])
    for field in ("tenant_id", "application_id"):
        require(str(uuid.UUID(value[field])) == value[field], "canonical UUID required")
    for field in ("azcopy_sha256", "certificate_sha256", "stage_sha256", "recipient_sha256"):
        require(HEX.fullmatch(value[field]) is not None, "pinned digest required")
    binary = Path(value["azcopy_path"])
    require(binary.is_absolute() and binary.resolve(strict=True) == binary,
            "canonical AzCopy executable required")
    for parent in reversed(binary.parents):
        adapter.protected(parent, directory=True)
    adapter.protected(binary)
    require(os.access(binary, os.X_OK) and digest(binary) == value["azcopy_sha256"],
            "AzCopy executable fingerprint mismatch")
    cert = Path(value["certificate_path"])
    require(cert.suffix.lower() in (".pfx", ".pem"), "certificate file required")
    directory(cert.parent)
    require(hashlib.sha256(private_file(cert, 1024 * 1024)).hexdigest()
            == value["certificate_sha256"], "certificate fingerprint mismatch")
    return value


def credential_env(cfg, password, work):
    require(password and len(password) <= 4096 and "\x00" not in password,
            "certificate password unavailable")
    # A fresh home and explicit allowlist avoid cached personal credentials,
    # inherited SAS/account keys/client secrets and arbitrary proxy settings.
    home = work / "azcopy-home"
    home.mkdir(mode=0o700)
    return {"PATH": "/usr/bin:/bin", "HOME": str(home), "LC_ALL": "C",
            "AZCOPY_AUTO_LOGIN_TYPE": "SPN",
            "AZCOPY_TENANT_ID": cfg["tenant_id"],
            "AZCOPY_SPA_APPLICATION_ID": cfg["application_id"],
            "AZCOPY_SPA_CERT_PATH": cfg["certificate_path"],
            "AZCOPY_SPA_CERT_PASSWORD": password,
            "AZCOPY_LOG_LOCATION": str(home),
            "AZCOPY_JOB_PLAN_LOCATION": str(home),
            "AZCOPY_CONCURRENCY_VALUE": "2"}


def stage_capture(source, manifest_sha, work, inspect_env):
    require(HEX.fullmatch(manifest_sha) is not None, "capture manifest pin required")
    directory(source)
    sums = private_file(source / "SHA256SUMS", 4096)
    require(hashlib.sha256(sums).hexdigest() == manifest_sha, "capture manifest mismatch")
    expected = {}
    for line in sums.decode("ascii").splitlines():
        m = re.fullmatch(r"([0-9a-f]{64})  (verification\.json|postgres\.age|valkey\.age)", line)
        require(m is not None and m[2] not in expected, "invalid manifest entry")
        expected[m[2]] = m[1]
    require(set(expected) == {"verification.json", *NAMES}, "capture manifest incomplete")
    raw = private_file(source / "verification.json", 65536)
    require(hashlib.sha256(raw).hexdigest() == expected["verification.json"],
            "capture report mismatch")
    proof = unique_json(raw)
    require(proof.get("schema") == "queen-califia-operator-candidate-capture-v1"
            and proof.get("accepted") is True
            and proof.get("production_configuration_changed") is False
            and proof.get("active_recipient_changed") is False,
            "capture acceptance missing")
    require(set(proof["captures"]) == {"postgres", "valkey"}, "unexpected capture set")
    staged = {}
    for name in NAMES:
        row = proof["captures"][name[:-4]]
        require(row["accepted"] is True and row["ciphertext_sha256"] == expected[name],
                "capture report archive mismatch")
        raw = private_file(source / name, LIMIT)
        require(len(raw) == row["ciphertext_bytes"] and hashlib.sha256(raw).hexdigest() == expected[name],
                "ciphertext binding mismatch")
        path = work / name
        with path.open("xb") as f:
            f.write(raw)
        inspected = subprocess.run([str(adapter.ROOT / "age-inspect"), str(path)],
                                   env=inspect_env, capture_output=True, text=True,
                                   timeout=30, check=True)
        require(adapter.exclusive_hybrid(inspected.stdout), "nonexclusive hybrid ciphertext")
        staged[name] = {"path": path, "sha256": expected[name], "bytes": len(raw)}
    return proof, staged


def policy_receipt(path, expected_sha, cfg, now=None):
    """Validate externally pinned, recent operator ARM observation, not live ARM."""
    require(HEX.fullmatch(expected_sha) is not None, "storage policy receipt pin required")
    raw = private_file(path, 65536)
    require(hashlib.sha256(raw).hexdigest() == expected_sha, "storage policy receipt mismatch")
    p = unique_json(raw)
    require(p.get("schema") == "qc-azure-storage-observation-v1"
            and p.get("account") == cfg["account"] and p.get("share") == cfg["share"]
            and p.get("tenant_id") == cfg["tenant_id"], "storage policy authority mismatch")
    stamp = datetime.fromisoformat(p["observed_utc"].replace("Z", "+00:00"))
    require(stamp.tzinfo is not None, "storage policy timestamp required")
    now = now or datetime.now(timezone.utc)
    require(timedelta(0) <= now - stamp <= timedelta(hours=24), "storage policy receipt stale or future")
    require(p.get("shared_key_allowed") is False and p.get("anonymous_blob_allowed") is False
            and p.get("https_only") is True and p.get("minimum_tls") in ("TLS1_2", "TLS1_3")
            and p.get("public_network_access") == "Enabled"
            and p.get("default_action") == "Deny" and p.get("bypass") == "None"
            and p.get("virtual_network_rules") == [] and p.get("resource_access_rules") == [],
            "storage policy outside reviewed boundary")
    # The currently approved route is a single explicit IPv4 address.
    import ipaddress
    ips = p.get("allowed_ips")
    require(isinstance(ips, list) and len(ips) == 1 and isinstance(ips[0], str),
            "expected one approved IPv4 address")
    ip = ipaddress.IPv4Address(ips[0])
    require(ip.is_global and ips == cfg["allowed_ips"], "approved route mismatch")
    return {"receipt_sha256": expected_sha, "observed_utc": p["observed_utc"],
            "live_arm_verified": False}


def persist_record(root, record, final=False):
    """Durably publish a fixed-name record relative to an opened private directory.

    The operator must control the ancestor paths and service account. This
    does not protect against a malicious process with the same UID.
    """
    directory(root)
    dfd = adapter.resources.open_trusted_directory(root, readable=True)
    temp = ".journal-" + str(uuid.uuid4())
    created = False
    try:
        s = os.fstat(dfd)
        require(stat.S_ISDIR(s.st_mode) and s.st_uid == os.getuid()
                and stat.S_IMODE(s.st_mode) == 0o700, "private journal directory required")
        data = (json.dumps(record, sort_keys=True, indent=2) + "\n").encode("utf-8")
        fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                     0o600, dir_fd=dfd)
        created = True
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        if final:
            # Publish the final report exactly once; never replace a prior report.
            os.link(temp, "verification.json", src_dir_fd=dfd, dst_dir_fd=dfd,
                    follow_symlinks=False)
            os.unlink(temp, dir_fd=dfd)
        else:
            os.replace(temp, "journal.json", src_dir_fd=dfd, dst_dir_fd=dfd)
        created = False
        os.fsync(dfd)
        return hashlib.sha256(data).hexdigest()
    finally:
        try:
            if created:
                os.unlink(temp, dir_fd=dfd)
        finally:
            os.close(dfd)


def journal(directory, record):
    """Persist intent before remote writes, including on interrupted transfer."""
    return persist_record(directory, record)


def transfer(cfg, env, staged, work, record, run=subprocess.run, persist=lambda: None, names=NAMES):
    base = endpoint(cfg["account"], cfg["share"])
    require(tuple(names) in (NAMES, ("canary.age",)) and set(staged) == set(names),
            "unexpected transfer inventory")
    run_id = record["run_id"]
    require(isinstance(run_id, str) and re.fullmatch(r"[0-9a-f-]{36}", run_id)
            and str(uuid.UUID(run_id)) == run_id, "canonical delivery UUID required")
    directory(work)
    # Establish all local pins and reserve readback names before any network I/O.
    for name in names:
        item = staged[name]
        require(item["path"] == work / name and not os.path.lexists(work / ("readback-" + name)),
                "unexpected transfer path")
        raw = private_file(item["path"], LIMIT)
        require(type(item["bytes"]) is int and len(raw) == item["bytes"]
                and hashlib.sha256(raw).hexdigest() == item["sha256"], "staged ciphertext mismatch")
    for name in names:
        item = staged[name]
        remote = base + "/" + record["run_id"] + "-" + name
        back = work / ("readback-" + name)
        entry = {"remote": remote, "sha256": item["sha256"], "bytes": item["bytes"],
                 "upload_completed": False, "readback_verified": False}
        record["archives"][name] = entry
        entry["state"] = "upload_intent"
        persist()
        common = {"env": env, "stdin": subprocess.DEVNULL, "stdout": subprocess.DEVNULL,
                  "stderr": subprocess.DEVNULL, "timeout": 180, "check": True}
        require_closed()
        run([cfg["azcopy_path"], "copy", str(item["path"]), remote,
             "--overwrite=false", "--put-md5=true"], **common)
        entry["upload_completed"] = True
        entry["state"] = "readback_intent"
        persist()
        require_closed()
        run([cfg["azcopy_path"], "copy", remote, str(back),
             "--overwrite=false", "--check-md5=FailIfDifferentOrMissing"], **common)
        s = back.lstat()
        require(stat.S_ISREG(s.st_mode) and s.st_uid == os.getuid(),
                "invalid read-back file")
        raw = private_file(back, LIMIT)
        require(len(raw) == item["bytes"] and hashlib.sha256(raw).hexdigest() == item["sha256"]
                and digest(item["path"]) == item["sha256"], "read-back mismatch")
        entry["readback_verified"] = True
        entry["state"] = "verified"
        persist()
    require_closed()


def stage_canary(work, env):
    """Create a unique encrypted synthetic payload; never read operational data."""
    path = work / "canary.age"
    payload = ("QC-CERTIFICATE-DELIVERY-CANARY:" + str(uuid.uuid4()) + "\n").encode("ascii")
    with path.open("xb") as f:
        subprocess.run([str(adapter.ROOT / "age"), "-R", str(adapter.ROOT / adapter.PUBLIC)],
                       input=payload, stdout=f, stderr=subprocess.DEVNULL,
                       env=env, timeout=30, check=True)
    checked = subprocess.run([str(adapter.ROOT / "age-inspect"), str(path)],
                             env=env, capture_output=True, text=True, timeout=30, check=True)
    require(adapter.exclusive_hybrid(checked.stdout) and 0 < path.stat().st_size <= 16384,
            "canary encryption policy failed")
    return {"canary.age": {"path": path, "sha256": digest(path), "bytes": path.stat().st_size}}


def interrupted(signum, frame):
    raise PolicyError("delivery interrupted; reconcile journal before retry")


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--config", type=Path, required=True)
    p.add_argument("--capture", type=Path)
    p.add_argument("--capture-manifest-sha256")
    p.add_argument("--canary", action="store_true", help="Synthetic encrypted data only")
    p.add_argument("--evidence-root", type=Path, required=True)
    p.add_argument("--storage-policy", type=Path, required=True)
    p.add_argument("--storage-policy-sha256", required=True)
    p.add_argument("--deliver", action="store_true")
    a = p.parse_args()
    if a.deliver and not a.canary:
        p.error("operational live delivery is not authorized by this review contract")
    if a.canary:
        if a.capture is not None or a.capture_manifest_sha256 is not None:
            p.error("canary cannot receive operational capture inputs")
    elif a.capture is None or a.capture_manifest_sha256 is None:
        p.error("capture directory and manifest pin required")
    os.umask(0o077)
    for sig in (signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, interrupted)
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    record = {"schema": "qc-azure-candidate-delivery-v1", "run_id": str(uuid.uuid4()),
              "started_utc": utc(), "archives": {}, "accepted": False,
              "auth": "certificate service principal", "source_manifest_sha256": a.capture_manifest_sha256,
              "synthetic_canary": a.canary,
              "immutable_retention_verified": False, "production_authorization_changed": False}
    result = None
    try:
        require(os.geteuid() != 0, "unprivileged delivery account required")
        require_closed()
        cfg = config(a.config)
        if a.deliver:
            require_live_scope(cfg, a.canary)
        record["storage_policy"] = policy_receipt(a.storage_policy, a.storage_policy_sha256, cfg)
        root = directory(a.evidence_root)
        inspect_env = adapter.toolchain()
        require(digest(adapter.ROOT / "policy-stage.json") == cfg["stage_sha256"]
                and digest(adapter.ROOT / adapter.PUBLIC) == cfg["recipient_sha256"],
                "staged policy mismatch")
        root_fd = adapter.resources.open_trusted_directory(root, readable=True)
        try:
            result = create_private_child(root_fd, root, "delivery-")
        finally:
            os.close(root_fd)
        journal(result, record)
        with private_work_directory(result) as work:
            if a.canary:
                staged = stage_canary(work, inspect_env)
                names = ("canary.age",)
            else:
                proof, staged = stage_capture(a.capture, a.capture_manifest_sha256, work, inspect_env)
                require(proof["stage_manifest_sha256"] == cfg["stage_sha256"]
                        and proof["public_recipient_sha256"] == cfg["recipient_sha256"],
                        "capture policy mismatch")
                names = NAMES
            require_closed()
            print("QC_AZURE_DELIVERY_PREFLIGHT=PASS", flush=True)
            if a.deliver:
                credentials = os.environ.get("CREDENTIALS_DIRECTORY", "")
                require(credentials and Path(credentials).is_absolute(),
                        "systemd credential directory required")
                password = private_file(Path(credentials) / "azcopy-cert-password", 4096,
                                        modes=(0o400, 0o600)).decode("utf-8")
                env = credential_env(cfg, password.removesuffix("\n"), work)
                transfer(cfg, env, staged, work, record, persist=lambda: journal(result, record), names=names)
                record["accepted"] = True
            else:
                record["preflight_only"] = True
    except Exception as exc:
        # Never emit raw process errors, credentials, full environment or argv.
        record["failure_type"] = type(exc).__name__
        print("QC_AZURE_DELIVERY_STOP=" + (str(exc) if type(exc) is PolicyError else type(exc).__name__))
        return_code = 2
    else:
        return_code = 0
    finally:
        if result is not None:
            record["completed_utc"] = utc()
            journal(result, record)
            path = result / "verification.json"
            report_sha = persist_record(result, record, final=True)
            print("QC_AZURE_DELIVERY_REPORT_SHA256=" + report_sha)
            print("QC_AZURE_DELIVERY_REPORT=" + str(path))
    if record["accepted"]:
        print("QC_AZURE_CERTIFICATE_CANARY_READBACK=PASS" if a.canary else
              "QC_AZURE_CERTIFICATE_READBACK=2/2")
    return return_code


if __name__ == "__main__":
    raise SystemExit(main())
