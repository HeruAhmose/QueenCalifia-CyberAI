#!/usr/bin/env python3
"""Review-only hybrid PostgreSQL bundle verifier; never connects to a database.

Authenticate ciphertext, validate the exact ZIP contract and both manifest
digests, then optionally emit the verified dump to stdout. Plaintext scratch
is anonymous bounded tmpfs under a fail-closed guest no-swap policy.
Hypervisor paging and crash-dump controls require separate acceptance. No extraction paths, live restore, or production authorization.
"""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile
import zipfile
import signal
import time
sys.path.insert(0, str(Path(__file__).resolve().parent))
import backup_resource_policy as resources

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import postgres_database_manifest as manifest

spec = importlib.util.spec_from_file_location(
    "pq_adapter", Path(__file__).with_name("encrypt-backup-pq.py"))
adapter = importlib.util.module_from_spec(spec)
spec.loader.exec_module(adapter)
require = adapter.require
NAMES = ["database.dump", "public-manifest.json", "capture.json"]
MAX_METADATA = 16 * 1024 * 1024
MAX_BUNDLE = 1024 * 1024 * 1024


def unique_json(raw):
    def pairs(items):
        obj = {}
        for key, value in items:
            require(key not in obj, "duplicate JSON key")
            obj[key] = value
        return obj
    return json.loads(raw, object_pairs_hook=pairs,
                      parse_constant=lambda _: (_ for _ in ()).throw(ValueError("invalid JSON constant")))


def checked_bundle(stream, limit):
    """No filesystem extraction; return verified ZIP, manifest and evidence."""
    stream.seek(0, os.SEEK_END)
    require(0 < stream.tell() <= limit, "bundle size outside policy")
    stream.seek(0)
    z = zipfile.ZipFile(stream, "r")
    try:
        infos = z.infolist()
        require([i.filename for i in infos] == NAMES, "unexpected or duplicate ZIP member")
        for i in infos:
            kind = stat.S_IFMT(i.external_attr >> 16)
            require(i.compress_type == zipfile.ZIP_STORED and not i.flag_bits & 1
                    and kind in (0, stat.S_IFREG) and i.file_size <= limit,
                    "unsupported ZIP member")
        require(sum(i.file_size for i in infos) <= limit, "bundle members exceed policy")
        require(all(0 < z.getinfo(n).file_size <= MAX_METADATA for n in NAMES[1:]),
                "metadata exceeds policy")
        raw = z.read(NAMES[1])
        source = manifest._validate_manifest_shape(unique_json(raw))
        proof = unique_json(z.read(NAMES[2]))
        require(isinstance(proof, dict) and proof.get("schema") ==
                "queen-califia-postgres-snapshot-bundle-v1", "capture schema mismatch")
        for key, expected in (("exported_snapshot_used", True),
                              ("public_sequence_observations_equal", True),
                              ("sequence_values_mvcc", False),
                              ("isolated_restore_verified", False),
                              ("cluster_recovery_verified", False)):
            require(proof.get(key) is expected, "capture flag mismatch")
        require(proof.get("public_manifest_sha256") == source["database_sha256"]
                and proof.get("public_manifest_file_sha256") == hashlib.sha256(raw).hexdigest(),
                "manifest binding mismatch")
        require(proof.get("public_tables") == len(source["tables"])
                and proof.get("public_sequences") == len(source["sequences"])
                and proof.get("public_rows") == sum(x["rows"] for x in source["tables"].values()),
                "capture counts mismatch")
        with z.open(NAMES[0]) as member:
            first = member.read(5)
            require(first == b"PGDMP", "invalid native dump signature")
            sha = hashlib.sha256(first)
            count = 5
            for block in iter(lambda: member.read(1024 * 1024), b""):
                count += len(block)
                require(count <= limit, "dump exceeds policy")
                sha.update(block)
        require(count > 5 and proof.get("dump") == {"sha256": sha.hexdigest(), "bytes": count},
                "dump binding mismatch")
        return z, source, proof
    except BaseException:
        z.close()
        raise


def file_digest(stream):
    stream.seek(0)
    sha = hashlib.file_digest(stream, "sha256").hexdigest()
    stream.seek(0)
    return sha


def open_recovery_input(path, limit):
    require(path.is_absolute() and path.resolve(strict=True) == path,
            "canonical recovery input required")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        st = os.fstat(fd)
        require(stat.S_ISREG(st.st_mode) and 0 < st.st_size <= limit,
                "recovery input outside policy")
        return os.fdopen(fd, "rb")
    except BaseException:
        os.close(fd)
        raise


def decrypt_bounded(cipher, identity, scratch, limit, env):
    # Bind the identity to its open descriptor; never accept a passphrase argument.
    with subprocess.Popen([str(adapter.ROOT / "age"), "-d", "-i",
                          "/proc/self/fd/" + str(identity.fileno())],
                          stdin=cipher, stdout=subprocess.PIPE, env=env,
                          pass_fds=(identity.fileno(),)) as child:
        count = 0
        last_check = time.monotonic()
        try:
            for block in iter(lambda: child.stdout.read(1024 * 1024), b""):
                if time.monotonic() - last_check >= 1:
                    resources.guard()
                    last_check = time.monotonic()
                count += len(block)
                require(count <= limit, "decrypted bundle exceeds policy")
                scratch.write(block)
            require(child.wait(timeout=30) == 0, "authenticated decryption failed")
        finally:
            child.stdout.close()
            if child.poll() is None:
                child.kill()
                child.wait(timeout=10)
    scratch.flush()
    resources.guard()


def verify(args):
    require(os.geteuid() != 0, "unprivileged recovery required")
    require(1 <= args.max_bytes <= MAX_BUNDLE, "invalid recovery size limit")
    require(re.fullmatch(r"[0-9a-f]{64}", args.sha256) is not None, "expected ciphertext digest required")
    resources.protect_process()
    resources.scratch_guard(args.max_bytes)
    env = adapter.toolchain()
    fs = subprocess.check_output(["/usr/bin/findmnt", "-n", "-o", "FSTYPE",
                                  "--target", "/dev/shm"], text=True, timeout=10)
    require(fs.strip() == "tmpfs", "tmpfs recovery scratch required")
    with open_recovery_input(args.archive, args.max_bytes + 1024 * 1024) as cipher, \
            open_recovery_input(args.identity, 1024 * 1024) as identity, \
            tempfile.TemporaryFile(dir="/dev/shm") as scratch:
        require(file_digest(cipher) == args.sha256, "ciphertext digest mismatch")
        # Inspect the same open file, not a separately resolved filename.
        inspected = subprocess.run([str(adapter.ROOT / "age-inspect"),
                                    "/proc/self/fd/" + str(cipher.fileno())],
                                   pass_fds=(cipher.fileno(),), env=env, text=True,
                                   capture_output=True, check=True, timeout=30)
        require(adapter.exclusive_hybrid(inspected.stdout), "nonexclusive hybrid ciphertext")
        cipher.seek(0)
        decrypt_bounded(cipher, identity, scratch, args.max_bytes, env)
        require(file_digest(cipher) == args.sha256, "ciphertext changed")
        z, source, proof = checked_bundle(scratch, args.max_bytes)
        resources.guard(resources.GIB)
        with z:
            if args.emit_dump:
                with z.open(NAMES[0]) as member:
                    for block in iter(lambda: member.read(1024 * 1024), b""):
                        sys.stdout.buffer.write(block)
                sys.stdout.buffer.flush()
            result = {"bundle_verified": True, "isolated_restore_verified": False,
                      "guest_swap_policy_checked": True,
                      "host_hypervisor_paging_verified": False,
                      "ciphertext_sha256": args.sha256,
                      "dump": proof["dump"], "public_manifest_sha256": source["database_sha256"]}
            print(json.dumps(result, sort_keys=True), file=sys.stderr if args.emit_dump else sys.stdout)


def interrupted(signum, frame):
    raise resources.ResourcePolicyError("recovery interrupted")


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--archive", type=Path, required=True)
    p.add_argument("--identity", type=Path, required=True)
    p.add_argument("--sha256", required=True)
    p.add_argument("--max-bytes", type=int, default=64 * 1024 * 1024)
    p.add_argument("--emit-dump", action="store_true")
    args = p.parse_args()
    os.umask(0o077)
    for sig in (signal.SIGALRM, signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, interrupted)
    signal.alarm(900)
    try:
        verify(args)
    except Exception:
        p.exit(2, "QC_PG_BUNDLE_VERIFY_STOP=integrity or recovery policy failure\n")
    finally:
        signal.alarm(0)


if __name__ == "__main__":
    main()
