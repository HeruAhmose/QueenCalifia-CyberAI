#!/usr/bin/env python3
"""Review-only hybrid backup encryption adapter. No database or service control.

The producer must be a trusted local command that emits the complete backup on
stdout and returns nonzero on failure. Never supply credentials in its argv.
This adapter does not establish application consistency or cloud durability.
"""
import argparse
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import re
import resource
import signal
import stat
import subprocess
import sys
import tempfile
sys.path.insert(0, str(Path(__file__).resolve().parent))
import backup_resource_policy as resources

ROOT = Path("/opt/queen-califia-tools/age-v1.4.0")
RELEASE = "63d2f666efd5456eff86c956449ecb322f2b6eb6c5a5af4714ebb318650867cd"
PUBLIC = "backup-age-pq-recipient.txt"


class PolicyError(ValueError):
    """Only static policy messages, never producer arguments."""


def require(condition, message):
    if not condition:
        raise PolicyError(message)


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def protected(path, directory=False):
    st = path.lstat()
    kind = stat.S_ISDIR if directory else stat.S_ISREG
    require(kind(st.st_mode) and st.st_uid == 0 and not st.st_mode & 0o022,
            "untrusted protected toolchain path: " + str(path))


def exclusive_hybrid(text):
    return (re.findall(r'^\s*- "([^"\n]+)"\s*$', text, re.M) == ["mlkem768x25519"]
            and "This file uses post-quantum encryption." in text)


def recipient_valid(raw):
    return re.fullmatch(rb"age1pq1[0-9a-z]+\n?", raw) is not None


def toolchain():
    for path in [*reversed(ROOT.parents), ROOT]:
        protected(path, True)
    metadata = ROOT / "policy-stage.json"
    protected(metadata)
    require(metadata.stat().st_size <= 16384, "oversize stage metadata")
    data = json.loads(metadata.read_text(encoding="ascii"))
    require(data.get("schema") == "queen-califia-pq-policy-stage-v1"
            and data.get("release_sha256") == RELEASE, "unexpected stage metadata")
    for name in ("age", "age-inspect"):
        path = ROOT / name
        protected(path)
        require(digest(path) == data["tools"][name], "tool fingerprint mismatch")
    recipient = ROOT / PUBLIC
    protected(recipient)
    require(recipient.stat().st_size <= 8192, "oversize recipient")
    require(recipient_valid(recipient.read_bytes())
            and digest(recipient) == data["public_recipient_sha256"],
            "public recipient mismatch")
    # No inherited age environment or plugin search path.
    env = {"PATH": "/usr/bin:/bin", "LC_ALL": "C", "AGE_PQC_REQUIRED": "YES"}
    for name in ("age", "age-inspect"):
        result = subprocess.run([str(ROOT / name), "--version"], env=env,
                                capture_output=True, text=True, timeout=15, check=True)
        require(result.stdout.strip().lstrip("v") == "1.4.0", "tool version mismatch")
    return env


@contextmanager
def private_output_parent(output):
    require(output.is_absolute() and output.name.endswith(".age"),
            "absolute .age output path required")
    parent = output.parent
    # Apply the existing no-follow descriptor walk before any path lookup.
    try:
        fd = resources.open_trusted_directory(parent, readable=True)
    except (resources.PathPolicyError, OSError):
        raise PolicyError("untrusted output parent") from None
    try:
        st = os.fstat(fd)
        require(stat.S_ISDIR(st.st_mode) and st.st_uid == os.geteuid()
                and stat.S_IMODE(st.st_mode) == 0o700, "private 0700 output directory required")
        try:
            os.stat(output.name, dir_fd=fd, follow_symlinks=False)
        except FileNotFoundError:
            pass
        else:
            raise PolicyError("output already exists")
        yield fd
    finally:
        os.close(fd)


def publish_candidate(candidate, output, parent_fd):
    # Destination is bound to the opened private directory. Fail if the
    # operator-visible parent no longer names that inode.
    require(os.path.samestat(os.fstat(parent_fd), output.parent.lstat()),
            "output parent changed")
    os.link(candidate, output.name, dst_dir_fd=parent_fd, follow_symlinks=False)
    os.fsync(parent_fd)


@contextmanager
def producer_executable(command):
    """Pin a trusted executable target; operator argv is still trusted."""
    require(bool(command), "producer executable required")
    requested = Path(command[0])
    require(requested.is_absolute() and ".." not in requested.parts,
            "absolute non-traversing producer executable required")
    # System /bin aliases and virtualenv Python symlinks are supported.
    # Validate the resolved target's ancestors and pin its regular inode.
    # Alias provenance and arbitrary producer arguments remain operator policy.
    try:
        canonical = requested.resolve(strict=True)
        fd = resources.open_trusted_regular(canonical)
    except (resources.PathPolicyError, OSError, RuntimeError):
        raise PolicyError("untrusted producer executable") from None
    try:
        mode = os.fstat(fd).st_mode
        require(bool(mode & 0o111) and not mode & (stat.S_ISUID | stat.S_ISGID),
                "nonexecutable or set-id producer denied")
        yield fd
    finally:
        os.close(fd)


def encrypt(output, command, timeout_seconds=1200):
    require(1 <= timeout_seconds <= 1800, "invalid pipeline timeout")
    require(os.geteuid() != 0 and os.getuid() == os.geteuid()
            and os.getgid() == os.getegid(), "unprivileged non-setid backup account required")
    # Trusted operator producer contract, not a user-facing command dispatcher.
    with private_output_parent(output) as parent_fd, producer_executable(command) as producer_fd:
        env = toolchain()
        anchored = Path("/proc/self/fd") / str(parent_fd)
        with tempfile.TemporaryDirectory(prefix=".pq-candidate-", dir=anchored) as work:
            candidate = Path(work) / "archive.age"
            # Do not publish on either producer or encryptor failure.
            with candidate.open("xb") as dest:
                # Preserve argv[0] (including virtualenv identity) but execute
                # the already validated inode, not a reopened pathname.
                with subprocess.Popen(command, executable="/proc/self/fd/" + str(producer_fd),
                                      pass_fds=(producer_fd,), stdout=subprocess.PIPE,
                                      shell=False) as producer:
                    try:
                        result = subprocess.run(
                            [str(ROOT / "age"), "-R", str(ROOT / PUBLIC)],
                            stdin=producer.stdout, stdout=dest, env=env,
                            timeout=timeout_seconds)
                    finally:
                        producer.stdout.close()
                        if producer.poll() is None and ("result" not in locals() or result.returncode):
                            producer.terminate()
                            try:
                                producer.wait(timeout=90)
                            except subprocess.TimeoutExpired:
                                producer.kill()
                                producer.wait(timeout=10)
                    try:
                        producer_rc = producer.wait(timeout=90)
                    except subprocess.TimeoutExpired:
                        producer.terminate()
                        try:
                            producer.wait(timeout=90)
                        except subprocess.TimeoutExpired:
                            producer.kill()
                            producer.wait(timeout=10)
                        raise PolicyError("producer exit deadline exceeded") from None
                require(result.returncode == 0 and producer_rc == 0, "backup pipeline failed")
                dest.flush()
                os.fsync(dest.fileno())
            os.chmod(candidate, 0o600)
            inspected = subprocess.run([str(ROOT / "age-inspect"), str(candidate)],
                                       capture_output=True, text=True, check=True, env=env, timeout=30,
                                       pass_fds=(parent_fd,))
            require(exclusive_hybrid(inspected.stdout), "nonexclusive hybrid ciphertext")
            sha = digest(candidate)
            size = candidate.stat().st_size
            # Atomic, no-overwrite publication on the same filesystem.
            publish_candidate(candidate, output, parent_fd)
    print(f"QC_PQ_CANDIDATE_ENCRYPTED=YES;sha256={sha};bytes={size}")


def interrupt(signum, frame):
    raise PolicyError("backup pipeline interrupted")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--timeout-seconds", type=int, default=1200)
    parser.add_argument("--max-output-bytes", type=int, default=1024 * 1024 * 1024)
    parser.add_argument("producer", nargs=argparse.REMAINDER)
    args = parser.parse_args()
    command = args.producer
    if command and command[0] == "--":
        command = command[1:]
    os.umask(0o077)
    for sig in (signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, interrupt)
    try:
        require(1024 * 1024 <= args.max_output_bytes <= 1024 * 1024 * 1024,
                "invalid ciphertext size limit")
        old_soft, old_hard = resource.getrlimit(resource.RLIMIT_FSIZE)
        limit = min(args.max_output_bytes, old_hard) if old_hard != resource.RLIM_INFINITY else args.max_output_bytes
        if old_soft != resource.RLIM_INFINITY:
            limit = min(limit, old_soft)
        resource.setrlimit(resource.RLIMIT_FSIZE, (limit, limit))
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        encrypt(args.output, command, args.timeout_seconds)
    except PolicyError as exc:
        parser.exit(2, f"QC_PQ_CANDIDATE_STOP={exc}\n")
    except (ValueError, OSError, KeyError, TypeError, subprocess.SubprocessError):
        # Avoid leaking producer arguments or credentials into logs.
        parser.exit(2, "QC_PQ_CANDIDATE_STOP=policy or pipeline failure\n")


if __name__ == "__main__":
    main()
