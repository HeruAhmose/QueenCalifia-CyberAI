#!/usr/bin/env python3
"""Review-only PostgreSQL logical backup producer for the PQ adapter.

Emits only a custom-format dump to stdout. No restore, service changes, image
pulls, credential argv, or permanent plaintext files. Requires a separately
reviewed direct Neon connection and a pinned local PostgreSQL client image.
A single pg_dump transaction gives a logical snapshot, not cluster/PITR proof.
"""
import argparse
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile
sys.path.insert(0, str(Path(__file__).resolve().parent))
import backup_resource_policy as resources
from urllib.parse import parse_qsl, unquote, urlsplit

CA = Path("/etc/ssl/certs/ca-certificates.crt")
MARKER = Path("/srv/queen-califia/app/cutover/SOVEREIGN_EDGE_RUNTIME_AUTHORIZED")
DOCKER = ["/usr/bin/sudo", "-n", "/usr/bin/docker", "--host", "unix:///var/run/docker.sock"]
CANONICAL_OPTIONS = "-c TimeZone=UTC -c DateStyle=ISO,YMD -c extra_float_digits=3"
PG_OPTIONS = "-c default_transaction_read_only=on -c statement_timeout=300000 " + CANONICAL_OPTIONS


class PolicyError(ValueError):
    pass


def require(ok, message):
    if not ok:
        raise PolicyError(message)


def parse_url(url):
    try:
        require(not any(ord(c) < 32 or ord(c) == 127 for c in url), "invalid URL")
        p = urlsplit(url)
        host = p.hostname or ""
        require(p.scheme in ("postgres", "postgresql") and not p.fragment
                and re.fullmatch(r"[a-z0-9][a-z0-9.-]*\.neon\.tech", host)
                and "-pooler" not in host.split(".")[0], "direct Neon authority required")
        require(p.port in (None, 5432), "unexpected source port")
        user, db, password = (unquote(p.username or ""), unquote(p.path[1:]),
                              unquote(p.password or ""))
        require(all(re.fullmatch(r"[A-Za-z0-9_.-]+", x) for x in (user, db)),
                "unsupported role or database name")
        require(password and all(32 <= ord(c) != 127 for c in password),
                "invalid password encoding")
        pairs = parse_qsl(p.query, keep_blank_values=True, strict_parsing=True)
        q = dict(pairs)
        require(len(q) == len(pairs) and set(q) <= {"sslmode", "channel_binding", "sslrootcert"},
                "unsupported or duplicate connection option")
        require(q.get("sslmode") in ("require", "verify-ca", "verify-full")
                and q.get("channel_binding") == "require"
                and q.get("sslrootcert", "system") in ("system", str(CA)),
                "TLS and mandatory channel binding required")
        return host, user, db, password
    except PolicyError:
        raise
    except (ValueError, UnicodeError):
        raise PolicyError("invalid connection configuration") from None


def load_params(path):
    require(path.is_absolute() and path.resolve(strict=True) == path,
            "canonical absolute connection file required")
    fd = resources.open_trusted_regular(path)
    with os.fdopen(fd, "rb") as f:
        s = os.fstat(f.fileno())
        require(stat.S_ISREG(s.st_mode) and s.st_uid == os.getuid()
                and stat.S_IMODE(s.st_mode) == 0o600 and s.st_size <= 1024 * 1024,
                "private owner-controlled 0600 connection file required")
        raw = f.read(1024 * 1024 + 1)
        after = os.fstat(f.fileno())
        require(len(raw) == s.st_size and
                (after.st_size, after.st_mtime_ns, after.st_ctime_ns, after.st_uid, after.st_mode) ==
                (s.st_size, s.st_mtime_ns, s.st_ctime_ns, s.st_uid, s.st_mode),
                "connection file changed")
    values = []
    for line in raw.decode("utf-8").splitlines():
        m = re.fullmatch(r"\s*QC_DATABASE_DIRECT_URL\s*=\s*(.*?)\s*", line)
        if m:
            values.append(m.group(1))
    require(len(values) == 1, "exactly one direct URL assignment required")
    value = values[0]
    if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
        value = value[1:-1]
    require("${" not in value and "$(" not in value, "unexpanded connection configuration")
    return parse_url(value)


def pgpass(params):
    host, user, db, password = params
    def esc(s):
        return s.replace("\\", "\\\\").replace(":", "\\:")
    return ":".join(map(esc, (host, "5432", db, user, password))) + "\n"


def create_pgpass(path, params):
    """Create mode-0600 credentials before writing; callers verify tmpfs."""
    st = path.parent.lstat()
    require(path.is_absolute() and path.parent.resolve(strict=True) == path.parent
            and stat.S_ISDIR(st.st_mode) and st.st_uid == os.getuid()
            and stat.S_IMODE(st.st_mode) == 0o700, "private password directory required")
    parent = resources.open_trusted_directory(path.parent)
    try:
        fd = os.open(path.name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                     0o600, dir_fd=parent)
    finally:
        os.close(parent)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        require(stat.S_IMODE(os.fstat(f.fileno()).st_mode) == 0o600, "private password mode required")
        f.write(pgpass(params))


def build_command(params, image, password_file, uid, gid):
    host, user, db, _ = params
    require(re.fullmatch(r"sha256:[0-9a-f]{64}", image), "pinned image ID required")
    require("," not in str(password_file), "unsupported password mount path")
    return DOCKER + [
        "run", "--rm", "--pull", "never", "--network", "bridge",
        *resources.docker_limits(),
        "--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
        "--user", f"{uid}:{gid}", "--tmpfs", "/tmp:rw,noexec,nosuid,nodev",
        "--mount", f"type=bind,src={password_file},dst=/run/qc-pgpass,readonly",
        "--mount", f"type=bind,src={CA},dst=/run/qc-ca.crt,readonly",
        "-e", "PGPASSFILE=/run/qc-pgpass", "-e", "PGSSLMODE=verify-full",
        "-e", "PGSSLROOTCERT=/run/qc-ca.crt", "-e", "PGCHANNELBINDING=require",
        "-e", "PGCONNECT_TIMEOUT=30", "-e", "PGGSSENCMODE=disable",
        "-e", "PGSSLNEGOTIATION=postgres", "-e", "PGSSLSNI=1",
        "-e", "PGOPTIONS=" + PG_OPTIONS,
        "--entrypoint", "pg_dump", image, "--no-password",
        "--host=" + host, "--port=5432", "--username=" + user, "--dbname=" + db,
        "--format=custom", "--no-owner", "--no-acl", "--lock-wait-timeout=15s",
    ]


def marker_closed():
    # Privileged test is narrowly scoped and read-only; permission failure stops.
    subprocess.run(["/usr/bin/sudo", "-n", "/bin/sh", "-c",
                    'test -d "$(dirname "$1")" && test ! -e "$1" && test ! -L "$1"',
                    "qc-marker", str(MARKER)], check=True, stdout=subprocess.DEVNULL,
                   stderr=subprocess.DEVNULL, timeout=10)


def produce(env_file, image):
    require(os.geteuid() != 0, "unprivileged producer required")
    require(re.fullmatch(r"sha256:[0-9a-f]{64}", image), "pinned image ID required")
    resources.protect_process()
    resources.scratch_guard(1024 * 1024)
    params = load_params(env_file)
    marker_closed()
    require(CA.is_file(), "host CA bundle missing")
    mount = subprocess.check_output(["/usr/bin/findmnt", "-n", "-o", "FSTYPE",
                                     "--target", "/dev/shm"], text=True, timeout=10)
    require(mount.strip() == "tmpfs", "tmpfs password storage required")
    local = subprocess.check_output(DOCKER + ["image", "inspect", "--format",
                                     "{{.Id}}", image], text=True,
                                     stderr=subprocess.DEVNULL, timeout=15)
    require(local.strip() == image, "pinned local image not available")
    with tempfile.TemporaryDirectory(prefix="qc-pgpass-", dir="/dev/shm") as tmp:
        path = Path(tmp) / "pgpass"
        create_pgpass(path, params)
        command = build_command(params, image, path, os.getuid(), os.getgid())
        # No inherited libpq settings, no secret connection string in argv.
        clean_env = {"PATH": "/usr/bin:/bin", "LC_ALL": "C"}
        with tempfile.TemporaryFile(dir=tmp) as diagnostics, subprocess.Popen(
                command, stdout=subprocess.PIPE, stderr=diagnostics, env=clean_env) as dump:
            try:
                header = dump.stdout.read(5)
                require(header == b"PGDMP", "custom dump signature missing")
                sys.stdout.buffer.write(header)
                count = 5
                for block in iter(lambda: dump.stdout.read(1024 * 1024), b""):
                    sys.stdout.buffer.write(block)
                    count += len(block)
                require(dump.wait() == 0 and count > 5, "logical dump failed")
                require(os.fstat(diagnostics.fileno()).st_size == 0,
                        "logical dump diagnostics require private review")
                sys.stdout.buffer.flush()
            except BaseException:
                if dump.poll() is None:
                    dump.kill()
                raise
    resources.guard()
    marker_closed()
    # A post-capture failure must propagate before the adapter publishes.
    print("QC_PG_LOGICAL_PRODUCER=PASS", file=sys.stderr)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--env-file", type=Path, required=True)
    parser.add_argument("--client-image-id", required=True)
    args = parser.parse_args()
    os.umask(0o077)
    try:
        produce(args.env_file, args.client_image_id)
    except (PolicyError, resources.ResourcePolicyError, OSError, ValueError, subprocess.SubprocessError):
        parser.exit(2, "QC_PG_LOGICAL_PRODUCER_STOP=configuration or capture failed\n")


if __name__ == "__main__":
    main()
