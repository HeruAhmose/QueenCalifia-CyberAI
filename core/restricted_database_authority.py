"""Fail-closed restricted edge PostgreSQL authority; no generic DB policy change."""
from __future__ import annotations
from dataclasses import dataclass
import hashlib
import os
import re
import stat
from threading import RLock
from urllib.parse import urlsplit, unquote, parse_qsl

CA_DIR = "/run/qc-postgres-ca"
CA_PATH = CA_DIR + "/ca.crt"
_MAX_CA = 512 * 1024
_REQUIRED = {
    "QC_PRODUCTION": "1", "QC_SERVICE_ROLE": "api", "QC_EDGE_API_ONLY": "1",
    "QC_EDGE_RUNTIME_GATE": "1", "QC_USE_CELERY": "0",
    "QC_ALLOW_LOCAL_SCAN_FALLBACK": "0", "QC_REQUIRE_REDIS": "1",
    "QC_AUTONOMY_ENABLED": "0", "QC_AUTO_LEARNING_ENABLED": "0",
    "QC_DENY_PUBLIC_TARGETS": "1", "QC_SCAN_ALLOWLIST": "",
    "QC_EDGE_POSTGRES_PROVIDER": "neon", "QC_DATABASE_CONNECTION_MODE": "pooled",
}
_SAFE = ("QC_NO_AUTH", "QC_ALLOW_INSECURE_BOOTSTRAP", "QC_ALLOW_INSECURE_SECRETS")


def _held():
    raise RuntimeError("restricted PostgreSQL authority held") from None


def _ca_digest():
    # Trust boundary: operator-owned immutable read-only mount, not a claim
    # that reading a pathname prevents a trusted host replacing that mount.
    dfd = os.open(CA_DIR, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        if (not stat.S_ISDIR(os.fstat(dfd).st_mode)
                or not (os.fstatvfs(dfd).f_flag & os.ST_RDONLY)):
            _held()
        fd = os.open("ca.crt", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=dfd)
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or not 0 < info.st_size <= _MAX_CA:
                _held()
            if not (os.fstatvfs(fd).f_flag & os.ST_RDONLY):
                _held()
            with os.fdopen(os.dup(fd), "rb") as handle:
                data = handle.read(_MAX_CA + 1)
            if len(data) != info.st_size:
                _held()
            return hashlib.sha256(data).hexdigest()
        finally:
            os.close(fd)
    finally:
        os.close(dfd)


def _decode(value):
    if re.search(r"%(?![0-9A-Fa-f]{2})", value):
        _held()
    return unquote(value, errors="strict")


def _safe_value(value):
    if not value or any(ord(c) < 32 or ord(c) == 127 for c in value):
        _held()
    return value


def _native_parser(uri):
    from psycopg.conninfo import conninfo_to_dict
    return conninfo_to_dict(uri)


@dataclass(frozen=True, repr=False)
class _Authority:
    uri: str
    ca_sha256: str
    params: tuple[tuple[str, str], ...]


def _build():
    env = os.environ
    try:
        if any(env.get(k) != v for k, v in _REQUIRED.items()):
            _held()
        if any(env.get(k, "0") != "0" for k in _SAFE):
            _held()
        if any(k.startswith("PG") for k in env):
            _held()
        supplied = [env[k] for k in ("QC_DATABASE_URL", "DATABASE_URL") if k in env]
        if not supplied or any(not s or s != supplied[0] for s in supplied):
            _held()
        uri = supplied[0]
        if any(c.isspace() or ord(c) < 32 or ord(c) == 127 for c in uri) or "#" in uri:
            _held()
        host = env.get("QC_EDGE_POSTGRES_HOST", "")
        labels = host.split(".")
        if len(labels) < 2 or not labels[0].endswith("-pooler") or len(host) > 253:
            _held()
        if any(not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
               for label in labels):
            _held()
        p = urlsplit(uri)
        if p.scheme not in {"postgresql", "postgres"} or p.fragment:
            _held()
        userinfo, sep, authority = p.netloc.rpartition("@")
        if not sep or authority not in {host, host + ":5432"} or "@" in userinfo:
            _held()
        if p.username is None or p.password is None or p.hostname != host:
            _held()
        if not p.path.startswith("/") or p.path.count("/") != 1:
            _held()
        user = _safe_value(_decode(p.username))
        password = _safe_value(_decode(p.password))
        dbname = _safe_value(_decode(p.path[1:]))
        if "/" in dbname:
            _held()
        # Canonical closed query vocabulary; no encoded aliases or duplicates.
        query = parse_qsl(p.query, keep_blank_values=True, strict_parsing=True)
        if p.query != "&".join(k + "=" + v for k, v in query):
            _held()
        q = dict(query)
        if len(q) != len(query) or q not in (
            {"sslmode": "verify-full"},
            {"sslmode": "verify-full", "channel_binding": "require"},
        ):
            _held()
        expected = {"host": host, "user": user, "password": password,
                    "dbname": dbname, **q}
        if authority.endswith(":5432"):
            expected["port"] = "5432"
        if _native_parser(uri) != expected:
            _held()
        digest = env.get("QC_EDGE_POSTGRES_CA_SHA256", "")
        if not re.fullmatch(r"[0-9a-f]{64}", digest) or _ca_digest() != digest:
            _held()
        # Explicit validated arguments, not original string; no ambient PG options.
        params = {**expected, "port": "5432", "sslrootcert": CA_PATH,
                  "gssencmode": "disable"}
        return _Authority(uri, digest, tuple(sorted(params.items())))
    except Exception:
        _held()


_bound = None
_lock = RLock()


def bind_restricted_authority():
    global _bound
    with _lock:
        candidate = _build()
        if _bound is not None and candidate != _bound:
            _held()
        _bound = candidate


def restricted_authority():
    with _lock:
        if _bound is None:
            if (os.environ.get("QC_EDGE_API_ONLY", "0") == "0"
                    and os.environ.get("QC_EDGE_RUNTIME_GATE", "0") == "0"
                    and "QC_EDGE_POSTGRES_HOST" not in os.environ
                    and "QC_EDGE_POSTGRES_CA_SHA256" not in os.environ):
                return None
            _held()
        if _build() != _bound:
            _held()
        return _bound


def restricted_connect_kwargs():
    authority = restricted_authority()
    return dict(authority.params) if authority is not None else None
