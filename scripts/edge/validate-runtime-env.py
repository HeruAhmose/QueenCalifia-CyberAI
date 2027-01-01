#!/usr/bin/env python3
from __future__ import annotations

import os
import sys
from pathlib import Path
from urllib.parse import parse_qs, urlparse

# Direct entrypoint execution must resolve the fixed repository root, not CWD.
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from core.restricted_database_authority import bind_restricted_authority


def fail(message: str) -> None:
    raise SystemExit(f"Sovereign Edge runtime gate closed: {message}")


def require_query(query: dict[str, list[str]], key: str, value: str) -> None:
    if query.get(key) != [value]:
        fail(f"queue URL must set {key}={value}")


def main() -> None:
    if os.environ.get("QC_PRODUCTION") != "1":
        fail("QC_PRODUCTION must be 1")
    role = os.environ.get("QC_SERVICE_ROLE")
    if role not in {"api", "worker"}:
        fail("QC_SERVICE_ROLE must be api or worker")
    # Merely opting into a Compose profile or presenting the generic runtime
    # marker cannot qualify a worker. A trusted capability-specific authority
    # is not connected in this release; do not start its process.
    if role == "worker":
        fail("worker qualification authority is not connected")
    required_api_settings = {
        "QC_EDGE_API_ONLY": "1", "QC_USE_CELERY": "0",
        "QC_ALLOW_LOCAL_SCAN_FALLBACK": "0", "QC_REQUIRE_REDIS": "1",
        "QC_AUTONOMY_ENABLED": "0", "QC_AUTO_LEARNING_ENABLED": "0",
        "QC_DENY_PUBLIC_TARGETS": "1", "QC_SCAN_ALLOWLIST": "",
    }
    for name, expected in required_api_settings.items():
        if os.environ.get(name) != expected:
            fail(f"contained backend profile requires {name}={expected}")

    redis_url = os.environ.get("QC_REDIS_URL", "")
    parsed_redis = urlparse(redis_url)
    if parsed_redis.scheme != "rediss":
        fail("TLS-only Valkey URL using rediss:// is required")
    if parsed_redis.hostname != "valkey" or parsed_redis.port != 6379:
        fail("queue authority must be the private Docker-network Valkey service")

    q = parse_qs(parsed_redis.query)
    ca_path = "/run/valkey-pki/ca.crt"
    if role == "api":
        cert_path = "/run/valkey-pki/api.crt"
        key_path = "/run/valkey-pki/api.key"
    else:
        cert_path = "/run/valkey-pki/worker.crt"
        key_path = "/run/valkey-pki/worker.key"

    require_query(q, "ssl_cert_reqs", "required")
    require_query(q, "ssl_ca_certs", ca_path)
    require_query(q, "ssl_certfile", cert_path)
    require_query(q, "ssl_keyfile", key_path)

    # Inspect only fixed, code-selected paths. The URL query is validated for exact
    # equality above but is never used to construct a filesystem path.
    for path in (Path(ca_path), Path(cert_path), Path(key_path)):
        if not path.is_file() or path.stat().st_size == 0:
            fail(f"required mTLS material is missing or empty: {path}")

    if os.environ.get("QC_CELERY_BROKER_URL") != redis_url:
        fail("Celery broker must exactly match QC_REDIS_URL")
    if os.environ.get("QC_CELERY_RESULT_BACKEND") != redis_url:
        fail("Celery result backend must exactly match QC_REDIS_URL")

    # The actual driver parser, separately supplied provider endpoint and fixed
    # read-only CA identity must all agree before any restricted connector.
    try:
        bind_restricted_authority()
    except RuntimeError:
        fail("restricted PostgreSQL authority held")


if __name__ == "__main__":
    main()
