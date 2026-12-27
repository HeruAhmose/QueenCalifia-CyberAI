"""Exact local-provider endpoint and model contract, shared by control and inference.

An approved local provider always means loopback *of the backend process*.
It is not permission to connect to an arbitrary hostname, proxy, or redirect.
"""
from __future__ import annotations

import os
import re

LOCAL_PORTS = {"ollama": 11434, "vllm_local": 8000, "lm_studio": 1234}
_LOCAL_BASE_ENV = {"ollama": "QC_OLLAMA_BASE_URL", "vllm_local": "QC_VLLM_BASE_URL"}


def lm_studio_enabled() -> bool:
    return os.getenv("QC_ENABLE_LM_STUDIO", "0") == "1"


def available_providers() -> tuple[str, ...]:
    providers = ("local_symbolic_core", "ollama", "vllm_local", "auto")
    return (*providers, "lm_studio") if lm_studio_enabled() else providers


def validate_model_id(model: object) -> str:
    """Require an explicit bounded model identifier, never an endpoint or credential."""
    if not isinstance(model, str) or len(model) > 256:
        raise ValueError("A valid explicit model identifier is required")
    model = model.strip()
    if not re.fullmatch(r"[A-Za-z0-9_.:@/-]{1,256}", model) or "://" in model:
        raise ValueError("A valid explicit model identifier is required")
    return model


def local_base(provider: str) -> str:
    if provider not in LOCAL_PORTS:
        raise ValueError("Unknown local provider")
    port = LOCAL_PORTS[provider]
    fixed = f"http://127.0.0.1:{port}"
    if provider == "lm_studio":
        if not lm_studio_enabled():
            raise ValueError("LM Studio is disabled by server policy")
        return fixed
    # Honor only equivalent loopback spellings; never turn a health/admin endpoint
    # into a remote request through a configured base URL.
    configured = os.getenv(_LOCAL_BASE_ENV[provider], fixed).strip()
    allowed = {fixed, f"http://localhost:{port}", f"http://[::1]:{port}"}
    if configured not in allowed:
        raise ValueError("Local provider base URL is not an approved loopback endpoint")
    return fixed


def local_chat_url(provider: str) -> str:
    return local_base(provider) + "/v1/chat/completions"


def local_request(method: str, url: str, **kwargs):
    """Use a fresh direct session; no inherited proxy, netrc auth or redirects.

    The endpoint is checked again here, so even callers of this shared helper
    cannot send data to an arbitrary URL. Only the operations QC already needs
    are accepted.
    """
    from requests import Session

    approved = {
        ("GET", local_base("ollama") + "/api/tags") if _local_base_valid("ollama") else ("", ""),
        ("POST", local_base("ollama") + "/api/pull") if _local_base_valid("ollama") else ("", ""),
        ("GET", local_base("vllm_local") + "/health") if _local_base_valid("vllm_local") else ("", ""),
    }
    for provider in LOCAL_PORTS:
        if _local_base_valid(provider):
            approved.add(("POST", local_chat_url(provider)))
    if lm_studio_enabled():
        approved.add(("GET", local_base("lm_studio") + "/v1/models"))
    if (method, url) not in approved or not method:
        raise ValueError("Local provider operation is not approved")
    with Session() as session:
        session.trust_env = False
        return session.request(method, url, allow_redirects=False, **kwargs)


def _local_base_valid(provider: str) -> bool:
    try:
        local_base(provider)
        return True
    except ValueError:
        return False
