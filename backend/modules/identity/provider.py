"""QC inference-provider control plane; selections use the same contract as chat."""
from __future__ import annotations

import os

from core.database import audit
from ..conversation.provider_contract import (
    LOCAL_PORTS, available_providers, local_base, local_request, validate_model_id,
)
from . import store

OLLAMA_TIMEOUT = int(os.getenv("QC_OLLAMA_TIMEOUT_SECONDS", "10"))
VLLM_TIMEOUT = int(os.getenv("QC_VLLM_TIMEOUT_SECONDS", "10"))


def get_provider(db_path) -> dict:
    return store.get_provider_config(db_path)


def set_provider(db_path, provider: str, model: str | None = None) -> dict:
    if provider not in available_providers():
        raise ValueError("Provider is not enabled")
    if provider in LOCAL_PORTS:
        model = validate_model_id(model)
        local_base(provider)
    elif model not in (None, ""):
        raise ValueError("A model identifier applies only to an explicit model provider")
    else:
        model = None
    config = store.set_provider_config(db_path, provider, model=model)
    audit(db_path, "provider_switch", "admin", provider, {"model": model})
    return config


def get_provider_status(db_path) -> dict:
    from ..conversation.engine import resolve_inference_route

    current = get_provider(db_path)
    return {
        "current": current,
        "available": list(available_providers()),
        "routing": resolve_inference_route(db_path, current=current).public(),
        "ollama_reachable": ollama_health()["reachable"],
        "vllm_reachable": vllm_health()["reachable"],
        "lm_studio_reachable": lm_studio_health()["reachable"],
    }


def _health(provider: str, path: str, timeout: int) -> dict:
    try:
        base = local_base(provider)
        r = local_request("GET", base + path, timeout=timeout)
        status = "healthy" if r.status_code == 200 else f"http_{r.status_code}"
        return {"reachable": r.status_code == 200, "status": status, "base_url": base}
    except Exception:
        return {"reachable": False, "status": "provider_unavailable"}


def ollama_health() -> dict:
    return _health("ollama", "/api/tags", OLLAMA_TIMEOUT)


def ollama_models() -> dict:
    try:
        r = local_request("GET", local_base("ollama") + "/api/tags", timeout=OLLAMA_TIMEOUT)
        if r.status_code != 200:
            return {"models": [], "error": f"http_{r.status_code}"}
        models = [{"name": validate_model_id(m.get("name")), "size": m.get("size"),
                   "modified_at": m.get("modified_at")} for m in r.json().get("models", [])]
        return {"models": models}
    except Exception:
        return {"models": [], "error": "provider_unavailable"}


def ollama_pull(model: str) -> dict:
    try:
        model = validate_model_id(model)
        r = local_request("POST", local_base("ollama") + "/api/pull",
                          json={"name": model, "stream": False}, timeout=300)
        if r.status_code == 200:
            return {"ok": True, "model": model, "status": "pulled"}
        return {"ok": False, "model": model, "error": f"http_{r.status_code}"}
    except Exception:
        return {"ok": False, "error": "provider_unavailable"}


def vllm_health() -> dict:
    return _health("vllm_local", "/health", VLLM_TIMEOUT)


def lm_studio_health() -> dict:
    if "lm_studio" not in available_providers():
        return {"reachable": False, "status": "provider_disabled"}
    return _health("lm_studio", "/v1/models", 10)
