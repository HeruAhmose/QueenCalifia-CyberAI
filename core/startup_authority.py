"""Fail-closed boundary for optional startup work.

A deployment setting or a Python constructor flag is a request, not a reviewed
capability authorization. No capability-specific, independently qualified
authority provider is connected to startup in this repository revision.

The closed decision is intentional; connecting a trusted, revocable verifier
and independently qualifying each capability is a separate change. No caller,
environment variable, local file or claimed receipt can open this boundary.
"""
from __future__ import annotations

_STARTUP_CAPABILITIES = frozenset({
    "autonomy", "threat_feed_scheduler", "mesh_maintenance", "quantum_vault",
})


def startup_activation_allowed(capability: str, *, requested: bool) -> bool:
    """Return False until a trusted, capability-specific authority is integrated."""
    if capability not in _STARTUP_CAPABILITIES or requested is not True:
        return False
    # No independently verified authority or qualification is available here.
    # Production configuration and user-supplied assertions are not proof.
    return False
