"""Finite, bounded numerical input contracts for read-only research tools."""
import math


def number(value, field, *, minimum=-1e15, maximum=1e15):
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{field} must be numeric")
    try:
        value = float(value)
    except (OverflowError, ValueError) as exc:
        raise ValueError(f"{field} outside supported range") from exc
    if not math.isfinite(value) or not minimum <= value <= maximum:
        raise ValueError(f"{field} outside supported range")
    return value


def holdings_values(holdings):
    if not isinstance(holdings, dict) or not holdings or len(holdings) > 500:
        raise ValueError("holdings must be a nonempty research-value mapping")
    if any(not isinstance(k, str) or not k.strip() for k in holdings):
        raise ValueError("holding labels must be nonempty strings")
    clean = {k: number(v, "holding value", minimum=0) for k, v in holdings.items()}
    if sum(clean.values()) <= 0:
        raise ValueError("portfolio value must be positive")
    return clean


def price(value):
    # Vendor quotes may arrive as numeric strings; reject missing, nonfinite, zero or negative values.
    if isinstance(value, bool) or value is None:
        raise ValueError("research price unavailable")
    try:
        value = float(value)
    except (TypeError, ValueError, OverflowError) as exc:
        raise ValueError("research price unavailable") from exc
    if not math.isfinite(value) or not 1e-12 <= value <= 1e15:
        raise ValueError("research price unavailable")
    return value
