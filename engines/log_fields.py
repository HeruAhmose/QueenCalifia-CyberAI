"""Shared readers for log records: bounded text, addresses, times and events."""
from __future__ import annotations

import ipaddress
import re
from datetime import datetime, timedelta, timezone
from functools import lru_cache
from typing import Any, Dict, Iterator, Optional

from core.tamerian_mesh import SecurityEvent

MAX_TEXT = 8192
# rsyslog folds identical lines into one.
REPEATED = re.compile(r"^message repeated (\d{1,4}) times: \[ (.*)\]$")


class LogRecordError(ValueError):
    """The record cannot be read as the declared format."""


def _text(value: Any) -> str:
    return str(value)[:MAX_TEXT] if isinstance(value, (str, int, float)) and not isinstance(value, bool) else ""


def _get(record: Any, *path: str) -> Any:
    for key in path:
        if not isinstance(record, dict):
            return None
        record = record.get(key)
    return record


def dict_items(value: Any) -> Iterator[Dict[str, Any]]:
    """The objects in a list. Anything else in a log yields nothing."""
    return (item for item in (value if isinstance(value, list) else []) if isinstance(item, dict))


def _ip(value: Any) -> Optional[str]:
    return _read_ip(_text(value).strip())


@lru_cache(maxsize=20_000)
def _read_ip(text: str) -> Optional[str]:
    try:
        address = ipaddress.ip_address(text)
    except ValueError:
        return None
    mapped = getattr(address, "ipv4_mapped", None)
    return str(mapped or address)


def _time(value: Any, now: datetime) -> datetime:
    text = _text(value).strip()
    # Windows and Entra may write seven fractional digits; Python accepts six.
    text = re.sub(r"(\.\d{6})\d+", r"\1", text)
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        raise LogRecordError("missing or unreadable timestamp") from None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    if parsed > now + timedelta(days=1):
        raise LogRecordError("timestamp is in the future")
    return parsed.astimezone(timezone.utc)


def _basename(path: str) -> str:
    return re.split(r"[\\/]", path)[-1].lower()


def _number(value: Any) -> Optional[float]:
    return float(value) if isinstance(value, (int, float)) and not isinstance(value, bool) else None


def _port(value: Any) -> Optional[int]:
    text = _text(value).strip()
    return int(text) if text.isascii() and text.isdigit() and int(text) <= 65535 else None


def _event(when: datetime, kind: str, *, ip: Any = None, to: Any = None, from_port: Any = None, to_port: Any = None,
           protocol: Any = None, **facts: Any) -> SecurityEvent:
    return SecurityEvent(
        timestamp=when, event_type=kind, source_ip=_ip(ip), dest_ip=_ip(to), source_port=_port(from_port),
        dest_port=_port(to_port), protocol=_text(protocol).lower()[:32] or None,
        raw_data={k: v for k, v in facts.items() if v not in (None, "")},
    )
