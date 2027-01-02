"""Evaluate a bundled subset of SigmaHQ detection rules on raw log records.

The rules are data: ``scripts/build_sigma_bundle.py`` converts a SigmaHQ release into
``config/sigma/sigma-core-rules.json``, which keeps each rule's author and link as the
Detection Rule License 1.1 requires. This module never downloads anything.

A condition is evaluated as true, false or unknown. "Unknown" means this log source
cannot carry the field at all (Windows event 4688 has no file hash, for example). A rule
fires only when its condition is definitely true, so an exception that cannot be checked
keeps the rule quiet instead of raising a false alarm.
"""
from __future__ import annotations

import base64
import functools
import hashlib
import ipaddress
import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Optional, Tuple

BUNDLE_PATH = Path(__file__).resolve().parents[1] / "config" / "sigma" / "sigma-core-rules.json"
LICENSE_URL = "https://github.com/SigmaHQ/Detection-Rule-License"
Truth = Optional[bool]


class SigmaError(ValueError):
    """The rule uses something this evaluator does not support."""


# ─── Log sources ─────────────────────────────────────────────────────────────

_SYSMON = "microsoft-windows-sysmon/operational"
_POWERSHELL = ("microsoft-windows-powershell/operational", "powershellcore/operational")
# Sigma category -> Windows channels and event IDs, from Sigma's log source taxonomy.
WINDOWS_CATEGORIES: Dict[str, Tuple[Tuple[str, ...], frozenset]] = {
    **{name: ((_SYSMON,), frozenset(ids)) for name, ids in {
        "process_creation": (1,), "file_change": (2,), "network_connection": (3,), "driver_load": (6,),
        "image_load": (7,), "create_remote_thread": (8,), "process_access": (10,), "file_event": (11,),
        "registry_add": (12,), "registry_delete": (12,), "registry_set": (13,), "registry_event": (12, 13, 14),
        "create_stream_hash": (15,), "pipe_created": (17, 18), "wmi_event": (19, 20, 21), "dns_query": (22,),
        "file_delete": (23, 26),
    }.items()},
    "ps_script": (_POWERSHELL, frozenset({4104})),
    "ps_module": (_POWERSHELL, frozenset({4103})),
}
WINDOWS_SERVICES: Dict[str, Tuple[str, ...]] = {
    "security": ("security",), "system": ("system",), "application": ("application",), "sysmon": (_SYSMON,),
    "windefend": ("microsoft-windows-windows defender/operational",),
    "codeintegrity-operational": ("microsoft-windows-codeintegrity/operational",),
    "bits-client": ("microsoft-windows-bits-client/operational",),
    "dns-client": ("microsoft-windows-dns client events/operational",),
    "firewall-as": ("microsoft-windows-windows firewall with advanced security/firewall",),
    "appxdeployment-server": ("microsoft-windows-appxdeploymentserver/operational",),
    "taskscheduler": ("microsoft-windows-taskscheduler/operational",),
    "terminalservices-localsessionmanager": ("microsoft-windows-terminalservices-localsessionmanager/operational",),
    "security-mitigations": ("microsoft-windows-security-mitigations/kernel mode",
                             "microsoft-windows-security-mitigations/user mode"),
    "msexchange-management": ("msexchange management",),
}
OTHER_SOURCES = {("aws", "cloudtrail"), ("okta", "okta")}


def source_key(logsource: Dict[str, Any]) -> Tuple[str, str]:
    """The index key for a rule's log source, or SigmaError when QC cannot supply it."""
    product, category, service = (logsource.get(k) for k in ("product", "category", "service"))
    if product == "windows" and category in WINDOWS_CATEGORIES and not service:
        return "windows:category", category
    if product == "windows" and service in WINDOWS_SERVICES and not category:
        return "windows:service", service
    if (product, service) in OTHER_SOURCES and not category:
        return product, service
    raise SigmaError("log source not available")


# ─── Records ─────────────────────────────────────────────────────────────────

class Record:
    """Field access over one raw record. ``known`` limits which fields can exist."""

    def __init__(self, data: Dict[str, Any], known: Optional[frozenset] = None):
        self.data, self.known = data, known
        self._cache: Dict[str, Optional[Tuple[List[str], List[str]]]] = {}

    def get(self, name: str) -> Optional[Tuple[List[str], List[str]]]:
        """(values, lowercase values), or None when the source cannot carry the field."""
        if name not in self._cache:
            if self.known is not None and name not in self.known:
                self._cache[name] = None
            else:
                values = [_as_text(v) for v in _lookup(self.data, name)]
                self._cache[name] = (values, [v.lower() for v in values])
        return self._cache[name]

    @functools.cached_property
    def everything(self) -> List[str]:
        found: List[str] = []
        stack: List[Any] = [self.data]
        while stack:
            item = stack.pop()
            if isinstance(item, dict):
                stack.extend(item.values())
            elif isinstance(item, list):
                stack.extend(item)
            elif item is not None:
                found.append(_as_text(item).lower())
        return found


def _as_text(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    return (json.dumps(value, ensure_ascii=False) if isinstance(value, (dict, list)) else str(value))[:32768]


def _lookup(data: Any, name: str) -> List[Any]:
    if isinstance(data, dict) and name in data:
        value = data[name]
        return [v for v in (value if isinstance(value, list) else [value]) if v is not None]
    head, dot, rest = name.partition(".")
    if not dot or not isinstance(data, dict):
        return []
    inner = data.get(head)
    return [v for item in (inner if isinstance(inner, list) else [inner]) for v in _lookup(item, rest)]


# ─── Value matching ──────────────────────────────────────────────────────────

_ANY, _ONE, _DASH = object(), object(), object()
_DASHES = "-/\u2013\u2014\u2015"


def _tokens(text: str) -> List[Any]:
    """Split a Sigma string into literal characters and wildcards."""
    out: List[Any] = []
    i = 0
    while i < len(text):
        char = text[i]
        if char == "\\" and i + 1 < len(text) and text[i + 1] in "*?\\":
            out.append(text[i + 1])
            i += 2
            continue
        out.append(_ANY if char == "*" else _ONE if char == "?" else char)
        i += 1
    return out


def _string_test(text: str, mode: str, windash: bool) -> Callable[[str], bool]:
    parts = _tokens(text.lower())
    if windash:
        parts = [
            _DASH if p in ("-", "/") and not (i and isinstance(parts[i - 1], str) and re.match(r"\w", parts[i - 1]))
            and i + 1 < len(parts) and isinstance(parts[i + 1], str) and re.match(r"\w", parts[i + 1]) else p
            for i, p in enumerate(parts)
        ]
    if all(isinstance(p, str) for p in parts):
        literal = "".join(parts)
        return {"contains": lambda v: literal in v, "startswith": lambda v: v.startswith(literal),
                "endswith": lambda v: v.endswith(literal), "": lambda v: v == literal}[mode]
    body = "".join(".*" if p is _ANY else "." if p is _ONE else f"[{re.escape(_DASHES)}]" if p is _DASH
                   else re.escape(p) for p in parts)
    body = re.sub(r"^(?:\.\*)+", "", body) if mode in ("contains", "endswith") else body
    body = re.sub(r"(?<!\\)(?:\.\*)+$", "", body) if mode in ("contains", "startswith") else body
    pattern = re.compile(body, re.S)
    if mode == "contains":
        return lambda v: pattern.search(v) is not None
    if mode == "startswith":
        return lambda v: pattern.match(v) is not None
    if mode == "endswith":
        tail = re.compile(f"(?:{body})\\Z", re.S)
        return lambda v: tail.search(v) is not None
    return lambda v: pattern.fullmatch(v) is not None


def _base64_offsets(text: str) -> List[str]:
    raw = text.encode("utf-8")
    return [base64.b64encode(b" " * i + raw)[(0, 2, 3)[i]:(None, -3, -2)[(len(raw) + i) % 3]].decode("ascii")
            for i in range(3)]


def _value_test(value: Any, modifiers: List[str]) -> Callable[[str, str], bool]:
    """A test over (raw value, lowercase value)."""
    mods = [m for m in modifiers if m != "all"]
    windash = "windash" in mods
    mods = [m for m in mods if m != "windash"]
    if mods[:1] == ["re"]:
        flags = 0
        for mod in mods[1:]:
            if mod not in ("i", "m", "s"):
                raise SigmaError(f"unsupported modifier {mod}")
            flags |= {"i": re.I, "m": re.M, "s": re.S}[mod]
        try:
            pattern = re.compile(str(value), flags)
        except re.error:
            raise SigmaError("regular expression not supported by Python") from None
        return lambda raw, low: pattern.search(raw) is not None
    if mods == ["cidr"]:
        network = ipaddress.ip_network(str(value), strict=False)

        def inside(raw: str, low: str) -> bool:
            try:
                return ipaddress.ip_address(raw) in network
            except ValueError:
                return False
        return inside
    if mods == ["base64offset", "contains"]:
        forms = _base64_offsets(str(value))
        return lambda raw, low: any(form in raw for form in forms)
    if mods not in ([], ["contains"], ["startswith"], ["endswith"]):
        raise SigmaError("unsupported modifiers " + "|".join(mods))
    test = _string_test(_as_text(value), mods[0] if mods else "", windash)
    return lambda raw, low: test(low)


# ─── Three-valued logic and conditions ───────────────────────────────────────

Node = Callable[[Record], Truth]


def _any(nodes: List[Node]) -> Node:
    if len(nodes) == 1:
        return nodes[0]

    def run(record: Record) -> Truth:
        result: Truth = False
        for node in nodes:
            value = node(record)
            if value:
                return True
            if value is None:
                result = None
        return result
    return run


def _all(nodes: List[Node]) -> Node:
    if len(nodes) == 1:
        return nodes[0]

    def run(record: Record) -> Truth:
        result: Truth = True
        for node in nodes:
            value = node(record)
            if value is False:
                return False
            if value is None:
                result = None
        return result
    return run


def _not(node: Node) -> Node:
    def run(record: Record) -> Truth:
        value = node(record)
        return None if value is None else not value
    return run


def _literals_node(name: str, modifiers: List[str], values: List[Any]) -> Optional[Node]:
    """One test for a whole list of plain strings, or None when a value needs more. Most rules are such lists."""
    mode = "|".join(m for m in modifiers if m != "all")
    if mode not in ("", "contains", "startswith", "endswith") or any(v is None for v in values):
        return None
    tokens = [_tokens(_as_text(v).lower()) for v in values]
    if not all(isinstance(part, str) for parts in tokens for part in parts):
        return None
    words = tuple("".join(parts) for parts in tokens)
    if "all" in modifiers and len(words) > 1:
        if mode != "contains":
            return None

        def every(record: Record) -> Truth:
            found = record.get(name)
            if found is None:
                return None
            lows = found[1]
            if len(lows) == 1:
                low = lows[0]
                for word in words:
                    if word not in low:
                        return False
                return True
            return all(any(word in low for low in lows) for word in words)
        return every
    if mode == "contains":
        def some(record: Record) -> Truth:
            found = record.get(name)
            if found is None:
                return None
            for low in found[1]:
                for word in words:
                    if word in low:
                        return True
            return False
        return some
    exact = frozenset(words)

    def whole(record: Record) -> Truth:
        found = record.get(name)
        if found is None:
            return None
        for low in found[1]:
            if low in exact if not mode else low.startswith(words) if mode == "startswith" else low.endswith(words):
                return True
        return False
    return whole


def _field_node(key: str, expected: Any) -> Node:
    name, *modifiers = key.split("|")
    if modifiers == ["fieldref"]:
        def same(record: Record) -> Truth:
            left, right = record.get(name), record.get(str(expected))
            return None if left is None or right is None else bool(set(left[1]) & set(right[1]))
        return same
    values = expected if isinstance(expected, list) else [expected]
    if not values or any(isinstance(v, (dict, list)) for v in values):
        raise SigmaError("unsupported value list")
    plain = _literals_node(name, modifiers, values)
    if plain:
        return plain

    def one(value: Any) -> Node:
        if value is None:
            if modifiers:
                raise SigmaError("modifier on null")

            def empty(record: Record) -> Truth:
                found = record.get(name)
                return None if found is None else not any(found[0])
            return empty
        test = _value_test(value, modifiers)

        def run(record: Record) -> Truth:
            found = record.get(name)
            return None if found is None else any(test(raw, low) for raw, low in zip(*found))
        return run
    return (_all if "all" in modifiers else _any)([one(v) for v in values])


def _keyword_node(words: Iterable[Any], every: bool = False) -> Node:
    tests = [_string_test(_as_text(w), "contains", False) for w in words]
    return (_all if every else _any)([lambda r, t=t: any(t(v) for v in r.everything) for t in tests])


def _selection(definition: Any) -> Node:
    if isinstance(definition, dict) and definition:
        nodes = []
        for key, value in definition.items():
            if key.startswith("|"):
                if key != "|all" or not isinstance(value, list):
                    raise SigmaError("unsupported keyword modifier")
                nodes.append(_keyword_node(value, every=True))
            else:
                nodes.append(_field_node(key, value))
        return _all(nodes)
    if isinstance(definition, list) and definition:
        if all(isinstance(item, dict) for item in definition):
            return _any([_selection(item) for item in definition])
        if not any(isinstance(item, (dict, list)) for item in definition):
            return _keyword_node(definition)
    if isinstance(definition, str):
        return _keyword_node([definition])
    raise SigmaError("unsupported selection")


def _condition(text: str, selections: Dict[str, Node]) -> Node:
    words = re.findall(r"\(|\)|[^\s()]+", text)
    position = 0

    def peek() -> str:
        return words[position].lower() if position < len(words) else ""

    def take() -> str:
        nonlocal position
        if position >= len(words):
            raise SigmaError("incomplete condition")
        position += 1
        return words[position - 1]

    def either() -> Node:
        nodes = [both()]
        while peek() == "or":
            take()
            nodes.append(both())
        return _any(nodes)

    def both() -> Node:
        nodes = [single()]
        while peek() == "and":
            take()
            nodes.append(single())
        return _all(nodes)

    def single() -> Node:
        word = take()
        if word.lower() == "not":
            return _not(single())
        if word == "(":
            node = either()
            if take() != ")":
                raise SigmaError("unbalanced condition")
            return node
        if word.lower() in ("1", "any", "all") and peek() == "of":
            take()
            target = take()
            pattern = "*" if target.lower() == "them" else target
            match = re.compile(re.escape(pattern).replace(r"\*", ".*"))
            chosen = [n for name, n in selections.items() if match.fullmatch(name) and not name.startswith("_")]
            if not chosen:
                raise SigmaError("condition names no selection")
            return (_all if word.lower() == "all" else _any)(chosen)
        if word not in selections:
            raise SigmaError("unsupported condition")
        return selections[word]

    node = either()
    if position != len(words):
        raise SigmaError("unsupported condition")
    return node


def compile_detection(detection: Dict[str, Any]) -> Node:
    if "timeframe" in detection or not isinstance(detection.get("condition"), str):
        raise SigmaError("unsupported condition")
    selections = {k: _selection(v) for k, v in detection.items() if k != "condition"}
    return _condition(detection["condition"], selections)


# ─── Rule set ────────────────────────────────────────────────────────────────

@dataclass(frozen=True)
class SigmaRule:
    rule_id: str
    title: str
    level: str
    author: str
    url: str
    tactics: Tuple[str, ...]
    techniques: Tuple[str, ...]
    matches: Node


class SigmaRuleSet:
    def __init__(self, rules: List[Dict[str, Any]], release: str = "", error: str = ""):
        self.release, self.error = release, error
        self._index: Dict[Tuple[str, str], List[SigmaRule]] = {}
        for item in rules:
            rule = SigmaRule(item["id"], item["title"], item["level"], item["author"], item["url"],
                             tuple(item["tactics"]), tuple(item["techniques"]), compile_detection(item["detection"]))
            self._index.setdefault(source_key(item["logsource"]), []).append(rule)
        self.count = len(rules)

    def by_source(self) -> Dict[Tuple[str, str], List[SigmaRule]]:
        return {key: list(rules) for key, rules in self._index.items()}

    def _run(self, key: Tuple[str, str], record: Record) -> List[SigmaRule]:
        return [rule for rule in self._index.get(key, ()) if rule.matches(record) is True]

    @staticmethod
    def windows_sources(channel: str, event_id: int) -> List[Tuple[str, str]]:
        """Every rule source that this Windows event supplies."""
        channel = channel.lower()
        found = [("windows:category", name) for name, (channels, ids) in WINDOWS_CATEGORIES.items()
                 if channel in channels and event_id in ids]
        found += [("windows:service", name) for name, channels in WINDOWS_SERVICES.items() if channel in channels]
        if channel == "security" and event_id == 4688:
            found.append(("windows:category", "process_creation"))
        return found

    def match_windows(self, channel: str, event_id: int, fields: Dict[str, Any]) -> Optional[List[SigmaRule]]:
        """Matching rules, or None when no rule covers this kind of event."""
        views: List[Tuple[Tuple[str, str], Record]] = []
        channel, full = channel.lower(), Record(fields)
        from_4688 = channel == "security" and event_id == 4688
        for key in self.windows_sources(channel, event_id):
            if not (from_4688 and key == ("windows:category", "process_creation")):
                views.append((key, full))
        if from_4688:
            renamed = {"Image": fields.get("NewProcessName"), "ParentImage": fields.get("ParentProcessName"),
                       "CommandLine": fields.get("CommandLine")}
            present = {k: v for k, v in renamed.items() if v}
            views.append((("windows:category", "process_creation"), Record(present, frozenset(present))))
        covered = [(key, record) for key, record in views if key in self._index]
        return [rule for key, record in covered for rule in self._run(key, record)] if covered else None

    def match_other(self, product: str, service: str, data: Dict[str, Any]) -> Optional[List[SigmaRule]]:
        key = (product, service)
        return self._run(key, Record(data)) if key in self._index else None


def rules_digest(rules: List[Dict[str, Any]]) -> str:
    return hashlib.sha256(json.dumps(rules, sort_keys=True, ensure_ascii=False).encode("utf-8")).hexdigest()


@functools.lru_cache(maxsize=1)
def load_rules(path: Path = BUNDLE_PATH) -> SigmaRuleSet:
    """Load the bundled rules. A damaged bundle gives an empty set that says why."""
    try:
        bundle = json.loads(path.read_text(encoding="utf-8"))
        if bundle["rules_sha256"] != rules_digest(bundle["rules"]):
            raise SigmaError("rule bundle does not match its checksum")
        return SigmaRuleSet(bundle["rules"], bundle["release"])
    except (OSError, ValueError, KeyError, TypeError) as exc:
        return SigmaRuleSet([], error=f"Sigma rules unavailable: {type(exc).__name__}")
