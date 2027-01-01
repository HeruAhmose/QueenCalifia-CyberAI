"""Build a minimal event from a Sigma rule's own logic, to prove the rule can fire.

This shows the rule is reachable through QC's intake. It says nothing about how well the
rule finds real attacks; the recorded attacks in fixtures/sigma do that.
"""
from __future__ import annotations

import ipaddress
import itertools
import re
from re import _constants as C, _parser as P

from engines.sigma_rules import WINDOWS_CATEGORIES, WINDOWS_SERVICES, _base64_offsets, _condition, _tokens


def _from_regex(pattern: str, pick: int) -> str:
    def char(items):
        if items and items[0][0] is C.NEGATE:
            banned = re.compile("[" + "".join(re.escape(chr(v)) if k is C.LITERAL else "" for k, v in items[1:]) + "]" if any(k is C.LITERAL for k, _ in items[1:]) else r"\s")
            return next(c for c in "aA0_ -" if not banned.match(c))
        kind, value = items[0]
        return {C.LITERAL: lambda: chr(value), C.RANGE: lambda: chr(value[0]),
                C.CATEGORY: lambda: {C.CATEGORY_DIGIT: "1", C.CATEGORY_SPACE: " ", C.CATEGORY_NOT_SPACE: "a",
                                     C.CATEGORY_NOT_DIGIT: "a"}.get(value, "a")}[kind]()

    def walk(tree):
        out = ""
        for op, arg in tree:
            if op is C.LITERAL:
                out += chr(arg)
            elif op in (C.ANY, C.NOT_LITERAL):
                out += "a"
            elif op is C.IN:
                out += char(arg)
            elif op in (C.MAX_REPEAT, C.MIN_REPEAT):
                out += "".join(walk(arg[2]) for _ in range(arg[0]))
            elif op is C.SUBPATTERN:
                out += walk(arg[3])
            elif op is C.BRANCH:
                out += walk(arg[1][pick % len(arg[1])])
        return out
    return walk(P.parse(pattern))


def _plain(value) -> str:
    """The string with each wildcard replaced by one ordinary character."""
    return "".join(p if isinstance(p, str) else "a" for p in _tokens(str(value)))


def _collect(definition, pick, parts):
    if isinstance(definition, str) or (isinstance(definition, list) and not isinstance(definition[0], dict)):
        words = [definition] if isinstance(definition, str) else definition
        parts.setdefault("Data", []).append(("contains", _plain(words[pick % len(words)])))
        return
    if isinstance(definition, list):
        return _collect(definition[pick % len(definition)], pick // len(definition), parts)
    for key, expected in definition.items():
        name, *mods = key.split("|")
        values = expected if isinstance(expected, list) else [expected]
        for value in values if "all" in mods else [values[pick % len(values)]]:
            slot = parts.setdefault(name or "Data", [])
            if value is None:
                continue
            if "re" in mods:
                slot.append(("contains", _from_regex(str(value), pick)))
            elif "cidr" in mods:
                slot.append(("", str(next(ipaddress.ip_network(value, strict=False).hosts()))))
            elif "base64offset" in mods:
                slot.append(("contains", _base64_offsets(str(value))[0]))
            else:
                mode = next((m for m in mods if m in ("contains", "startswith", "endswith")), "")
                slot.append((mode if name else "contains", _plain(str(value).lower() if isinstance(value, bool) else value)))


# Ordinary context a real event would also carry. Some rules exempt events without it.
_CONTEXTS = ({}, {"Image": r"C:\qc\sample.exe", "CommandLine": "sample", "Details": "sample"}, {"Image": "sample"})


def _fields(parts, padding):
    for name, wanted in parts.items():
        exact = [v for m, v in wanted if m == ""]
        if exact:
            yield name, exact[0]
        elif wanted:
            starts = [v for m, v in wanted if m == "startswith"]
            yield name, "".join((starts or [padding]) + [v for m, v in wanted if m == "contains"]
                                + [v for m, v in wanted if m == "endswith"])


def samples(rule):
    """Candidate raw records for the rule, in the format its log source uses."""
    detection = {k: v for k, v in rule["detection"].items() if k != "condition"}
    truth = _condition(rule["detection"]["condition"], {n: (lambda chosen, n=n: n in chosen) for n in detection})
    source = rule["logsource"]
    for size in range(0, min(len(detection), 7) + 1):
        for chosen in itertools.combinations(detection, size):
            if not truth(set(chosen)):
                continue
            for pick, context, padding in itertools.product(range(12), _CONTEXTS, ("", "x")):
                parts = {}
                for name in chosen:
                    _collect(detection[name], pick, parts)
                fields = {**(context if source["product"] == "windows" else {}), **dict(_fields(parts, padding))}
                if source["product"] != "windows":
                    nested = {"eventTime": "2026-01-01T00:00:00Z", "published": "2026-01-01T00:00:00Z",
                              "eventName": "x", "eventType": "x"}
                    for name, value in fields.items():
                        *path, last = name.split(".")
                        node = nested
                        for step in path:
                            node = node.setdefault(step, {})
                        node[last] = value
                    yield ("cloudtrail" if source["product"] == "aws" else "okta"), nested
                    continue
                if "category" in source:
                    channels, ids = WINDOWS_CATEGORIES[source["category"]]
                else:
                    channels, ids = WINDOWS_SERVICES[source["service"]], [1]
                yield "windows", {"EventID": fields.pop("EventID", min(ids)), "Channel": fields.pop("Channel", channels[0]),
                                  "Provider": fields.pop("Provider_Name", ""), "Computer": fields.pop("Computer", "PC1"),
                                  "TimeCreated": "2026-01-01T00:00:00Z", "EventData": fields}
