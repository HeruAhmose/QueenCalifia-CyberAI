"""A small OCSF 1.10.0 checker. Its requirements are an extract of the official schema."""
from __future__ import annotations

import json
from pathlib import Path

SCHEMA = json.loads((Path(__file__).parent / "fixtures" / "log_sources" / "ocsf-1.10.0-extract.json").read_text(encoding="utf-8"))
_KINDS = {"integer_t": int, "long_t": int, "timestamp_t": int, "port_t": int, "float_t": (int, float), "boolean_t": bool}


def _errors(value, spec, where, profiles):
    found = []
    attributes = spec["attrs"]
    for name, rule in attributes.items():
        if rule["req"] == "required" and name not in value and (not rule["profile"] or rule["profile"] in profiles):
            found.append(f"{where}: missing {name}")
    choice = (spec["constraints"] or {}).get("at_least_one")
    if choice and not set(choice) & set(value):
        found.append(f"{where}: needs one of {choice}")
    for name, item in value.items():
        rule = attributes.get(name)
        if rule is None:
            found.append(f"{where}: {name} is not an OCSF field")
            continue
        if rule["profile"] and rule["profile"] not in profiles:
            found.append(f"{where}: {name} needs the {rule['profile']} profile")
        if rule["arr"] != isinstance(item, list):
            found.append(f"{where}: {name} list mismatch")
            continue
        for one in item if rule["arr"] else [item]:
            nested = SCHEMA["objects"].get(rule["type"])
            if nested:
                found += _errors(one, nested, f"{where}.{name}", profiles) if isinstance(one, dict) else [f"{where}: {name} is not an object"]
            elif rule["type"] in _KINDS:
                if not isinstance(one, _KINDS[rule["type"]]) or (isinstance(one, bool) and rule["type"] != "boolean_t"):
                    found.append(f"{where}: {name} is not {rule['type']}")
            elif isinstance(one, (dict, list)):
                found.append(f"{where}: {name} is an unexpected object {rule['type']}")
            elif not isinstance(one, str):
                found.append(f"{where}: {name} is not text")
            if rule["enum"] and str(one) not in rule["enum"]:
                found.append(f"{where}: {name}={one} is not allowed")
    return found


def ocsf_errors(record):
    spec = SCHEMA["classes"].get(str(record.get("class_uid")))
    if not spec:
        return [f"unknown class {record.get('class_uid')}"]
    found = _errors(record, spec, spec["name"], set(record.get("metadata", {}).get("profiles", [])))
    if record["category_uid"] != spec["category"] or record["type_uid"] != record["class_uid"] * 100 + record["activity_id"]:
        found.append("class, category and type numbers disagree")
    return found
