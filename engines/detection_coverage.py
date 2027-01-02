"""Which ATT&CK techniques Queen Califia's active rules can detect, and which of their logs are arriving.

This counts rules. It does not simulate attacks, and it gives no percentage or score: a rule
catches the ways of using a technique that it was written for, not every way. Techniques come
from the rules' own ATT&CK labels.
"""
from __future__ import annotations

import time
from typing import Any, Dict, Iterable, List, Optional, Tuple

from engines.sigma_rules import LICENSE_URL, SigmaRuleSet, load_rules

RECENT_SECONDS = 24 * 3600
TACTICS = (
    ("reconnaissance", "Reconnaissance"), ("resource-development", "Resource development"), ("initial-access", "Initial access"),
    ("execution", "Execution"), ("persistence", "Persistence"), ("privilege-escalation", "Privilege escalation"),
    ("defense-evasion", "Defense evasion"), ("credential-access", "Credential access"), ("discovery", "Discovery"),
    ("lateral-movement", "Lateral movement"), ("collection", "Collection"), ("command-and-control", "Command and control"),
    ("exfiltration", "Exfiltration"), ("impact", "Impact"),
)
# ATT&CK's 2026 release split Defense Evasion into these two tactics.
_MERGED = {"stealth": "defense-evasion", "defense-impairment": "defense-evasion"}
_FORMAT_NAMES = {"cloudtrail": "AWS CloudTrail", "m365_audit": "Microsoft 365 audit", "gcp_audit": "Google Cloud audit",
                 "cisco_asa": "Cisco ASA firewall"}
# What each built-in rule reads: a log format, or a kind of event that several formats can supply.
_BY_FORMAT = {"cloudtrail": ("SIG-CLD-", range(1, 6)), "m365_audit": ("SIG-CLD-", range(6, 15)),
              "gcp_audit": ("SIG-CLD-", range(15, 20)), "cisco_asa": ("SIG-NET-", range(6, 10))}
_BY_EVENT = {
    "connection_attempt": ("SIG-NET-001",), "dns_query": ("SIG-NET-002", "SIG-NET-003", "SIG-NET-011"),
    "http_request": ("SIG-NET-004",), "data_transfer": ("SIG-NET-005",),
    "process_start": ("SIG-END-001", "SIG-END-003", "SIG-END-006", "SIG-END-007"), "file_modification": ("SIG-END-002",),
    "service_created": ("SIG-END-004", "SIG-END-009"), "log_cleared": ("SIG-END-005",), "process_access": ("SIG-END-008",),
    "auth_failure": ("SIG-IDN-001", "SIG-IDN-004"), "auth_success": ("SIG-IDN-002", "SIG-IDN-005", "SIG-IDN-008"),
    "privilege_change": ("SIG-IDN-003",), "mfa_denied": ("SIG-IDN-006",), "group_member_added": ("SIG-IDN-007",),
    "data_access": ("SIG-DAT-001",), "network_flow": ("SIG-NET-010", "SIG-NET-012", "SIG-NET-013", "SIG-NET-014",
                                                      "SIG-NET-015", "SIG-NET-016", "SIG-NET-017"),
    "http_request or tls_session": ("SIG-NET-018", "SIG-NET-019", "SIG-NET-020"),
}
BUILT_IN_SOURCES: Dict[str, Tuple[str, str]] = {
    **{f"{prefix}{n:03}": ("format", name) for name, (prefix, numbers) in _BY_FORMAT.items() for n in numbers},
    **{rule_id: ("event", kind) for kind, ids in _BY_EVENT.items() for rule_id in ids},
}
# No log format turns into these yet; only programs that send finished events to her can supply them.
DIRECT_ONLY = {"connection_attempt", "data_transfer", "file_modification", "privilege_change", "data_access"}


def _source_name(key: Tuple[str, str]) -> str:
    kind, name = key
    if kind == "format":
        return _FORMAT_NAMES[name]
    if kind == "event":
        return f"{name.replace('_', ' ')} events" + (" (sent directly)" if name in DIRECT_ONLY else "")
    if kind == "windows:category":
        return f"Windows {name.replace('_', ' ')}"
    if kind == "windows:service":
        return f"Windows {name} log"
    return {"aws": "AWS CloudTrail", "okta": "Okta"}.get(kind, f"{kind} {name}")


def _rules(signatures: Dict[str, Dict[str, Any]], sigma: SigmaRuleSet) -> Iterable[Dict[str, Any]]:
    for rule_id, rule in signatures.items():
        source = BUILT_IN_SOURCES.get(rule_id)
        yield {"id": rule_id, "title": rule["name"], "level": rule["severity"].name.lower(), "built_in": True,
               "tactics": [rule["category"].value.replace("_", "-")], "techniques": list(rule["mitre"]), "key": source,
               "source": _source_name(source) if source else "not recorded"}
    for key, rules in sigma.by_source().items():
        for rule in rules:
            yield {"id": rule.rule_id, "title": rule.title, "level": rule.level, "built_in": False, "author": rule.author,
                   "url": rule.url, "license": LICENSE_URL, "tactics": list(rule.tactics),
                   "techniques": list(rule.techniques), "key": key, "source": _source_name(key)}


def _last_seen(key: Optional[Tuple[str, str]], seen: Dict[str, float]) -> Optional[float]:
    if key is None:
        return None
    kind, name = key
    times = [seen[f"{kind}|{part}"] for part in name.split(" or ") if f"{kind}|{part}" in seen]
    return max(times) if times else None


def _is_live(rule: Dict[str, Any], seen: Dict[str, float], now: float) -> bool:
    last = _last_seen(rule["key"], seen)
    return last is not None and now - last <= RECENT_SECONDS


def coverage(signatures: Dict[str, Dict[str, Any]], seen: Dict[str, float], now: Optional[float] = None,
             sigma: Optional[SigmaRuleSet] = None) -> Dict[str, Any]:
    """Rules and techniques by tactic. ``seen`` maps "kind|name" to when that log last arrived."""
    now = time.time() if now is None else now
    sigma = load_rules() if sigma is None else sigma
    rules = list(_rules(signatures, sigma))
    table: Dict[str, Dict[str, Dict[str, int]]] = {name: {} for name, _ in TACTICS}
    counts = {name: [0, 0] for name, _ in TACTICS}
    sources: Dict[str, Dict[str, Any]] = {}
    for rule in rules:
        live = _is_live(rule, seen, now)
        last = _last_seen(rule["key"], seen)
        source = sources.setdefault(rule["source"], {"name": rule["source"], "rules": 0, "arriving": False, "last_received": None})
        source["rules"] += 1
        source["arriving"] = source["arriving"] or live
        if last is not None:
            source["last_received"] = max(source["last_received"] or 0, int(last))
        for tactic in {_MERGED.get(t, t) for t in rule["tactics"]} & table.keys():
            counts[tactic][0] += 1
            counts[tactic][1] += live
            for technique in rule["techniques"]:
                cell = table[tactic].setdefault(technique, {"rules": 0, "arriving": 0})
                cell["rules"] += 1
                cell["arriving"] += live
    techniques = {t for rule in rules for t in rule["techniques"]}
    ready = {t for rule in rules if _is_live(rule, seen, now) for t in rule["techniques"]}
    return {
        "rules": len(rules), "sigma_rules": sigma.count, "built_in_rules": len(signatures), "sigma_release": sigma.release,
        "sigma_error": sigma.error or None, "techniques": len(techniques), "techniques_with_logs": len(ready),
        "tactics": [{"id": name, "name": label, "rules": counts[name][0], "rules_with_logs": counts[name][1],
                     "techniques": [{"id": t, **table[name][t]} for t in sorted(table[name])]} for name, label in TACTICS],
        "sources": sorted(sources.values(), key=lambda s: (-s["arriving"], -s["rules"], s["name"])),
        "basis": "Counts active rules by the ATT&CK labels they carry. Not a score, not a simulated attack, and not "
                 "proof that every form of a technique is caught. Logs count as arriving if received in the last 24 hours "
                 "and since she last started.",
    }


def technique_rules(technique: str, signatures: Dict[str, Dict[str, Any]], seen: Dict[str, float],
                    now: Optional[float] = None, sigma: Optional[SigmaRuleSet] = None) -> List[Dict[str, Any]]:
    now = time.time() if now is None else now
    found = [r for r in _rules(signatures, load_rules() if sigma is None else sigma) if technique in r["techniques"]]
    return [{**{k: v for k, v in r.items() if k not in ("key", "techniques", "tactics")}, "logs_arriving": _is_live(r, seen, now)}
            for r in sorted(found, key=lambda r: (not r["built_in"], r["title"]))]
