"""Write a mesh event in the Open Cybersecurity Schema Framework (OCSF) 1.10.0 format.

Facts are copied only when the log supplied them. Where OCSF requires a value the log
did not give, the value is "unknown" or 0, which OCSF defines as Unknown.
"""
from __future__ import annotations

import re
from typing import Any, Dict, List, Optional, Tuple

from core.tamerian_mesh import SecurityEvent, ThreatSeverity

VERSION = "1.10.0"
_PRODUCTS = {
    "sshd": ("OpenSSH", "OpenBSD"), "windows": ("Windows", "Microsoft"), "aws": ("CloudTrail", "AWS"),
    "entra": ("Entra ID", "Microsoft"), "okta": ("Okta", "Okta"), "m365": ("Microsoft 365", "Microsoft"),
    "gcp": ("Cloud Audit Logs", "Google"), "zeek": ("Zeek", "Zeek"), "suricata": ("Suricata", "OISF"),
    "cisco_asa": ("ASA", "Cisco"),
}
_CLOUDS = {"aws": "AWS", "gcp": "GCP", "m365": "Microsoft 365"}
_SEVERITY = {ThreatSeverity.INFO: 1, ThreatSeverity.LOW: 2, ThreatSeverity.MEDIUM: 3, ThreatSeverity.HIGH: 4,
             ThreatSeverity.CRITICAL: 5}
_METHODS = {"CONNECT": 1, "DELETE": 2, "GET": 3, "HEAD": 4, "OPTIONS": 5, "POST": 6, "PUT": 7, "TRACE": 8, "PATCH": 9}
_FLOW_STATES = {"opened": 1, "allowed": 1, "closed": 2, "SF": 2, "REJ": 5, "denied": 5, "S0": 4, "RSTO": 3, "RSTR": 3}
# The first word of an action that matches decides the API activity.
_API_WORDS = (
    (5, {"list", "search", "query", "enumerate"}),
    (4, {"delete", "remove", "harddelete", "softdelete", "detach", "clear", "no"}),
    (1, {"create", "insert", "add", "new", "attach", "consent", "authorize", "generate"}),
    (3, {"update", "set", "patch", "modify", "disable", "stop", "move", "put", "replace", "write", "logging"}),
    (2, {"get", "read", "access", "accessed", "view", "show", "download", "sign"}),
)


def _clean(value: Any) -> Any:
    """Drop absent facts, so an empty object never looks like evidence."""
    if isinstance(value, dict):
        kept = {k: _clean(v) for k, v in value.items()}
        return {k: v for k, v in kept.items() if v not in (None, "", {}, [])}
    return [_clean(v) for v in value] if isinstance(value, list) else value


def _whole(value: Any) -> Optional[int]:
    return int(value) if isinstance(value, (int, float)) and not isinstance(value, bool) and abs(value) < 2 ** 63 else None


def _api_activity(action: str) -> int:
    words = re.findall(r"[a-z]+", re.sub(r"(?<=[a-z])(?=[A-Z])", " ", action.rsplit(".", 1)[-1] or action).lower())
    for word in words or re.findall(r"[a-z]+", action.lower()):
        for number, known in _API_WORDS:
            if word in known:
                return number
    return 99


def _classify(event: SecurityEvent, raw: Dict[str, Any], src: Dict[str, Any], dst: Dict[str, Any]) -> Tuple[int, int, Dict[str, Any]]:
    """(class, activity, class-specific fields) for one event."""
    kind, user = event.event_type, {"name": str(raw.get("user") or "unknown")}
    device = {"hostname": str(raw.get("host") or "unknown"), "type_id": 0}
    ends = {"src_endpoint": src, "dst_endpoint": dst}
    wire = {"protocol_name": event.protocol, "direction_id": 0} if event.protocol else None
    flow = {**ends, "connection_info": wire, "app_name": raw.get("app"),
            "traffic": {"bytes_out": _whole(raw.get("sent_bytes")), "bytes_in": _whole(raw.get("received_bytes")),
                        "bytes": _whole(raw.get("total_bytes"))}}

    def program(pid: Any, **facts: Any) -> Dict[str, Any]:
        # OCSF wants a process ID. Exported logs sometimes leave it out.
        return {**facts, "pid": pid} if _whole(pid) is not None else {**facts, "uid": "unknown"}

    if kind in ("auth_success", "auth_failure", "mfa_denied"):
        return 3002, 1, {"user": user, "src_endpoint": src, "service": {"name": raw.get("service") or "unknown"},
                         "status_id": 1 if kind == "auth_success" else 2,
                         "status_detail": "Multi-factor prompt denied or failed" if kind == "mfa_denied" else None}
    if kind == "process_start":
        return 1007, 1, {"device": device, "actor": {"user": user, "process": program(raw.get("parent_pid"), name=raw.get("parent_name"))},
                         "process": program(raw.get("pid"), name=raw.get("process_name"), path=raw.get("process_path"),
                                            cmd_line=raw.get("command_line"))}
    if kind == "process_access":
        return 1007, 3, {"device": device, "process": program(raw.get("pid"), name=raw.get("target_name")),
                         "actor": {"process": program(raw.get("parent_pid"), path=raw.get("source_path"))}}
    if kind in ("dns_query", "dns_answer"):
        # Sysmon names the computer that asked but not its address.
        asker = src or {"hostname": device["hostname"]}
        return 4003, 1 if kind == "dns_query" else 2, {
            **ends, "src_endpoint": asker, "connection_info": wire,
            "query": {"hostname": raw.get("query_name") or "unknown", "type": raw.get("query_type")}, "rcode": raw.get("answer_code")}
    method, url = str(raw.get("method") or "unknown").upper(), raw.get("url")
    known = method in _METHODS
    if kind in ("http_request", "file_transfer") and (url or known or raw.get("status") is not None):
        # OCSF lists the methods it accepts. Any other is kept as the activity name.
        return 4002, 0 if method == "UNKNOWN" else _METHODS.get(method, 99), {
            **flow, "activity_name": None if known or method == "UNKNOWN" else method[:64],
            "http_request": {"http_method": method if known else None, "user_agent": raw.get("user_agent"),
                                     "url": {"url_string": url, "hostname": raw.get("domain")} if url else None},
            "http_response": {"code": _whole(raw.get("status"))} if raw.get("status") is not None else None}
    if kind in ("network_flow", "tls_session", "file_transfer", "http_request"):
        tls = {"version": raw.get("tls_version") or "unknown", "sni": raw.get("domain")} if kind == "tls_session" else None
        return 4001, _FLOW_STATES.get(str(raw.get("state")), 6), {**flow, "tls": tls, "status_detail": raw.get("detail")}
    if kind == "ids_alert":
        return 2004, 1, {"finding_info": {"title": raw.get("alert") or "unknown", "uid": raw.get("alert_id") or raw.get("alert") or "unknown"},
                         "evidences": [_clean(ends)] if src or dst else None}
    if kind == "group_member_added":
        return 3006, 3, {"group": {"name": raw.get("group") or "unknown"}, "user": {"name": raw.get("member") or "unknown"},
                         "actor": {"user": user}, "device": device}
    if kind == "service_created":
        return 3004, 1, {"entity": {"name": raw.get("service_name") or "unknown", "type": "Service"}, "device": device,
                         "comment": raw.get("service_path")}
    if kind == "log_cleared":
        return 1008, 1, {"log_name": raw.get("log") or "unknown", "device": device, "actor": {"user": user}}
    if kind in ("cloud_change", "cloud_activity"):
        action = str(raw.get("action") or "unknown")
        target = raw.get("target")
        return 6003, _api_activity(action), {
            "api": {"operation": action, "service": {"name": raw.get("service") or "unknown"}}, "actor": {"user": user},
            "src_endpoint": src or {"name": "unknown"}, "resources": [{"name": target}] if target else None,
            "status_id": 2 if raw.get("refused") else 1}
    return 0, 0, {}


def to_ocsf(event: SecurityEvent) -> Dict[str, Any]:
    raw = event.raw_data
    src = _clean({"ip": event.source_ip, "hostname": raw.get("source_name"), "port": event.source_port})
    dst = _clean({"ip": event.dest_ip, "hostname": raw.get("dest_name"), "port": event.dest_port})
    # A port alone names no computer, so OCSF does not accept it.
    src, dst = (end if "ip" in end or "hostname" in end else {} for end in (src, dst))
    number, activity, fields = _classify(event, raw, src, dst)
    service = raw.get("service") or ("windows" if event.event_type in (
        "process_start", "process_access", "dns_query", "group_member_added", "service_created", "log_cleared") else "")
    name, vendor = _PRODUCTS.get(service, ("unknown", "unknown"))
    observables: List[Dict[str, Any]] = []
    if raw.get("file_hash"):
        observables.append({"name": "file.hashes", "type_id": 8, "value": raw["file_hash"]})
    record = {
        "class_uid": number, "category_uid": number // 1000, "activity_id": activity, "type_uid": number * 100 + activity,
        "time": int(event.timestamp.timestamp() * 1000), "severity_id": _SEVERITY.get(event.severity, 0), **_clean(fields),
        "metadata": {"version": VERSION, "uid": event.event_id, "product": {"name": name, "vendor_name": vendor}},
        "observables": observables,
    }
    if service in _CLOUDS:
        record["cloud"] = {"provider": _CLOUDS[service]}
        record["metadata"]["profiles"] = ["cloud"]
    return _clean(record)
