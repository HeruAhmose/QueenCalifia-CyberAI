"""Parsers for Microsoft 365, Google Cloud, Zeek, Suricata and Cisco ASA logs.

Each parser takes one record and returns events, or [] when a readable record has no
use here. Every network and audit record becomes an event, so its addresses, domains
and file hashes are checked against known threat indicators even when no rule applies.
"""
from __future__ import annotations

import ipaddress
import re
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Tuple

from core.tamerian_mesh import SecurityEvent, ThreatCategory as _C, ThreatSeverity as _S
from engines.log_fields import MAX_TEXT, REPEATED, LogRecordError, dict_items, _event, _get, _ip, _number, _text, _time
from engines.network_watch import remote_action

# change -> (rule ID, name, tactic, severity, ATT&CK techniques, description)
CHANGE_RULES: Dict[str, Tuple[str, str, _C, _S, List[str], str]] = {
    "m365_mail_forwarding": ("SIG-CLD-006", "Mailbox Forwarding Turned On", _C.COLLECTION, _S.MEDIUM, ["T1114.003"],
                             "A Microsoft 365 mailbox or mail rule now forwards messages to another address"),
    "m365_mail_hidden": ("SIG-CLD-007", "Inbox Rule Hides Messages", _C.DEFENSE_EVASION, _S.MEDIUM, ["T1564.008"],
                         "A new inbox rule deletes messages or moves them to a rarely opened folder"),
    "m365_mailbox_shared": ("SIG-CLD-008", "Mailbox Opened to Another Account", _C.PERSISTENCE, _S.MEDIUM, ["T1098.002"],
                            "Full access to a mailbox, or reading rights for everyone, was granted"),
    "m365_admin_role": ("SIG-CLD-009", "Microsoft 365 Administrator Role Assigned", _C.PRIVILEGE_ESCALATION, _S.HIGH,
                        ["T1098.003"], "An account was given a role that controls the Microsoft 365 tenant"),
    "m365_app_permission": ("SIG-CLD-010", "Powerful App Permission Granted", _C.PERSISTENCE, _S.MEDIUM,
                            ["T1098.003", "T1528"],
                            "An app was given access to mail, files, or directory control in Microsoft 365"),
    "m365_app_credential": ("SIG-CLD-011", "Credential Added to an App", _C.PERSISTENCE, _S.MEDIUM, ["T1098.001"],
                            "A new password or certificate was added to a Microsoft 365 app or service account"),
    "m365_federation": ("SIG-CLD-012", "Microsoft 365 Domain Federation Changed", _C.DEFENSE_EVASION, _S.HIGH,
                        ["T1484.002"], "Another identity system can now sign users in to this domain"),
    "m365_audit_off": ("SIG-CLD-013", "Microsoft 365 Auditing Turned Off", _C.DEFENSE_EVASION, _S.HIGH, ["T1562.008"],
                       "Audit logging was turned off for the organization or for a mailbox"),
    "m365_mfa_off": ("SIG-CLD-014", "Multi-Factor Sign-in Turned Off", _C.DEFENSE_EVASION, _S.HIGH, ["T1556.006"],
                     "Multi-factor sign-in was turned off for an account"),
    "gcp_logging_off": ("SIG-CLD-015", "Google Cloud Logging Reduced", _C.DEFENSE_EVASION, _S.HIGH, ["T1562.008"],
                        "A log sink, log bucket, audit setting or network flow log was removed or turned off"),
    "gcp_public": ("SIG-CLD-016", "Google Cloud Resource Made Public", _C.EXFILTRATION, _S.HIGH, ["T1537"],
                   "Everyone on the internet, or every Google account, was given access to a resource"),
    "gcp_admin_role": ("SIG-CLD-017", "Google Cloud Administrator Role Granted", _C.PRIVILEGE_ESCALATION, _S.HIGH,
                       ["T1098.003"], "An account was given a role that controls access to the project"),
    "gcp_key_created": ("SIG-CLD-018", "Google Cloud Long-Lived Key Created", _C.PERSISTENCE, _S.MEDIUM, ["T1098.001"],
                        "A key that works outside Google Cloud was created for a service account"),
    "gcp_admin_port": ("SIG-CLD-019", "Google Cloud Admin Port Opened to the Internet", _C.DEFENSE_EVASION, _S.HIGH,
                       ["T1562.007"], "A firewall rule now allows SSH or RDP from any address"),
    "firewall_logging_off": ("SIG-NET-006", "Firewall Logging Reduced", _C.DEFENSE_EVASION, _S.HIGH, ["T1562.001"],
                             "A command turned off firewall logging or limited it to the most severe messages"),
    "firewall_config_copied": ("SIG-NET-007", "Firewall Configuration Copied Out", _C.COLLECTION, _S.HIGH, ["T1602.002"],
                               "The firewall configuration was copied to another system"),
    "firewall_capture": ("SIG-NET-008", "Firewall Packet Capture Started", _C.COLLECTION, _S.MEDIUM, ["T1040"],
                         "A command started recording network traffic on the firewall"),
    "firewall_admin": ("SIG-NET-009", "Firewall Account Created or Raised", _C.PERSISTENCE, _S.MEDIUM, ["T1136.001"],
                       "A local firewall account was created or given full privileges"),
}

_EVERYWHERE = {"0.0.0.0/0", "::/0", "*"}


def _require_object(record: Any) -> Dict[str, Any]:
    if not isinstance(record, dict):
        raise LogRecordError("expected a JSON object")
    return record


def _texts(value: Any) -> List[str]:
    return [_text(item) for item in (value if isinstance(value, list) else [value]) if _text(item)]


def _without_port(value: Any) -> str:
    """Microsoft 365 may append a port: 192.0.2.1:443 or [2001:db8::1]:443."""
    text = _text(value).strip()
    found = re.fullmatch(r"\[([0-9A-Fa-f:.]+)\](?::\d+)?|(\d+\.\d+\.\d+\.\d+):\d+", text)
    return (found[1] or found[2]) if found else text


def _via_proxy(method: Any, path: Any) -> Optional[bool]:
    """Only a request to a web proxy names the whole address."""
    return _text(method).upper() == "CONNECT" or bool(re.match(r"https?://", _text(path), re.I)) or None


# Windows and Linux programs, and scripts that run when opened.
_PROGRAM_TYPES = re.compile(r"application/(?:x-dosexec|x-msdownload|x-msdos-program|vnd\.microsoft\.portable-executable|x-executable"
                            r"|x-sharedlib|x-elf|x-sh|hta)\b|text/x-(?:shellscript|msdos-batch)\b", re.I)
_PROGRAM_PATH = re.compile(r"\.(?:exe|dll|scr|msi|hta|ps1|bat|vbs|elf)$", re.I)


def _self_signed(subject: Any, issuer: Any) -> Optional[bool]:
    return bool(_text(subject) and _text(subject) == _text(issuer)) or None


def _is_program(types: Any, path: Any, status: Any) -> Optional[bool]:
    """True when a web server delivered a program."""
    kinds = ",".join(map(_text, types)) if isinstance(types, list) else _text(types)
    asked = re.split(r"[?#]", _text(path), maxsplit=1)[0]
    return bool(_PROGRAM_TYPES.search(kinds) or (_number(status) == 200 and _PROGRAM_PATH.search(asked))) or None


def _web(host: Any, path: Any, port: Any) -> Dict[str, str]:
    """domain and url facts for one web request, in the form threat indicators use."""
    name, path = _text(host).strip().lower(), _text(path)
    bare = re.sub(r":\d+$", "", name)
    try:
        ipaddress.ip_address(bare.strip("[]"))
        domain = ""
    except ValueError:
        domain = bare.rstrip(".")
    if re.match(r"https?://", path, re.I):
        return {"domain": domain, "url": path}
    shown_port = "" if name != bare or _text(port) in ("", "80") else f":{_text(port)}"
    return {"domain": domain, "url": f"http://{name}{shown_port}{path}" if name else path}


# ─── Microsoft 365 unified audit log ─────────────────────────────────────────

_M365_FAILURES = {"50126", "50034", "50053", "InvalidUserNameOrPassword", "UserAccountNotFound", "IdsLocked"}
_M365_REFUSED = {"false", "failed", "failure"}
_M365_ADMIN = re.compile(
    r"\b(?:Global|Company|Privileged Role|Privileged Authentication|Exchange|SharePoint|Security|User|Application"
    r"|Cloud Application|Authentication|Hybrid Identity|Intune) Administrator\b", re.I)
_M365_POWER = re.compile(
    r"\b(?:Mail\.|MailboxSettings\.|full_access_as_(?:app|user)|EWS\.AccessAsUser|Exchange\.ManageAsApp|Files\.\w+\.All"
    r"|Sites\.(?:FullControl|ReadWrite|Manage)\.All|Directory\.ReadWrite|RoleManagement\.ReadWrite|Application\.ReadWrite"
    r"|AppRoleAssignment\.ReadWrite|User\.ReadWrite\.All)", re.I)
_RARELY_OPENED = re.compile(r"(?:^|[\\/:])(?:RSS (?:Feeds|Subscriptions)|Conversation History|Junk E-?mail|Deleted Items)$", re.I)
_FORWARDS = ("ForwardTo", "RedirectTo", "ForwardAsAttachmentTo", "RedirectMessageTo", "BlindCopyTo", "CopyTo")
_OPEN_TO_ALL = {"default", "anonymous", "everyone"}
_CAN_READ = re.compile(r"Owner|Editor|Author|Reviewer|ReadItems|ReadAny", re.I)


def _m365_change(action: str, record: Dict[str, Any]) -> str:
    given = {_text(p.get("Name")): _text(p.get("Value")).strip() for p in dict_items(record.get("Parameters"))}
    changed = {_text(p.get("Name")): _text(p.get("NewValue")) for p in dict_items(record.get("ModifiedProperties"))}
    # Some actions end in a full stop, and some use a long dash.
    name = re.sub(r"[^a-z0-9]+", " ", action.lower()).strip()

    if action == "Set-Mailbox":
        if given.get("ForwardingSmtpAddress") or given.get("ForwardingAddress"):
            return "m365_mail_forwarding"
        if given.get("AuditEnabled", "").lower() == "false":
            return "m365_audit_off"
    elif action in ("New-InboxRule", "Set-InboxRule", "New-TransportRule", "Set-TransportRule"):
        if any(given.get(key) for key in _FORWARDS):
            return "m365_mail_forwarding"
        if action.endswith("InboxRule") and (given.get("DeleteMessage", "").lower() == "true"
                                             or _RARELY_OPENED.search(given.get("MoveToFolder", ""))):
            return "m365_mail_hidden"
    elif action == "Add-MailboxPermission":
        # Exchange itself grants rights while it sets a mailbox up.
        if "fullaccess" in given.get("AccessRights", "").lower() and not _text(record.get("UserId")).startswith("NT AUTHORITY"):
            return "m365_mailbox_shared"
    elif action in ("Add-MailboxFolderPermission", "Set-MailboxFolderPermission"):
        if given.get("User", "").lower() in _OPEN_TO_ALL and _CAN_READ.search(given.get("AccessRights", "")):
            return "m365_mailbox_shared"
    elif action in ("AddFolderPermissions", "ModifyFolderPermissions"):
        folder = _get(record, "Item", "ParentFolder")
        if (_text(_get(folder, "MemberUpn")).lower() in _OPEN_TO_ALL
                and _CAN_READ.search(_text(_get(folder, "MemberRights")))):
            return "m365_mailbox_shared"
    elif name in ("add member to role", "add eligible member to role"):
        if _M365_ADMIN.search(changed.get("Role.DisplayName", "")):
            return "m365_admin_role"
    elif name == "consent to application":
        if _M365_POWER.search(changed.get("ConsentAction.Permissions", "")):
            return "m365_app_permission"
    elif name in ("add app role assignment to service principal", "add delegated permission grant"):
        if _M365_POWER.search(" ".join(changed.values())):
            return "m365_app_permission"
    elif name in ("add service principal credentials", "update application certificates and secrets management"):
        return "m365_app_credential"
    elif name in ("set domain authentication", "set federation settings on domain", "add federateddomain"):
        return "m365_federation"
    elif name == "disable strong authentication":
        return "m365_mfa_off"
    elif action == "Set-AdminAuditLogConfig" and given.get("UnifiedAuditLogIngestionEnabled", "").lower() == "false":
        return "m365_audit_off"
    elif action == "Set-MailboxAuditBypassAssociation" and given.get("AuditBypassEnabled", "").lower() == "true":
        return "m365_audit_off"
    return ""


def _m365_audit(record: Any, now: datetime) -> List[SecurityEvent]:
    record = _require_object(record)
    action = _text(record.get("Operation"))
    if not action or not _text(record.get("Workload")):
        raise LogRecordError("expected a Microsoft 365 audit record with Operation and Workload")
    when = _time(record.get("CreationTime"), now)
    address = next((a for a in (record.get("ClientIP"), record.get("ClientIPAddress"), record.get("ActorIpAddress"))
                    if _text(a)), "")
    common = {"ip": _without_port(address), "user": _text(record.get("UserId")).lower(), "host": "m365", "service": "m365"}
    refused = _text(record.get("ResultStatus")).lower() in _M365_REFUSED

    if action in ("UserLoggedIn", "UserLoginFailed"):
        errors = {_text(record.get("ErrorNumber")), _text(record.get("LogonError"))} - {""}
        kind = ("auth_success" if action == "UserLoggedIn" else "auth_failure" if errors & _M365_FAILURES
                else "mfa_denied" if "500121" in errors else "")
        # Other codes are prompts on the way to a sign-in, not failures.
        return [_event(when, kind, signin_id=_text(record.get("Id")), **common)] if kind else []

    change = "" if refused else _m365_change(action, record)
    event = _event(when, "cloud_change" if change else "cloud_activity", change=change, action=action, refused=refused or None,
                   target=_text(record.get("ObjectId"))[:512], **common)
    severity = {"high": _S.HIGH, "medium": _S.MEDIUM}.get(_text(record.get("Severity")).lower())
    if action == "AlertTriggered" and severity:
        event.external_detections = [{
            "signature_id": "m365:alert", "name": f"Microsoft 365 alert: {_text(record.get('Name'))[:200]}",
            "category": _C.INITIAL_ACCESS, "severity": severity, "mitre_techniques": [],
            "description": "Microsoft 365 raised this alert"}]
    return [event]


# ─── Google Cloud audit log ──────────────────────────────────────────────────

_GCP_ADMIN = re.compile(
    r"roles/(?:owner|iam\.(?:securityAdmin|organizationRoleAdmin|roleAdmin|serviceAccount(?:Admin|KeyAdmin|TokenCreator))"
    r"|resourcemanager\.(?:organizationAdmin|projectIamAdmin|folderIamAdmin))")
_PUBLIC = {"allUsers", "allAuthenticatedUsers"}


def _gcp_opens_admin_port(rule: Any) -> bool:
    if (not isinstance(rule, dict) or rule.get("disabled") is True or _text(rule.get("direction")).upper() == "EGRESS"
            or not _EVERYWHERE & set(_texts(rule.get("sourceRanges")))):
        return False
    for allowed in dict_items(rule.get("alloweds") or rule.get("allowed")):
        if _text(allowed.get("IPProtocol")).lower() not in ("tcp", "6", "all"):
            continue
        ports = _texts(allowed.get("ports"))
        if not ports:
            return True
        for item in ports:
            low, _, high = item.partition("-")
            if low.isdigit() and (high or low).isdigit() and any(int(low) <= p <= int(high or low) for p in (22, 3389)):
                return True
    return False


def _gcp_change(method: str, payload: Dict[str, Any]) -> str:
    request, delta = payload.get("request"), _get(payload, "serviceData", "policyDelta")
    last = method.rsplit(".", 1)[-1].lower()
    if "logging" in method.lower():
        if last in ("deletesink", "deletebucket", "deletelog"):
            return "gcp_logging_off"
        if last == "updatesink" and _get(request, "sink", "disabled") is True:
            return "gcp_logging_off"
    if re.search(r"compute\.subnetworks\.(?:patch|update)$", method):
        if _get(request, "enableFlowLogs") is False or _get(request, "logConfig", "enable") is False:
            return "gcp_logging_off"
    if last in ("setiampolicy", "setiampermissions"):
        if any(_text(d.get("action")) == "REMOVE" for d in dict_items(_get(delta, "auditConfigDeltas"))):
            return "gcp_logging_off"
        added = [d for d in dict_items(_get(delta, "bindingDeltas")) if _text(d.get("action")) == "ADD"]
        members = {_text(d.get("member")) for d in added}
        if not isinstance(delta, dict):
            # Some services log the whole new policy instead of what changed in it.
            members = {m for b in dict_items(_get(request, "policy", "bindings")) for m in _texts(b.get("members"))}
        if members & _PUBLIC:
            return "gcp_public"
        if any(_GCP_ADMIN.fullmatch(_text(d.get("role"))) for d in added):
            return "gcp_admin_role"
    if last == "insertprojectownershipinvite":
        return "gcp_admin_role"
    # Another service can create the key, so the permission that was used decides.
    used = {_text(a.get("permission")) for a in dict_items(payload.get("authorizationInfo"))}
    if last == "createserviceaccountkey" or used & {"iam.serviceAccountKeys.create", "storage.hmacKeys.create"}:
        return "gcp_key_created"
    if re.search(r"compute\.firewalls\.(?:insert|patch|update)$", method) and _gcp_opens_admin_port(request):
        return "gcp_admin_port"
    return ""


def _gcp_audit(record: Any, now: datetime) -> List[SecurityEvent]:
    # BigQuery and some pipelines change the case of the outer field names.
    outer = {str(k).lower(): v for k, v in _require_object(record).items()}
    payload = outer.get("protopayload")
    if not isinstance(payload, dict) or not _text(payload.get("methodName")):
        raise LogRecordError("expected a Google Cloud audit record with protoPayload.methodName")
    when = _time(outer.get("timestamp") or outer.get("receivetimestamp"), now)
    method, who = _text(payload.get("methodName")), payload.get("authenticationInfo")
    refused = bool(_number(_get(payload, "status", "code"))) or any(
        a.get("granted") is False for a in dict_items(payload.get("authorizationInfo")))
    change = "" if refused else _gcp_change(method, payload)
    caller = _get(payload, "requestMetadata", "callerIp") or _get(payload, "requestMetadata", "callerIP")
    return [_event(when, "cloud_change" if change else "cloud_activity", change=change, action=method, ip=caller,
                   user=(_text(_get(who, "principalEmail")) or _text(_get(who, "principalSubject"))).lower(),
                   host="gcp:" + _text(_get(outer.get("resource"), "labels", "project_id")), service="gcp",
                   target=_text(payload.get("resourceName"))[:512], refused=refused or None)]


# ─── Suricata EVE ────────────────────────────────────────────────────────────

_IDS_TACTICS = (
    (re.compile(r"command and control|trojan|malware|crypto", re.I), _C.COMMAND_AND_CONTROL),
    (re.compile(r"scan|information leak|reconnaissance", re.I), _C.RECONNAISSANCE),
    (re.compile(r"credential|brute|default username", re.I), _C.CREDENTIAL_ACCESS),
    (re.compile(r"denial of service", re.I), _C.IMPACT),
)


def _ids_finding(alert: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """Suricata priority 1 and 2 are findings; 3 and above are informational."""
    severity = {1: _S.HIGH, 2: _S.MEDIUM}.get(alert.get("severity") if type(alert.get("severity")) is int else 0)
    if not severity:
        return None
    kind = _text(alert.get("category"))
    techniques = [t for t in _texts(_get(alert, "metadata", "mitre_technique_id")) if re.fullmatch(r"T\d{4}(?:\.\d{3})?", t)]
    stopped = _text(alert.get("action")) == "blocked"
    return {"signature_id": f"suricata:{_text(alert.get('gid')) or 1}:{_text(alert.get('signature_id'))}",
            "name": _text(alert.get("signature"))[:300] or "Suricata alert", "severity": severity,
            "category": next((tactic for words, tactic in _IDS_TACTICS if words.search(kind)), _C.INITIAL_ACCESS),
            "mitre_techniques": techniques[:10],
            "description": f"Suricata {'blocked' if stopped else 'saw'} this traffic. Its category is \"{kind[:200] or 'none'}\""}


def _suricata(record: Any, now: datetime) -> List[SecurityEvent]:
    record = _require_object(record)
    kind = _text(record.get("event_type"))
    if not kind:
        raise LogRecordError("expected a Suricata EVE record with event_type")
    when = _time(record.get("timestamp"), now)
    if not _text(record.get("src_ip")):
        return []  # Engine statistics and similar records describe no traffic.
    part = record.get(kind) if isinstance(record.get(kind), dict) else {}
    web = record.get("http") if isinstance(record.get("http"), dict) else {}
    facts: Dict[str, Any] = {"app": _text(record.get("app_proto")) or (kind if kind != "flow" else "")}
    if web:
        facts.update(_web(web.get("hostname"), web.get("url"), web.get("http_port") or record.get("dest_port")),
                     method=_text(web.get("http_method")), via_proxy=_via_proxy(web.get("http_method"), web.get("url")), status=_number(web.get("status")),
                     user_agent=_text(web.get("http_user_agent"))[:1024])
    common = {"ip": record.get("src_ip"), "to": record.get("dest_ip"), "from_port": record.get("src_port"),
              "to_port": record.get("dest_port"), "protocol": record.get("proto"), "host": _text(record.get("host")),
              "service": "suricata"}

    if kind == "alert":
        event = _event(when, "ids_alert", **facts, **common, alert=_text(part.get("signature"))[:300],
                       alert_id=_text(part.get("signature_id")), ids_severity=_number(part.get("severity")),
                       blocked=(_text(part.get("action")) == "blocked") or None)
        finding = _ids_finding(part)
        event.external_detections = [finding] if finding else []
        return [event]
    if kind == "dns":
        asked = next(dict_items(part.get("queries")), part)  # Suricata 8 lists the questions.
        answer = _text(part.get("type")) in ("answer", "response")
        name = _text(asked.get("rrname"))
        return [_event(when, "dns_answer" if answer else "dns_query", **{**facts, "app": "dns"}, **common,
                       domain=name.rstrip(".").lower(), query_name=name, query_type=_text(asked.get("rrtype")),
                       answer_code=_text(part.get("rcode")))]
    if kind == "http":
        return [_event(when, "http_request", **facts, **common,
                       program=_is_program(web.get("http_content_type"), web.get("url"), web.get("status")), received_bytes=_number(web.get("length")))]
    if kind == "fileinfo":
        digest = _text(part.get("sha256")).lower()
        return [_event(when, "file_transfer", **facts, **common, file_name=_text(part.get("filename"))[:1024],
                       file_hash=digest if re.fullmatch(r"[0-9a-f]{64}", digest) else None, size=_number(part.get("size")))]
    if kind in ("tls", "quic"):
        return [_event(when, "tls_session", **facts, **common, domain=_text(part.get("sni")).rstrip(".").lower(),
                       self_signed=_self_signed(part.get("subject"), part.get("issuerdn")),
                       tls_version=_text(part.get("version")), ja3=_text(_get(part, "ja3", "hash")))]
    state = _text(part.get("state"))
    # A closed port answers with a single reset packet.
    refused = _get(record, "tcp", "rst") is True and (_number(part.get("pkts_toclient")) or 0) <= 1
    return [_event(when, "network_flow", **facts, **common, sent_bytes=_number(part.get("bytes_toserver")),
                   received_bytes=_number(part.get("bytes_toclient")), state=state,
                   opened=_time(part.get("start") or record.get("timestamp"), now).timestamp() if kind == "flow" else None,
                   lasted=_number(part.get("age")), failed=(state == "new" or refused) or None)]


# ─── Zeek, one JSON record per line ──────────────────────────────────────────

# Older Zeek setups omit _path. These fields belong to one log each.
_ZEEK_FIELDS = (("note", "notice"), ("conn_state", "conn"), ("trans_id", "dns"), ("qtype_name", "dns"), ("trans_depth", "http"),
                ("ssl_history", "ssl"), ("established", "ssl"), ("auth_attempts", "ssh"), ("share_type", "smb_mapping"),
                ("named_pipe", "dce_rpc"))
_ZEEK_FAILED = {"S0", "REJ", "RSTOS0", "RSTRH", "SH", "SHR"}
_ZEEK_NOTICES = {
    "Scan::Port_Scan": (_C.RECONNAISSANCE, _S.MEDIUM, "T1046"),
    "Scan::Address_Scan": (_C.RECONNAISSANCE, _S.MEDIUM, "T1046"),
    "SSH::Password_Guessing": (_C.CREDENTIAL_ACCESS, _S.HIGH, "T1110.001"),
    "SSH::Login_By_Password_Guesser": (_C.INITIAL_ACCESS, _S.HIGH, "T1110"),
    "FTP::Bruteforcing": (_C.CREDENTIAL_ACCESS, _S.HIGH, "T1110.001"),
    "HTTP::SQL_Injection_Attacker": (_C.INITIAL_ACCESS, _S.HIGH, "T1190"),
    "HTTP::SQL_Injection_Victim": (_C.INITIAL_ACCESS, _S.HIGH, "T1190"),
    "Heartbleed::SSL_Heartbeat_Attack": (_C.INITIAL_ACCESS, _S.HIGH, "T1190"),
    "Heartbleed::SSL_Heartbeat_Attack_Success": (_C.CREDENTIAL_ACCESS, _S.CRITICAL, "T1190"),
    "TeamCymruMalwareHashRegistry::Match": (_C.COMMAND_AND_CONTROL, _S.HIGH, "T1105"),
    "Intel::Notice": (_C.COMMAND_AND_CONTROL, _S.HIGH, "T1071"),
}


def _zeek(record: Any, now: datetime) -> List[SecurityEvent]:
    record = _require_object(record)
    if _text(record.get("_path")) and "ts" not in record and not any(str(key).startswith("id") for key in record):
        return []  # Some sensor housekeeping has no time.
    stamp = record.get("ts")
    if _number(stamp) is not None:
        try:
            stamp = datetime.fromtimestamp(float(stamp), timezone.utc).isoformat()
        except (ValueError, OverflowError, OSError):
            raise LogRecordError("missing or unreadable timestamp") from None
    when = _time(stamp, now)
    log = _text(record.get("_path")) or next((name for field, name in _ZEEK_FIELDS if field in record), "")

    def end(key: str) -> Any:
        value = record.get(f"id.{key}", record.get(f"id_{key}"))
        return value if value is not None else _get(record, "id", key)

    source, target = end("orig_h"), end("resp_h")
    if log == "notice":
        source, target = source or record.get("src"), target or record.get("dst")
    if not log or not (_text(source) or _text(target)):
        if "ts" in record and log:
            return []  # Sensor housekeeping, such as loaded scripts.
        raise LogRecordError("expected a Zeek record with _path and connection fields")
    common = {"ip": source, "to": target, "from_port": end("orig_p"), "to_port": end("resp_p"),
              "protocol": record.get("proto"), "service": "zeek"}

    if log == "notice":
        note = _text(record.get("note"))
        event = _event(when, "ids_alert", **common, alert=note, app="notice")
        if note in _ZEEK_NOTICES:
            tactic, severity, technique = _ZEEK_NOTICES[note]
            event.external_detections = [{
                "signature_id": f"zeek:{note}", "name": f"Zeek notice: {note}", "category": tactic, "severity": severity,
                "mitre_techniques": [technique], "description": _text(record.get("msg"))[:500] or "Zeek raised this notice"}]
        return [event]
    if log == "dns":
        name = _text(record.get("query"))
        return [_event(when, "dns_query", **common, app="dns", domain=name.rstrip(".").lower(), query_name=name,
                       query_type=_text(record.get("qtype_name")), answer_code=_text(record.get("rcode_name")))]
    if log == "http":
        return [_event(when, "http_request", **{**common, "protocol": "tcp"}, app="http",
                       **_web(record.get("host"), record.get("uri"), end("resp_p")), method=_text(record.get("method")),
                       program=_is_program(record.get("resp_mime_types"), record.get("uri"), record.get("status_code")),
                       via_proxy=_via_proxy(record.get("method"), record.get("uri")),
                       status=_number(record.get("status_code")), user_agent=_text(record.get("user_agent"))[:1024],
                       sent_bytes=_number(record.get("request_body_len")), received_bytes=_number(record.get("response_body_len")))]
    if log in ("ssl", "quic"):
        over = {"protocol": "tcp", "app": "tls"} if log == "ssl" else {"protocol": "udp", "app": "quic"}
        return [_event(when, "tls_session", **{**common, **over}, tls_version=_text(record.get("version")),
                       domain=_text(record.get("server_name")).rstrip(".").lower(),
                       self_signed="self signed" in _text(record.get("validation_status")).replace("-", " ").lower()
                       or _self_signed(record.get("subject"), record.get("issuer")), ja3=_text(record.get("ja3")))]
    if log == "files":
        digest = _text(record.get("sha256")).lower()
        return [_event(when, "file_transfer", **common, file_name=_text(record.get("filename"))[:1024],
                       file_hash=digest if re.fullmatch(r"[0-9a-f]{64}", digest) else None, size=_number(record.get("total_bytes")))]
    shown = {"dce_rpc": ("endpoint", "operation"), "smb_mapping": ("path",), "smb_files": ("action", "path", "name")}
    detail = " ".join(filter(None, (_text(record.get(k)) for k in shown.get(log, ()))))
    state = _text(record.get("conn_state"))
    # In state OTH, Zeek did not see the connection start, so its time says nothing.
    opened = when.timestamp() if log == "conn" and state != "OTH" else None
    return [_event(when, "network_flow", **common, app=_text(record.get("service")) or (log if log != "conn" else ""),
                   state=state, opened=opened, lasted=_number(record.get("duration")) if opened else None, failed=state in _ZEEK_FAILED or None,
                   local_source=record.get("local_orig") is True or None, local_target=record.get("local_resp") is True or None,
                   remote_action=remote_action(record, log), sent_bytes=_number(record.get("orig_bytes")),
                   received_bytes=_number(record.get("resp_bytes")), detail=detail[:1024])]


# ─── Cisco ASA and FTD syslog ────────────────────────────────────────────────

_ASA = re.compile(r"^(?P<header>.{0,300}?)%(?:ASA|FTD)-(?:\w+-)?(?P<level>\d)-(?P<id>\d{6}):? (?P<body>.*)$", re.S)
_ASA_BODY = 1024
_ASA_ISO = re.compile(r"\d{4}-\d\d-\d\d[T ]\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:?\d\d)?")
_ASA_DATE = re.compile(r"([A-Z][a-z]{2}) +(\d{1,2}) (?:(\d{4}) )?(\d\d:\d\d:\d\d)(?:\.\d+)?(?: ([A-Z]{3,4})\b)?")
# The North American zone names that the email standard (RFC 2822) defines, as hours from UTC.
_ZONES = {"EDT": -4, "EST": -5, "CDT": -5, "CST": -6, "MDT": -6, "MST": -7, "PDT": -7, "PST": -8}
_PARENS = r"(?: ?\([^)]*\))*"
_ASA_TRAFFIC = {
    "106001": re.compile(r"^Inbound (?P<proto>TCP) connection denied from (?P<a>.+?) to (?P<b>.+?) flags "),
    "106006": re.compile(r"^Deny inbound (?P<proto>UDP) from (?P<a>.+?) to (?P<b>.+?) on interface "),
    "106007": re.compile(r"^Deny inbound (?P<proto>UDP) from (?P<a>.+?) to (?P<b>.+?) (?:due to|on interface) "),
    "106015": re.compile(r"^Deny (?P<proto>TCP) \(no connection\) from (?P<a>.+?) to (?P<b>.+?) flags "),
    "106016": re.compile(r"^Deny (?P<proto>IP) spoof from \((?P<a>[^)]+)\) to (?P<b>\S+) on interface "),
    "106023": re.compile(rf"^Deny (?:protocol )?(?P<proto>\S+) src (?P<a>.+?){_PARENS} dst (?P<b>.+?)(?: ?\([^)]*\)| type \d+, code \d+,)* by access-group "),
    "710003": re.compile(r"^(?P<proto>TCP|UDP) access denied by ACL from (?P<a>.+?) to (?P<b>\S+) "),
    "710005": re.compile(r"^(?P<proto>TCP|UDP|SCTP) request discarded from (?P<a>.+?) to (?P<b>\S+) "),
    "106100": re.compile(r"^access-list \S+ (?P<verdict>\S+) (?P<proto>\S+) (?P<a>\S+?\(\d+\))(?:\([^)]*\))* -> (?P<b>\S+?\(\d+\))(?:\([^)]*\))* "),
}
_ASA_BUILT = re.compile(
    r"^(?P<verb>Built|Teardown)(?: (?P<way>inbound|outbound))? (?P<proto>TCP|UDP) connection \d+ for "
    r"(?P<a>.+?/\d+)(?:[ (].*?)? to (?P<b>.+?/\d+)(?:[ (].*?)?(?: duration \S+ bytes (?P<bytes>\d+).*)?$", re.S)
# The user name can come from the remote side, so addresses are read from fixed places.
_ASA_REJECTED = re.compile(r"^AAA user authentication Rejected ?: reason = .*? : user = (?P<user>.*?)(?: ?: user IP = (?P<ip>\S+))?$", re.S)
_ASA_LOGIN = re.compile(r"^Login permitted from (?P<ip>[0-9A-Fa-f.:]+)/(?P<port>\d+) to (?P<to>\S+) for user \"(?P<user>.*)\"$", re.S)
_ASA_VPN = re.compile(r"^Group .+? User <?(?P<user>.*?)>? IP <?(?P<ip>[0-9A-Fa-f.:]+)>? (?:AnyConnect parent|WebVPN) session started", re.S)
_ASA_COMMAND = re.compile(
    r"^User '(?P<user>[^']*)'(?:, running '[^']*' from IP (?P<ip>\S+?),)? executed (?:the |cmd: )?'?(?P<command>.*?)'?(?: command\.?)?$", re.S)
_ASA_ACCOUNT = re.compile(r"Uname: (?P<user>\S+).*?(?:Priv|To): (?P<level>\d+)")
_ASA_CHANGES = (
    ("firewall_logging_off", re.compile(
        r"^(?:no logging\b|clear logging\b|logging (?:asdm|buffered|console|history|mail|monitor|trap) (?:emergencies|alerts|critical|[0-2])\b)", re.I)),
    ("firewall_config_copied", re.compile(
        r"^(?:copy\b(?=.*\b(?:running-config|startup-config)\b).*\b(?:tftp|ftp|scp|smb|https?):|write net\b)", re.I)),
    ("firewall_capture", re.compile(r"^capture \S+ .*\b(?:interface|match|type)\b", re.I)),
)


def _asa_end(text: str) -> Tuple[str, str, str]:
    """(address, host name, port) from ``interface:address/port`` or ``interface/address(port)``."""
    style = re.fullmatch(r"[^/]+/(.+?)\((\d+)\)", text)
    place, port = (style[1], style[2]) if style else text.rpartition("/")[::2] if "/" in text else (text, "")
    # An IPv6 address has colons too, so drop at most two names (context and interface), one at a time.
    for candidate in (place, place.partition(":")[2], place.partition(":")[2].partition(":")[2]):
        if _ip(candidate):
            return candidate, "", port
    return "", (place.partition(":")[2] or place).strip()[:255], port


def _asa_flow(when: datetime, number: str, found: Any, first: str, second: str, **facts: Any) -> List[SecurityEvent]:
    (ip, name, port), (to, to_name, to_port) = _asa_end(found[first]), _asa_end(found[second])
    if not (ip or name) or not (to or to_name):
        raise LogRecordError(f"unreadable message {number}")
    return [_event(when, "network_flow", ip=ip, to=to, from_port=port, to_port=to_port, protocol=found["proto"],
                   source_name=name, dest_name=to_name, **facts)]


def _asa_time(header: str, now: datetime) -> datetime:
    exact = _ASA_ISO.search(header)
    if exact:
        return _time(exact[0], now)
    dates = _ASA_DATE.findall(header)
    if not dates:
        raise LogRecordError("missing or unreadable timestamp")
    # The firewall's own date may carry the year and zone. Without a known zone, assume UTC.
    month, day, year, clock, zone = max(dates, key=lambda found: (bool(found[2]), bool(found[4])))
    try:
        when = datetime.strptime(f"{year or now.year} {month} {day} {clock}", "%Y %b %d %H:%M:%S").replace(
            tzinfo=timezone(timedelta(hours=_ZONES.get(zone, 0))))
        if not year and _later_than(when, now):
            when = when.replace(year=now.year - 1)
    except ValueError:
        raise LogRecordError("missing or unreadable timestamp") from None
    return _time(when.isoformat(), now)


def _later_than(when: datetime, now: datetime) -> bool:
    return (when - now).total_seconds() > 86_400


def _cisco_asa(record: Any, now: datetime) -> List[SecurityEvent]:
    if not isinstance(record, str):
        raise LogRecordError("expected one syslog line as text")
    line = _ASA.match(record[:MAX_TEXT].rstrip("\r\n"))
    if not line:
        raise LogRecordError("not a Cisco ASA or FTD syslog line")
    # The firewall's messages are short. The limit keeps matching fast on hostile text.
    when, number, body = _asa_time(line["header"], now), line["id"], line["body"][:_ASA_BODY]
    repeated = REPEATED.match(body)
    if repeated:
        if REPEATED.match(repeated[2]):
            raise LogRecordError(f"unreadable message {number}")  # Each level would multiply the count.
        once = record[:line.start("body")] + repeated[2]
        return [event for _ in range(min(int(repeated[1]), 100)) for event in _cisco_asa(once, now)]
    names = [w for w in re.split(r"[\s,]+", re.sub(_ASA_ISO, " ", re.sub(_ASA_DATE, " ", line["header"])).strip(" :")) if w.strip(":")]
    common = {"host": re.sub(r"^<\d+>", "", names[-1]).strip(":") if names else "", "service": "cisco_asa", "message_id": number}

    if number in _ASA_TRAFFIC:
        found = _ASA_TRAFFIC[number].match(body + " ")
        if not found:
            raise LogRecordError(f"unreadable message {number}")
        denied = "denied" in (found.groupdict().get("verdict") or "denied")
        # The other messages report stray packets, not someone trying to connect.
        tried = not denied or number in ("106001", "106006", "106023", "106100", "710003")
        return _asa_flow(when, number, found, "a", "b", state="denied" if denied else "allowed",
                         opened=when.timestamp() if tried else None, failed=denied or None, **common)
    if number in ("302013", "302014", "302015", "302016"):
        found = _ASA_BUILT.match(body)
        if not found:
            raise LogRecordError(f"unreadable message {number}")
        # The outside address is written first. For outbound traffic it is the destination.
        first, second = ("b", "a") if found["way"] == "outbound" else ("a", "b")
        built = found["verb"] == "Built"
        return _asa_flow(when, number, found, first, second, state="opened" if built else "closed",
                         opened=when.timestamp() if built else None,
                         total_bytes=float(found["bytes"]) if found["bytes"] else None, **common)

    # One failed sign-in writes several messages. Only one of them is counted.
    if number in ("113005", "113015") and not body.startswith("AAA user authentication"):
        return []  # A refused permission, not a failed sign-in.
    for numbers, pattern, kind in ((("113005", "113015"), _ASA_REJECTED, "auth_failure"), (("605005",), _ASA_LOGIN, "auth_success"),
                                   (("113039", "716001"), _ASA_VPN, "auth_success")):
        if number in numbers:
            found = pattern.match(body)
            if not found:
                raise LogRecordError(f"unreadable message {number}")
            to = _asa_end(found["to"])[0] if number == "605005" else ""
            return [_event(when, kind, ip=found["ip"], from_port=found.groupdict().get("port"), to=to,
                           user=found["user"].lower(), **common)]
    if number in ("111008", "111009", "111010"):
        found = _ASA_COMMAND.match(body)
        if not found:
            raise LogRecordError(f"unreadable message {number}")
        command = found["command"].strip()
        # 111010 and 111008 report the same command. Only 111010 has the address.
        change = next((name for name, words in _ASA_CHANGES if words.search(command)), "") if number == "111010" else ""
        address = found["ip"] if found["ip"] != "0.0.0.0" else None  # The console has no address.
        return [_event(when, "cloud_change" if change else "cloud_activity", change=change, action=command[:1024],
                       ip=address, user=found["user"].lower(), **common)]
    if number in ("502101", "502103"):
        found = _ASA_ACCOUNT.search(body)
        if not found:
            raise LogRecordError(f"unreadable message {number}")
        raised = number == "502101" or int(found["level"]) >= 15
        return [_event(when, "cloud_change" if raised else "cloud_activity", change="firewall_admin" if raised else "",
                       action="create account" if number == "502101" else f"set privilege {found['level'][:3]}",
                       user=found["user"].lower(), **common)]
    return []


SOURCE_PARSERS = {"m365_audit": _m365_audit, "gcp_audit": _gcp_audit, "suricata": _suricata, "zeek": _zeek,
                  "cisco_asa": _cisco_asa}
