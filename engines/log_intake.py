"""Turn raw security logs into mesh events and the facts its rules test.

Supported record formats: ``linux_auth`` (sshd lines), ``windows`` (Security, System
and Sysmon events as JSON), ``cloudtrail``, ``entra_signin``, ``okta``, and those in
``engines/log_sources.py``. ``engines/ocsf.py`` writes any event in the OCSF format.

Limits that callers should know:

* Counting windows use the time in the log, not arrival time. They live in memory.
  ``engines/shared_intake.py`` lets the workers of one server count together. Separate
  servers still count apart.
* Records are sent to QC by a shipper or an operator. QC does not collect them.
* A record is ignored when neither the parsers below nor any bundled Sigma rule covers
  it, and rejected when it cannot be read. Both are counted. Nothing is dropped silently.
* Sigma matches are reported but do not build attack chains. With this many rules, two
  unrelated matches on one host would too easily look like a campaign.
"""
from __future__ import annotations

import math
import re
import threading
import time
from collections import OrderedDict, deque
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Dict, List, Optional, Tuple

from core.tamerian_mesh import SecurityEvent, ThreatCategory, ThreatSeverity
from engines.log_fields import (
    MAX_TEXT, REPEATED, LogRecordError, dict_items, _basename, _event, _get, _number, _text, _time,
)
from engines.log_sources import CHANGE_RULES, SOURCE_PARSERS
from engines.expected_activity import ExpectedActivity
from engines.network_watch import (
    BEACON, FOLLOW_UP, HOST_SWEEP, PORT_SCAN, PROGRAM, SPREAD, TUNNEL, UNPROVEN, NetworkWatch,
)
from engines.ocsf import to_ocsf
from engines.sigma_rules import LICENSE_URL, SigmaRule, SigmaRuleSet, load_rules

MAX_RECORDS = 1000
MAX_REPORTED = 200
_MAX_TRACKED_KEYS = 10_000
_TEN_MINUTES = timedelta(minutes=10)


# ─── Parsers: each returns events, or [] for a readable record with no use here ─

_SYSLOG = re.compile(
    r"^(?P<when>\d{4}-\d\d-\d\dT\S+|[A-Z][a-z]{2} [ \d]\d \d\d:\d\d:\d\d) (?P<host>\S+) "
    r"(?P<app>[\w./-]+?)(?:\[\d+\])?: (?P<body>.*)$"
)
# The user name is chosen by the remote side, so the address is read from the end.
_SSH_FAILED = re.compile(r"^Failed \S+ for (?:invalid user )?(?P<user>.*) from (?P<ip>\S+) port \d+(?: ssh2)?$")
_SSH_ACCEPTED = re.compile(r"^Accepted \S+ for (?P<user>.*) from (?P<ip>\S+) port \d+(?: ssh2)?(?:: .*)?$")


def _linux_auth(record: Any, now: datetime) -> List[SecurityEvent]:
    if not isinstance(record, str):
        raise LogRecordError("expected one syslog line as text")
    line = _SYSLOG.match(record[:MAX_TEXT].rstrip("\r\n"))
    if not line:
        raise LogRecordError("not a syslog line")
    stamp = line["when"]
    if not stamp[0].isdigit():
        # Traditional syslog has no year or zone. Assume UTC and the latest past year.
        try:
            parsed = datetime.strptime(f"{now.year} {stamp}", "%Y %b %d %H:%M:%S").replace(tzinfo=timezone.utc)
            if parsed > now + timedelta(days=1):
                parsed = parsed.replace(year=now.year - 1)
        except ValueError:
            raise LogRecordError("missing or unreadable timestamp") from None
        when = parsed
    else:
        when = _time(stamp, now)
    if not re.fullmatch(r"sshd(?:-session)?", _basename(line["app"])):
        return []
    body, count = line["body"], 1
    repeated = REPEATED.match(body)
    if repeated:
        count, body = min(int(repeated[1]), 100), repeated[2]
    for pattern, kind in ((_SSH_FAILED, "auth_failure"), (_SSH_ACCEPTED, "auth_success")):
        found = pattern.match(body)
        if found:
            return [_event(when, kind, ip=found["ip"], user=found["user"], host=line["host"], service="sshd")
                    for _ in range(count)]
    return []


# Built-in Administrators, and the Domain, Schema and Enterprise Admins groups.
_ADMIN_GROUP_SID = re.compile(r"^S-1-5-(?:32-544|21-\d+-\d+-\d+-(?:512|518|519))$")
_DOCUMENT_APPS = {"winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "onenote.exe", "msaccess.exe"}


def _flatten_event_xml(event: Dict[str, Any]) -> Dict[str, Any]:
    """Reduce the JSON form of Windows event XML (as exported by evtx tools)."""
    system = event.get("System") if isinstance(event.get("System"), dict) else {}
    event_id = system.get("EventID")
    data: Dict[str, Any] = {}
    for part in (event.get("EventData"), event.get("UserData")):
        for key, value in (part.items() if isinstance(part, dict) else ()):
            if key == "Data" and isinstance(value, dict):
                data["Data"] = value.get("#text")
            elif isinstance(value, dict) and part is event.get("UserData"):
                data.update({k: v for k, v in value.items() if k != "#attributes"})
            elif key != "#attributes":
                data[key] = value
    return {
        "EventID": event_id.get("#text") if isinstance(event_id, dict) else event_id,
        "Channel": system.get("Channel"), "Computer": system.get("Computer"),
        "Provider": _get(system, "Provider", "#attributes", "Name"),
        "TimeCreated": _get(system, "TimeCreated", "#attributes", "SystemTime"), "EventData": data,
    }


def _read_windows(record: Any, now: datetime) -> Tuple[str, int, datetime, str, str, Dict[str, Any]]:
    """(channel, event ID, time, host, provider, event data) from any accepted shape."""
    if not isinstance(record, dict):
        raise LogRecordError("expected a JSON object")
    log = record
    if isinstance(record.get("winlog"), dict):
        log = record["winlog"]
    elif isinstance(record.get("Event"), dict):
        log = _flatten_event_xml(record["Event"])
    data = log.get("event_data") if isinstance(log.get("event_data"), dict) else log.get("EventData")
    if not isinstance(data, dict):
        data = log  # NXLog and others write every field at the top level.
    try:
        event_id = int(_text(log.get("event_id") or log.get("EventID")))
    except ValueError:
        raise LogRecordError("missing event ID") from None
    channel = _text(log.get("channel") or log.get("Channel"))
    if not channel:
        # The same number means different things in different logs.
        raise LogRecordError("missing channel")
    when = _time(record.get("@timestamp") or log.get("TimeCreated") or log.get("EventTime"), now)
    return (channel, event_id, when, _text(log.get("computer_name") or log.get("Computer") or log.get("Hostname")),
            _text(log.get("provider_name") or log.get("Provider") or log.get("SourceName")), data)


def _windows(record: Any, now: datetime) -> List[SecurityEvent]:
    channel, event_id, when, host, _provider, data = _read_windows(record, now)
    channel = channel.lower()
    user = _text(data.get("TargetUserName"))

    def number(key: str) -> Optional[int]:
        text = _text(data.get(key)).strip()
        try:
            return int(text, 16 if text.lower().startswith("0x") else 10)
        except ValueError:
            return None

    def process(image: str, parent: str, **extra: Any) -> List[SecurityEvent]:
        return [_event(when, "process_start", host=host, process_name=_basename(image), process_path=image,
                       command_line=_text(data.get("CommandLine")), parent_name=_basename(parent),
                       parent_suspicious=_basename(parent) in _DOCUMENT_APPS, **extra)]

    if "sysmon" in channel:
        if event_id == 1:
            sha256 = re.search(r"SHA256=([0-9A-Fa-f]{64})", _text(data.get("Hashes")))
            return process(_text(data.get("Image")), _text(data.get("ParentImage")), user=_text(data.get("User")),
                           pid=number("ProcessId"), parent_pid=number("ParentProcessId"),
                           file_hash=sha256[1].lower() if sha256 else None)
        if event_id == 10:
            try:
                access = int(_text(data.get("GrantedAccess")), 16)
            except ValueError:
                raise LogRecordError("unreadable GrantedAccess") from None
            return [_event(when, "process_access", host=host, source_path=_text(data.get("SourceImage")),
                           target_name=_basename(_text(data.get("TargetImage"))), granted_access=access,
                           pid=number("TargetProcessId"), parent_pid=number("SourceProcessId"))]
        if event_id == 22:
            return [_event(when, "dns_query", host=host, domain=_text(data.get("QueryName")).rstrip(".").lower(),
                           query_name=_text(data.get("QueryName")), process_path=_text(data.get("Image")))]
        return []
    if channel == "security":
        if event_id in (4624, 4625):
            # Service, batch and machine-account logons are routine background activity.
            if user.endswith("$") or (event_id == 4624 and _text(data.get("LogonType")) not in {"2", "3", "7", "8", "10", "11"}):
                return []
            return [_event(when, "auth_success" if event_id == 4624 else "auth_failure", ip=data.get("IpAddress"),
                           user=user.lower(), host=host, service="windows")]
        if event_id == 4688:
            return process(_text(data.get("NewProcessName")), _text(data.get("ParentProcessName")),
                           user=_text(data.get("SubjectUserName")), pid=number("NewProcessId"), parent_pid=number("ProcessId"))
        if event_id in (4728, 4732, 4756):
            return [_event(when, "group_member_added", host=host, group=user,
                           privileged_group=bool(_ADMIN_GROUP_SID.match(_text(data.get("TargetSid")))),
                           member=_text(data.get("MemberName")) or _text(data.get("MemberSid")),
                           user=_text(data.get("SubjectUserName")))]
        if event_id == 1102:
            return [_event(when, "log_cleared", host=host, log="Security", user=_text(data.get("SubjectUserName")))]
        if event_id == 4697:
            return [_event(when, "service_created", host=host, service_name=_text(data.get("ServiceName")),
                           service_path=_text(data.get("ServiceFileName")))]
        return []
    if channel == "system":
        if event_id == 7045:
            return [_event(when, "service_created", host=host, service_name=_text(data.get("ServiceName")),
                           service_path=_text(data.get("ImagePath")))]
        if event_id == 104:
            return [_event(when, "log_cleared", host=host, log=_text(data.get("Channel")) or "unspecified")]
    return []


def _opens_admin_port(parameters: Any) -> bool:
    items = _get(parameters, "ipPermissions", "items")
    for rule in items if isinstance(items, list) else []:
        sources = [r.get(key) for ranges, key in (("ipRanges", "cidrIp"), ("ipv6Ranges", "cidrIpv6"))
                   for r in dict_items(_get(rule, ranges, "items"))]
        if not {"0.0.0.0/0", "::/0"} & {s for s in sources if isinstance(s, str)}:
            continue
        if _text(_get(rule, "ipProtocol")) == "-1":
            return True
        low, high = _number(_get(rule, "fromPort")), _number(_get(rule, "toPort"))
        if low is not None and high is not None and any(low <= port <= high for port in (22, 3389)):
            return True
    return False


def _cloudtrail(record: Any, now: datetime) -> List[SecurityEvent]:
    if not isinstance(record, dict) or not _text(record.get("eventName")):
        raise LogRecordError("expected a CloudTrail record with eventName")
    when = _time(record.get("eventTime"), now)
    name, identity = _text(record.get("eventName")), record.get("userIdentity")
    user = _text(_get(identity, "arn")) or _text(_get(identity, "userName")) or _text(_get(identity, "type"))
    common = {"ip": record.get("sourceIPAddress"), "user": user, "host": "aws:" + _text(record.get("recipientAccountId")),
              "service": "aws"}
    if name == "ConsoleLogin":
        result = _text(_get(record, "responseElements", "ConsoleLogin"))
        if result not in ("Success", "Failure"):
            raise LogRecordError("ConsoleLogin without a result")
        kind = _text(_get(identity, "type"))
        # Federated sign-ins report "No" here even when the identity provider used MFA.
        no_mfa = kind in ("IAMUser", "Root") and _get(record, "additionalEventData", "MFAUsed") == "No"
        return [_event(when, "auth_success" if result == "Success" else "auth_failure",
                       aws_root=kind == "Root", without_mfa=no_mfa, **common)]
    if record.get("errorCode"):
        return []  # The call was refused, so nothing changed.
    parameters = record.get("requestParameters")
    policy = _text(_get(parameters, "policyArn"))
    change = (
        "logging_disabled" if name in ("StopLogging", "DeleteTrail") else
        "admin_policy_attached" if name in ("AttachUserPolicy", "AttachRolePolicy", "AttachGroupPolicy")
        and re.fullmatch(r"arn:aws[\w-]*:iam::aws:policy/AdministratorAccess", policy) else
        "admin_port_opened" if name == "AuthorizeSecurityGroupIngress" and _opens_admin_port(parameters) else ""
    )
    return [_event(when, "cloud_change", change=change, action=name, **common)] if change else []


# Wrong password, unknown user, or lockout. Other codes are often prompts, not failures.
_ENTRA_FAILURES = {50126, 50034, 50053}


def _entra_signin(record: Any, now: datetime) -> List[SecurityEvent]:
    if isinstance(record, dict) and isinstance(record.get("properties"), dict) and "category" in record:
        # Azure Monitor wraps each record. Background and app sign-ins are no person's
        # sign-in, so their places and counts would mislead the rules below.
        if record["category"] != "SignInLogs":
            return []
        record = record["properties"]
    code = _get(record, "status", "errorCode")
    if type(code) is not int:
        raise LogRecordError("expected an Entra sign-in with status.errorCode")
    kind = ("auth_success" if code == 0 else "auth_failure" if code in _ENTRA_FAILURES
            else "mfa_denied" if code == 500121 else "")
    when = _time(_get(record, "createdDateTime"), now)
    if not kind:
        return []
    return [_event(when, kind, ip=_get(record, "ipAddress"), user=_text(_get(record, "userPrincipalName")).lower(),
                   host="entra", service="entra", high_risk=_get(record, "riskLevelDuringSignIn") == "high",
                   signin_id=_text(_get(record, "id")), latitude=_number(_get(record, "location", "geoCoordinates", "latitude")),
                   longitude=_number(_get(record, "location", "geoCoordinates", "longitude")))]


def _okta(record: Any, now: datetime) -> List[SecurityEvent]:
    action = _text(_get(record, "eventType"))
    if not action:
        raise LogRecordError("expected an Okta event with eventType")
    when = _time(_get(record, "published"), now)
    result = _text(_get(record, "outcome", "result"))
    kind = ""
    if action == "user.session.start":
        kind = {"SUCCESS": "auth_success", "FAILURE": "auth_failure"}.get(result, "")
    elif action == "user.mfa.okta_verify.deny_push":
        kind = "mfa_denied"
    if not kind:
        return []
    place = ("client", "geographicalContext", "geolocation")
    return [_event(when, kind, ip=_get(record, "client", "ipAddress"), host="okta", service="okta",
                   user=_text(_get(record, "actor", "alternateId")).lower(),
                   latitude=_number(_get(record, *place, "lat")), longitude=_number(_get(record, *place, "lon")))]


PARSERS: Dict[str, Callable[[Any, datetime], List[SecurityEvent]]] = {
    "linux_auth": _linux_auth, "windows": _windows, "cloudtrail": _cloudtrail,
    "entra_signin": _entra_signin, "okta": _okta, **SOURCE_PARSERS,
}


# ─── Sigma rules over the raw record ─────────────────────────────────────────

_TACTICS = {
    **{c.value.replace("_", "-"): c for c in ThreatCategory},
    # ATT&CK's 2026 release split Defense Evasion into these two tactics.
    "stealth": ThreatCategory.DEFENSE_EVASION, "defense-impairment": ThreatCategory.DEFENSE_EVASION,
}


def _sigma_finding(rule: SigmaRule) -> Dict[str, Any]:
    category = next((_TACTICS[t] for t in rule.tactics if t in _TACTICS), ThreatCategory.EXECUTION)
    return {
        "signature_id": f"sigma:{rule.rule_id}", "name": rule.title, "category": category,
        "severity": ThreatSeverity.CRITICAL if rule.level == "critical" else ThreatSeverity.HIGH,
        "mitre_techniques": list(rule.techniques), "description": f"Matched the SigmaHQ rule \"{rule.title}\"",
        # The rule licence requires these to stay with every match.
        "author": rule.author, "reference": rule.url, "license": LICENSE_URL,
    }


def _sigma(log_format: str, record: Any, now: datetime) -> Optional[Tuple[SecurityEvent, List[Dict[str, Any]]]]:
    """(a plain event for the record, its Sigma findings), or None when no rule covers it."""
    rules = load_rules()
    if log_format == "windows":
        channel, event_id, when, host, provider, data = _read_windows(record, now)
        found = rules.match_windows(channel, event_id, {
            **data, "EventID": event_id, "Channel": channel, "Computer": host, "Provider_Name": provider})
        event = _event(when, "log_record", host=host)
    elif log_format == "cloudtrail":
        found = rules.match_other("aws", "cloudtrail", record)
        event = _event(_time(record.get("eventTime"), now), "log_record", ip=record.get("sourceIPAddress"),
                       host="aws:" + _text(record.get("recipientAccountId")), user=_text(_get(record, "userIdentity", "arn")))
    elif log_format == "okta":
        found = rules.match_other("okta", "okta", record)
        event = _event(_time(record.get("published"), now), "log_record", ip=_get(record, "client", "ipAddress"),
                       host="okta", user=_text(_get(record, "actor", "alternateId")).lower())
    else:
        return None
    return None if found is None else (event, [_sigma_finding(rule) for rule in found])


# ─── Rules over the normalized events ────────────────────────────────────────

_ENCODED = re.compile(r"\s[-/]e(?:c|n|nc\w*)?\s+[\"']?[A-Za-z0-9+/=]{20,}", re.I)
_SHADOW_DELETE = re.compile(
    r"vssadmin(?:\.exe)?\"?\s+(?:delete\s+shadows|resize\s+shadowstorage)|wmic(?:\.exe)?\"?\s+shadowcopy\s+delete"
    r"|wbadmin(?:\.exe)?\"?\s+delete\s+(?:catalog|systemstatebackup)", re.I)
_RISKY_SERVICE = re.compile(r"\\users\\|\\temp\\|%temp%|%comspec%|\bcmd(?:\.exe)?\b.*\s/c\s|powershell", re.I)
_TRUSTED_READER = re.compile(
    r"^[a-z]:\\(?:windows\\system32\\|program files\\|program files \(x86\)\\|programdata\\microsoft\\windows defender\\)", re.I)


def _rule(name, category, severity, mitre, description, condition):
    return {"name": name, "category": category, "severity": severity, "mitre": mitre,
            "description": description, "condition": condition}


_C, _S = ThreatCategory, ThreatSeverity
INTAKE_SIGNATURES: Dict[str, Dict[str, Any]] = {
    "SIG-IDN-004": _rule("Password Spray", _C.CREDENTIAL_ACCESS, _S.HIGH, ["T1110.003"],
                         "One source failed to sign in to 10 or more accounts within 10 minutes",
                         lambda e: e.event_type == "auth_failure" and e.raw_data.get("failed_users_10min", 0) >= 10),
    "SIG-IDN-005": _rule("Sign-in After Repeated Failures", _C.INITIAL_ACCESS, _S.HIGH, ["T1110", "T1078"],
                         "A sign-in succeeded after 5 or more failures for that account and source within 10 minutes",
                         lambda e: e.event_type == "auth_success" and e.raw_data.get("prior_failures_10min", 0) >= 5),
    "SIG-IDN-006": _rule("Repeated MFA Denials", _C.CREDENTIAL_ACCESS, _S.HIGH, ["T1621"],
                         "One account had 5 or more denied or failed MFA prompts within 10 minutes",
                         lambda e: e.event_type == "mfa_denied" and e.raw_data.get("mfa_denials_10min", 0) >= 5),
    "SIG-IDN-007": _rule("Privileged Group Member Added", _C.PERSISTENCE, _S.HIGH, ["T1098"],
                         "An account was added to an administrators group",
                         lambda e: e.event_type == "group_member_added" and e.raw_data.get("privileged_group") is True),
    "SIG-IDN-008": _rule("High-Risk Entra Sign-in", _C.INITIAL_ACCESS, _S.HIGH, ["T1078.004"],
                         "Microsoft Entra rated a successful sign-in as high risk",
                         lambda e: e.event_type == "auth_success" and e.raw_data.get("high_risk") is True),
    "SIG-END-005": _rule("Windows Event Log Cleared", _C.DEFENSE_EVASION, _S.HIGH, ["T1070.001"],
                         "A Windows event log was cleared", lambda e: e.event_type == "log_cleared"),
    "SIG-END-006": _rule("Encoded PowerShell Command", _C.EXECUTION, _S.HIGH, ["T1059.001", "T1027.010"],
                         "PowerShell was started with a Base64-encoded command",
                         lambda e: e.event_type == "process_start"
                         and e.raw_data.get("process_name") in ("powershell.exe", "pwsh.exe")
                         and bool(_ENCODED.search(e.raw_data.get("command_line", "")))),
    "SIG-END-007": _rule("Shadow Copies or Backups Deleted", _C.IMPACT, _S.CRITICAL, ["T1490"],
                         "A command removed Windows recovery data, a common step before ransomware",
                         lambda e: e.event_type == "process_start"
                         and bool(_SHADOW_DELETE.search(e.raw_data.get("command_line", "")))),
    "SIG-END-008": _rule("LSASS Memory Read", _C.CREDENTIAL_ACCESS, _S.HIGH, ["T1003.001"],
                         "A program outside trusted system folders opened LSASS with memory-read access",
                         lambda e: e.event_type == "process_access" and e.raw_data.get("target_name") == "lsass.exe"
                         and bool(e.raw_data.get("granted_access", 0) & 0x10)
                         and not _TRUSTED_READER.match(e.raw_data.get("source_path", ""))),
    "SIG-END-009": _rule("Service Installed From Risky Path", _C.PERSISTENCE, _S.HIGH, ["T1543.003"],
                         "A new service runs from a user or temporary folder, or starts a shell",
                         lambda e: e.event_type == "service_created"
                         and bool(_RISKY_SERVICE.search(e.raw_data.get("service_path", "")))),
    "SIG-CLD-001": _rule("CloudTrail Logging Disabled", _C.DEFENSE_EVASION, _S.CRITICAL, ["T1562.008"],
                         "An AWS trail was stopped or deleted",
                         lambda e: e.event_type == "cloud_change" and e.raw_data.get("change") == "logging_disabled"),
    "SIG-CLD-002": _rule("AWS Root Console Sign-in", _C.INITIAL_ACCESS, _S.HIGH, ["T1078.004"],
                         "The AWS root user signed in to the console",
                         lambda e: e.event_type == "auth_success" and e.raw_data.get("aws_root") is True),
    "SIG-CLD-003": _rule("AWS Console Sign-in Without MFA", _C.INITIAL_ACCESS, _S.MEDIUM, ["T1078.004"],
                         "An IAM or root user signed in to the AWS console without MFA",
                         lambda e: e.event_type == "auth_success" and e.raw_data.get("without_mfa") is True),
    "SIG-CLD-004": _rule("Admin Port Opened to the Internet", _C.DEFENSE_EVASION, _S.HIGH, ["T1562.007"],
                         "An AWS security group now allows SSH or RDP from any address",
                         lambda e: e.event_type == "cloud_change" and e.raw_data.get("change") == "admin_port_opened"),
    "SIG-CLD-005": _rule("AWS Administrator Policy Attached", _C.PRIVILEGE_ESCALATION, _S.HIGH, ["T1098.003"],
                         "AdministratorAccess was attached to a user, role or group",
                         lambda e: e.event_type == "cloud_change" and e.raw_data.get("change") == "admin_policy_attached"),
}

INTAKE_SIGNATURES.update({
    rule_id: _rule(name, category, severity, mitre, description,
                   lambda e, change=change: e.event_type == "cloud_change" and e.raw_data.get("change") == change)
    for change, (rule_id, name, category, severity, mitre, description) in CHANGE_RULES.items()
})

# Patterns across many connections: rule ID -> the finding that engines/network_watch.py reports.
NETWORK_RULES = {"SIG-NET-010": BEACON, "SIG-NET-011": TUNNEL, "SIG-NET-012": PORT_SCAN, "SIG-NET-013": HOST_SWEEP,
                 "SIG-NET-014": SPREAD, "SIG-NET-018": PROGRAM, "SIG-NET-019": FOLLOW_UP, "SIG-NET-020": UNPROVEN}


def _found(finding: str) -> Callable[[SecurityEvent], bool]:
    return lambda e: finding in e.raw_data.get("network_findings", ())


def _remote(*actions: str) -> Callable[[SecurityEvent], bool]:
    return lambda e: e.raw_data.get("remote_action") in actions


INTAKE_SIGNATURES.update({
    "SIG-NET-010": _rule("Regular Contact With a Rare Destination", _C.COMMAND_AND_CONTROL, _S.HIGH, ["T1071"],
                         "A computer calls a destination at steady intervals, and almost no other computer uses it", _found(BEACON)),
    "SIG-NET-011": _rule("DNS Tunnel", _C.COMMAND_AND_CONTROL, _S.HIGH, ["T1071.004", "T1048"],
                         "A computer looked up many long, different names under one domain, which can carry hidden data", _found(TUNNEL)),
    "SIG-NET-012": _rule("Port Scan From Inside", _C.RECONNAISSANCE, _S.MEDIUM, ["T1046"],
                         "An internal computer tried many closed ports on one computer", _found(PORT_SCAN)),
    "SIG-NET-013": _rule("Network Sweep From Inside", _C.RECONNAISSANCE, _S.MEDIUM, ["T1046", "T1018"],
                         "An internal computer tried one port on many computers that did not accept it", _found(HOST_SWEEP)),
    "SIG-NET-014": _rule("File Sharing Opened on Many Computers", _C.LATERAL_MOVEMENT, _S.MEDIUM, ["T1021.002"],
                         "An internal computer reached file sharing on 10 or more computers within 10 minutes", _found(SPREAD)),
    "SIG-NET-015": _rule("Remote Service or Task Created", _C.LATERAL_MOVEMENT, _S.MEDIUM, ["T1021.002", "T1569.002", "T1053.005"],
                         "A computer created a service or scheduled task on another computer over the network",
                         _remote("remote_service", "remote_task")),
    "SIG-NET-016": _rule("Command Run Through Remote WMI", _C.LATERAL_MOVEMENT, _S.MEDIUM, ["T1047"],
                         "A computer ran a WMI method on another computer", _remote("remote_wmi")),
    "SIG-NET-017": _rule("Program Copied to an Admin Share", _C.LATERAL_MOVEMENT, _S.MEDIUM, ["T1021.002", "T1570"],
                         "A computer wrote a program to another computer's administrative share", _remote("program_copied")),
    "SIG-NET-018": _rule("Program Downloaded From a Bare Address", _C.COMMAND_AND_CONTROL, _S.MEDIUM, ["T1105"],
                         "An internal computer fetched a program from an address that showed no website name", _found(PROGRAM)),
    "SIG-NET-019": _rule("Session After a Program Download", _C.COMMAND_AND_CONTROL, _S.HIGH, ["T1105", "T1571"],
                         "A computer fetched a program from a bare address, then held a session to another port there", _found(FOLLOW_UP)),
    "SIG-NET-020": _rule("Repeated Sessions With a Self-Signed Certificate", _C.COMMAND_AND_CONTROL, _S.MEDIUM, ["T1573.002"],
                         "A computer kept opening encrypted sessions to a bare address that proves no identity", _found(UNPROVEN)),
})

# Once over a threshold, every further event would repeat the same finding.
_THRESHOLD_RULES = {"Brute Force Attack", "Authentication Failure Spike", "Password Spray", "Repeated MFA Denials",
                    "DNS Tunneling Detected", "Remote Service or Task Created", "Command Run Through Remote WMI", "Program Copied to an Admin Share"}
_SCAN_NOTICES = {"zeek:Scan::Port_Scan": PORT_SCAN, "zeek:Scan::Address_Scan": HOST_SWEEP}
_OUTSIDE_FINDINGS = ("sigma:", "suricata:", "zeek:")


def _distance_km(a: Tuple[float, float], b: Tuple[float, float]) -> float:
    lat1, lon1, lat2, lon2 = map(math.radians, (*a, *b))
    h = math.sin((lat2 - lat1) / 2) ** 2 + math.cos(lat1) * math.cos(lat2) * math.sin((lon2 - lon1) / 2) ** 2
    return 12742 * math.asin(min(1.0, math.sqrt(h)))


class LogIntake:
    """Parse a batch, add windowed facts, and run each event through the mesh."""

    def __init__(self, mesh: Any, expected: Optional[ExpectedActivity] = None):
        self.mesh = mesh
        mesh.signature_rules.update(INTAKE_SIGNATURES)
        self._lock = threading.Lock()
        self._network = NetworkWatch(expected or ExpectedActivity())
        self._seen: "OrderedDict[Tuple[str, ...], Any]" = OrderedDict()
        self._signins: "OrderedDict[Tuple[str, str, int], None]" = OrderedDict()
        self._sources: Dict[str, float] = {}

    def _note_source(self, log_format: str, record: Any, now: datetime) -> None:
        keys = [("format", log_format)]
        if log_format == "windows":
            channel, event_id, *_ = _read_windows(record, now)
            keys += SigmaRuleSet.windows_sources(channel, event_id)
        elif log_format in ("cloudtrail", "okta"):
            keys.append(("aws", "cloudtrail") if log_format == "cloudtrail" else ("okta", "okta"))
        for kind, name in keys:
            self._sources[f"{kind}|{name}"] = time.time()

    def sources_seen(self) -> Dict[str, float]:
        """When each kind of log last arrived since this process started."""
        events = {f"event|{kind}": when for kind, when in dict(self.mesh.event_types_seen).items()}
        return {**dict(self._sources), **events}

    def _state(self, key: Tuple[str, ...], default: Callable[[], Any]) -> Any:
        if key not in self._seen:
            self._seen[key] = default()
            while len(self._seen) > _MAX_TRACKED_KEYS:
                self._seen.popitem(last=False)
        self._seen.move_to_end(key)
        return self._seen[key]

    def _window(self, key: Tuple[str, ...], when: datetime, span: timedelta, value: str = "", add: bool = True) -> List[str]:
        entries = self._state(key, lambda: deque(maxlen=500))
        if add:
            entries.append((when, value))
        return [v for t, v in entries if when - span <= t <= when]

    def _enrich(self, event: SecurityEvent) -> None:
        raw, when = event.raw_data, event.timestamp
        user = raw.get("user", "")
        source = event.source_ip or f"host:{raw.get('host', '')}"
        if event.event_type == "auth_failure":
            raw["failures_1min"] = len(self._window(("fail", source), when, timedelta(minutes=1), user))
            raw["failed_users_10min"] = len(set(self._window(("fail", source), when, _TEN_MINUTES, add=False)) - {""})
            self._window(("fail", source, user), when, _TEN_MINUTES)
        elif event.event_type == "mfa_denied" and user:
            raw["mfa_denials_10min"] = len(self._window(("mfa", raw["service"], user), when, _TEN_MINUTES))
        elif event.event_type == "auth_success" and user:
            raw["prior_failures_10min"] = len(self._window(("fail", source, user), when, _TEN_MINUTES, add=False))
            self._seen.pop(("fail", source, user), None)
            here = (raw.get("latitude"), raw.get("longitude"))
            if None not in here:
                last = self._state(("place", raw["service"], user), dict)
                if last and when >= last["when"]:
                    distance = _distance_km(last["at"], here)
                    hours = (when - last["when"]).total_seconds() / 3600
                    # Under 500 km is within ordinary IP-location error.
                    raw["impossible_travel"] = distance > 500 and distance > 900 * hours
                if not last or when >= last["when"]:
                    last.update(when=when, at=here)

    def _set_aside_expected(self, event: SecurityEvent) -> None:
        """Move an approved computer's remote actions and scans out of the alert rules."""
        raw, source = event.raw_data, event.source_ip or ""
        action = raw.get("remote_action", "")
        role = self._network.expected.role(action, source) if action and source else ""
        if role:
            del raw["remote_action"]
            raw.setdefault("expected_activity", {})[action] = f"{role}: {source} did this on {event.dest_ip or 'another computer'}"
        kept = []
        for found in event.external_detections:
            pattern = _SCAN_NOTICES.get(found.get("signature_id", ""), "")
            role = self._network.expected.role(pattern, source) if pattern and source else ""
            if role:
                raw.setdefault("expected_activity", {})[pattern] = f"{role}: {found['description']}"
            else:
                kept.append(found)
        event.external_detections = kept

    def _already_read(self, event: SecurityEvent) -> bool:
        """Microsoft writes one sign-in to both the Entra and Microsoft 365 logs, with the same ID."""
        sign_in = event.raw_data.get("signin_id")
        if not sign_in:
            return False
        # Only one of the two logs keeps fractions of a second.
        key = (sign_in, event.event_type, int(event.timestamp.timestamp()))
        known = key in self._signins
        self._signins[key] = None
        while len(self._signins) > _MAX_TRACKED_KEYS:
            self._signins.popitem(last=False)
        return known

    def _is_repeat(self, name: str, entity: str, when: datetime) -> bool:
        last = self._state(("alert", name, entity), dict)
        if last and abs(when - last["when"]) < _TEN_MINUTES:
            return True
        last["when"] = when
        return False

    def ingest(self, log_format: str, records: List[Any], now: Optional[datetime] = None,
               include_ocsf: bool = False) -> Dict[str, Any]:
        parser = PARSERS[log_format]
        now = now or datetime.now(timezone.utc)
        events: List[SecurityEvent] = []
        rejected: List[Dict[str, Any]] = []
        ignored = 0
        for index, record in enumerate(records):
            try:
                parsed = parser(record, now)
                sigma = _sigma(log_format, record, now)
            except LogRecordError as exc:
                rejected.append({"index": index, "reason": str(exc)})
                continue
            self._note_source(log_format, record, now)
            if sigma and sigma[1]:
                parsed = parsed or [sigma[0]]
                parsed[0].external_detections = sigma[1]
            ignored += not parsed and sigma is None
            events.extend(parsed)
        events.sort(key=lambda e: e.timestamp)

        detections: List[Dict[str, Any]] = []
        chains: Dict[Tuple[str, str], Dict[str, Any]] = {}
        repeats = 0
        approved: List[Dict[str, Any]] = []
        with self._lock:
            parsed_count = len(events)
            events = [event for event in events if not self._already_read(event)]
            for event in events:
                self._enrich(event)
                self._network.observe(event)
                self._set_aside_expected(event)
                approved += [{"pattern": pattern, "event_time": event.timestamp.isoformat(), "source_ip": event.source_ip, "description": detail}
                             for pattern, detail in event.raw_data.get("expected_activity", {}).items()]
                entity = event.source_ip or event.raw_data.get("host", "")
                result = self.mesh.ingest_event(event)
                for found in result["detections"]:
                    account = event.raw_data.get("user", "") if event.event_type == "mfa_denied" else ""
                    repeats_matter = found["name"] in _THRESHOLD_RULES or str(found.get("signature_id", "")).startswith(_OUTSIDE_FINDINGS)
                    if repeats_matter and self._is_repeat(found["name"], account or entity, event.timestamp):
                        repeats += 1
                        continue
                    seen = event.raw_data.get("network_findings", {}).get(NETWORK_RULES.get(found.get("signature_id")))
                    detections.append({
                        "signature_id": found.get("signature_id"), "name": found["name"],
                        "severity": found["severity"], "category": found["category"],
                        "mitre_techniques": list(found["mitre_techniques"]), "description": seen or found["description"],
                        "event_time": event.timestamp.isoformat(), "source_ip": event.source_ip,
                        "host": event.raw_data.get("host"), "user": event.raw_data.get("user"),
                        **{k: found[k] for k in ("author", "reference", "license") if k in found},
                    })
                for chain in result["correlations"]:
                    chains[(chain["pattern"], entity)] = {
                        "pattern": chain["pattern"], "entity": entity, "severity": chain["severity"],
                        "events_count": chain["events_count"],
                    }
        sigma_rules = load_rules()
        return {
            "sigma_rules_active": sigma_rules.count, "sigma_error": sigma_rules.error or None,
            "format": log_format, "received": len(records), "events": len(events), "ignored": ignored,
            "duplicates": parsed_count - len(events),
            "rejected": len(rejected), "rejected_records": rejected[:20],
            "detections_total": len(detections), "detections": detections[:MAX_REPORTED],
            "expected_activity_total": len(approved), "expected_activity": approved[:MAX_REPORTED],
            "expected_activity_errors": list(self._network.expected.errors),
            "repeat_detections_suppressed": repeats, "attack_chains": list(chains.values())[:MAX_REPORTED],
            **({"ocsf_events": [to_ocsf(event) for event in events]} if include_ocsf else {}),
        }
