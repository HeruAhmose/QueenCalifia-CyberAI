"""Find attack patterns that only show across many connections.

One connection says little. This module remembers recent ones and adds a fact to the event
that completes a pattern: a beacon, a DNS tunnel, a scan, or a spread over file sharing.
All times come from the logs. Every table has a size limit, and each finding is reported
once a day for the same pair of computers.

Regular timing alone is no sign of malware: updaters and mail clients are just as regular.
A beacon is therefore reported only for a destination that almost no other computer uses.
"""
from __future__ import annotations

import ipaddress
import re
import statistics
from collections import OrderedDict, deque
from datetime import timedelta
from functools import lru_cache
from typing import Any, Callable, Dict, List, Optional, Tuple

from core.tamerian_mesh import SecurityEvent
from engines.expected_activity import ExpectedActivity

MAX_TRACKED = 50_000
MAX_DETAILED = 10_000  # For tables whose entries hold many values.
_DAY = timedelta(days=1).total_seconds()

# Beacon: this many evenly spaced calls, or a call in nearly every minute for half an hour.
_GAPS, _EVEN_SHARE, _EVEN_WITHIN, _MIN_SPAN = 20, 0.7, 0.3, 300
_MINUTES, _BUSY_MINUTES = 30, 27
_RARE = 2            # At most this many computers use the destination.
_KNOWN_NETWORK = 5   # With fewer computers in view, a named destination cannot be called rare.
# Ports whose normal use is regular: DNS, DHCP, time, NetBIOS, SNMP, discovery.
_REGULAR_PORTS = {53, 67, 68, 123, 137, 138, 161, 162, 1900, 3702, 5353, 5355}

_WEB_APPS = {"ssl", "tls", "http", "http2", "quic"}

# DNS tunnel: names used once each, long enough to carry data.
_DNS_SPAN, _DNS_NAMES, _DNS_ONCE, _DNS_LENGTH, _DNS_MOST = 600, 100, 0.5, 15, 200
# These security products look files up by putting their hashes in DNS names.
_HASH_LOOKUPS = {"mcafee.com", "sophosxl.net", "sophosxl.com", "trendmicro.com", "spamhaus.org", "surbl.org", "uribl.com",
                 "barracudacentral.org", "sorbs.net", "spamcop.net", "senderscore.com", "cymru.com", "e5.sk", "arpa", "local"}
_SECOND_LEVEL = {"co", "com", "net", "org", "gov", "edu", "ac", "ne", "or", "go", "gob", "nom"}

_SCAN_SPAN, _SCAN_PORTS, _SWEEP_HOSTS, _SWEEP_WEB_HOSTS = 300, 20, 20, 50
_SPREAD_SPAN, _SPREAD_HOSTS = 600, 10
# What a finding is called in an event's ``network_findings``.
BEACON, TUNNEL, PORT_SCAN, HOST_SWEEP, SPREAD = "beacon", "dns_tunnel", "port_scan", "host_sweep", "smb_spread"
PROGRAM, FOLLOW_UP, UNPROVEN = "bare_program", "session_after_program", "self_signed_sessions"

# A program fetched from a bare address, then a session this long to the same address within the hour.
_FOLLOW_SPAN, _FOLLOW_SECONDS = 3600, 45
# This many encrypted sessions to one bare address whose certificate nobody vouches for.
_UNPROVEN_SPAN, _UNPROVEN_SESSIONS = 600, 10


_INSIDE = [ipaddress.ip_network(n) for n in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "169.254.0.0/16", "127.0.0.0/8", "fc00::/7", "fe80::/10", "::1/128")]


@lru_cache(maxsize=MAX_TRACKED)
def _place(address: str) -> Tuple[bool, bool]:
    """(belongs to a private network, is one computer rather than a group)."""
    found = ipaddress.ip_address(address)
    group = found.is_multicast or found.is_unspecified or address == "255.255.255.255" or (found.version == 4 and address.endswith(".255"))
    return any(found in network for network in _INSIDE), not group


def _is_address(name: str) -> bool:
    return ":" in name or name.replace(".", "").isdigit()


def base_domain(name: str) -> str:
    """The part someone registers: example.com, or example.co.uk."""
    parts = name.rstrip(".").lower().split(".")
    keep = 3 if len(parts) > 2 and len(parts[-1]) == 2 and parts[-2] in _SECOND_LEVEL else 2
    return ".".join(parts[-keep:])


class _Table(OrderedDict):
    """A dictionary that forgets what was used longest ago."""

    def __init__(self, limit: int = 0) -> None:
        super().__init__()
        self._limit = limit or MAX_TRACKED

    def touch(self, key: Any, make: Any) -> Any:
        if key in self:
            self.move_to_end(key)
        else:
            self[key] = make()
            if len(self) > self._limit:
                self.popitem(last=False)
        return self[key]


def _note(seen: Dict[Any, float], item: Any, when: float, span: float, limit: int) -> int:
    """Record an item and return how many different ones fall within the span."""
    seen[item] = max(when, seen.get(item, when))
    if len(seen) >= limit:
        for old in [k for k, t in seen.items() if abs(when - t) > span]:
            del seen[old]
    return len(seen)


class NetworkWatch:
    def __init__(self, expected: Optional[ExpectedActivity] = None) -> None:
        self.expected = expected or ExpectedActivity({})
        self._programs = _Table()   # (source, target) -> [time, port] of a program fetched from a bare address
        self._unproven = _Table(MAX_DETAILED)   # (source, target, port) -> recent sessions with a self-signed certificate
        self._calls = _Table(MAX_DETAILED)      # (source, target, port) -> recent start times
        self._minutes = _Table(MAX_DETAILED)    # the same key -> recent minutes with a call
        self._users = _Table()      # target address or domain -> up to _RARE + 1 sources
        self._names = _Table()      # target address -> its domain, or "" when it showed none
        self._proxies = _Table()    # addresses of web proxies
        self._dns = _Table(MAX_DETAILED)        # (source, domain) -> [window start, names, queries, total length]
        self._ports = _Table()      # (source, target) -> failed ports
        self._hosts = _Table()      # (source, port) -> failed targets
        self._shares = _Table()     # source -> computers reached over file sharing
        self._told = _Table()       # (finding, source, target) -> time
        self._computers: set = set()

    def observe(self, event: SecurityEvent) -> None:
        raw, kind = event.raw_data, event.event_type
        source, target = event.source_ip, event.dest_ip
        if not source or kind not in ("network_flow", "dns_query", "tls_session", "http_request"):
            return
        when = event.timestamp.timestamp()
        if len(self._computers) < _KNOWN_NETWORK and (_place(source)[0] or "local_source" in raw):
            self._computers.add(source)
        if kind == "dns_query":
            self._dns_tunnel(raw, source, when)
        elif target and kind != "network_flow":
            name = raw.get("domain", "")
            name = "" if _is_address(name) else name
            if raw.get("via_proxy"):
                self._proxies.touch(target, bool)
                self._through_proxy(raw, source, when)
                return
            # One address can serve many names. Any name is enough to call it named.
            if name or target not in self._names:
                self._names.touch(target, str)
                self._names[target] = base_domain(name) if name else ""
            if name:
                self._used_by(base_domain(name), source)
            elif raw.get("program") or raw.get("self_signed"):
                self._bare_address(event, raw, source, target, when)
        elif target and raw.get("opened") is not None:
            # Other records, such as file-sharing details, describe a connection that is logged separately.
            self._connection(event, raw, source, target, raw["opened"])

    def _used_by(self, place: str, source: str) -> int:
        users = self._users.touch(place, set)
        if len(users) <= _RARE:
            users.add(source)
        return len(users)

    def _was_told(self, finding: str, source: str, target: str, when: float) -> bool:
        return abs(when - self._told.get((finding, source, target), -2 * _DAY)) < _DAY

    def _report(self, raw: Dict[str, Any], finding: str, source: str, target: str, when: float, detail: str) -> None:
        key = (finding, source, target)
        if self._was_told(*key, when):
            return
        self._told.touch(key, float)
        self._told[key] = when
        role = self.expected.role(finding, source)
        raw.setdefault("expected_activity" if role else "network_findings", {})[finding] = f"{role}: {detail}" if role else detail

    def _connection(self, event: SecurityEvent, raw: Dict[str, Any], source: str, target: str, when: float) -> None:
        port = event.dest_port or 0
        (inside, _), (target_inside, single) = _place(source), _place(target)
        # Zeek knows which public addresses belong to the organization.
        inside, target_inside = inside or "local_source" in raw, target_inside or "local_target" in raw
        self._used_by(target, source)
        if not inside or not single:
            return  # Strangers probing from the internet are constant and not actionable.
        protocol = str(event.protocol or "").lower()
        fetched = self._programs.get((source, target))
        # A sensor that sees one direction calls a working session failed, so only its length counts here.
        if fetched and port != fetched[1] and 0 <= when - fetched[0] <= _FOLLOW_SPAN and (raw.get("lasted") or 0) >= _FOLLOW_SECONDS:
            self._report(raw, FOLLOW_UP, source, target, when, f"{source} fetched a program from {target}, which showed no website name, "
                         f"then kept a connection to its port {port} open for {raw['lasted']:.0f} seconds")
        if raw.get("failed") and port not in _REGULAR_PORTS and protocol in ("tcp", "udp", ""):
            self._scan(raw, source, target, port, target_inside, when)
        elif port == 445 and target_inside and not self._was_told(SPREAD, source, "", when):
            reached = _note(self._shares.touch(source, dict), target, when, _SPREAD_SPAN, _SPREAD_HOSTS)
            if reached >= _SPREAD_HOSTS:
                self._report(raw, SPREAD, source, "", when, f"{source} opened file sharing on {reached} computers within 10 minutes")
        # HTTP/3 websites use QUIC, which runs over UDP.
        if (protocol == "tcp" or "quic" in raw.get("app", "")) and port not in _REGULAR_PORTS:
            self._beacon(raw, source, target, port, when, lambda: target not in self._proxies and self._is_rare(raw, target, port))

    def _bare_address(self, event: SecurityEvent, raw: Dict[str, Any], source: str, target: str, when: float) -> None:
        """A program or a self-signed certificate from an address that no log has given a name."""
        if not (_place(source)[0] or "local_source" in raw) or self._names.get(target) or self._used_by(target, source) > _RARE:
            return
        port = event.dest_port or 0
        if raw.get("program"):
            self._programs.touch((source, target), list)
            self._programs[source, target] = [when, port]
            self._report(raw, PROGRAM, source, target, when, f"{source} fetched a program from {target} port {port}, which showed no website name")
        elif not self._was_told(UNPROVEN, source, target, when):
            recent = self._unproven.touch((source, target, port), lambda: deque(maxlen=_UNPROVEN_SESSIONS))
            recent.append(when)
            if len(recent) == _UNPROVEN_SESSIONS and when - recent[0] <= _UNPROVEN_SPAN:
                self._report(raw, UNPROVEN, source, target, when, f"{source} opened {_UNPROVEN_SESSIONS} encrypted sessions to {target} port {port} within "
                             "10 minutes. Its certificate is self-signed and it showed no website name")

    def _scan(self, raw: Dict[str, Any], source: str, target: str, port: int, target_inside: bool, when: float) -> None:
        # A reported pattern is not counted again that day, which keeps a flood cheap.
        if not self._was_told(PORT_SCAN, source, target, when):
            ports = _note(self._ports.touch((source, target), dict), port, when, _SCAN_SPAN, _SCAN_PORTS)
            if ports >= _SCAN_PORTS:
                self._report(raw, PORT_SCAN, source, target, when, f"{source} tried {ports} closed ports on {target} within 5 minutes")
        if self._was_told(HOST_SWEEP, source, str(port), when):
            return
        # When the internet link fails, every website fails at once.
        limit = _SWEEP_WEB_HOSTS if port in (80, 443) and not target_inside else _SWEEP_HOSTS
        hosts = _note(self._hosts.touch((source, port), dict), target, when, _SCAN_SPAN, limit)
        if hosts >= limit:
            self._report(raw, HOST_SWEEP, source, str(port), when, f"{source} tried port {port} on {hosts} computers that did not accept it within 5 minutes")

    def _through_proxy(self, raw: Dict[str, Any], source: str, when: float) -> None:
        """Every website shares the proxy's address, so judge the website that was asked for."""
        site = raw.get("domain") or (re.match(r"https?://([\d.]+)", raw.get("url", "")) or [None, ""])[1]
        if _is_address(site) and raw.get("program") and (_place(source)[0] or "local_source" in raw) and self._used_by(site, source) <= _RARE:
            self._report(raw, PROGRAM, source, site, when, f"{source} fetched a program from {site} through a web proxy, by address instead of a website name")
        if site:
            place = site if _is_address(site) else base_domain(site)
            self._used_by(place, source)
            if _is_address(site) or len(self._computers) >= _KNOWN_NETWORK:
                self._beacon(raw, source, site, 0, when, lambda: len(self._users[place]) <= _RARE)

    def _is_rare(self, raw: Dict[str, Any], target: str, port: int) -> bool:
        if len(self._users.get(target, ())) > _RARE:
            return False
        name = self._names.get(target)
        if name:
            return len(self._computers) >= _KNOWN_NETWORK and len(self._users.get(name, ())) <= _RARE
        web = bool(_WEB_APPS & set(raw.get("app", "").split(","))) or (port in (80, 443) and not raw.get("failed"))
        # A website whose name no log has shown may be a large service with many addresses.
        return name == "" or not web

    def _beacon(self, raw: Dict[str, Any], source: str, target: str, port: int, when: float,
                is_rare: Callable[[], bool]) -> None:
        if self._was_told(BEACON, source, f"{target}:{port}", when):
            return
        key = (source, target, port)
        calls = self._calls.touch(key, lambda: deque(maxlen=_MIN_SPAN + 1))
        minutes = self._minutes.touch(key, lambda: deque(maxlen=_BUSY_MINUTES))
        # Calls within a second belong to one visit.
        if calls and when - calls[-1] < 1:
            return
        calls.append(when)
        minute = int(when // 60)
        if not minutes or minute > minutes[-1]:
            minutes.append(minute)
        if len(calls) <= _GAPS or not is_rare():
            return
        even = self._evenly_spaced(calls)
        busy = len(minutes) == _BUSY_MINUTES and minutes[-1] - minutes[0] < _MINUTES
        if even or busy:
            how = f"about every {max(even, 1):.0f} second{'s' if even >= 1.5 else ''}" if even else f"in {_BUSY_MINUTES} of {_MINUTES} minutes"
            where = f"{target} port {port}" if port else f"{target} through a web proxy"
            self._report(raw, BEACON, source, f"{target}:{port}", when, f"{source} contacted {where} {how}, and almost no other computer uses it")

    @staticmethod
    def _evenly_spaced(calls: Any) -> float:
        """The usual gap in seconds, or 0 when the calls are not evenly spaced."""
        gaps, later = [], None
        for call in reversed(calls):  # The newest calls that are both long enough and many enough.
            if later is not None:
                gaps.append(later - call)
            later = call
            if len(gaps) >= _GAPS and calls[-1] - call >= _MIN_SPAN:
                break
        else:
            return 0.0
        usual = statistics.median(gaps)
        close = sum(abs(gap - usual) <= max(1.0, _EVEN_WITHIN * usual) for gap in gaps)
        return usual if close >= _EVEN_SHARE * len(gaps) else 0.0

    def _dns_tunnel(self, raw: Dict[str, Any], source: str, when: float) -> None:
        name = raw.get("domain", "")
        domain = base_domain(name)
        if name == domain or "." not in domain or domain in _HASH_LOOKUPS or domain.rsplit(".", 1)[-1] in _HASH_LOOKUPS:
            return
        if self._was_told(TUNNEL, source, domain, when):
            return
        window: List[Any] = self._dns.touch((source, domain), lambda: [when, set(), 0, 0])
        if abs(when - window[0]) > _DNS_SPAN:
            window[:] = [when, set(), 0, 0]
        if len(window[1]) >= _DNS_MOST:
            return  # Mostly repeated or short names, so judge again in the next 10 minutes.
        seen = window[1]
        window[2] += 1
        if name not in seen:
            seen.add(name)
            window[3] += len(name) - len(domain) - 1
        if len(seen) >= _DNS_NAMES and len(seen) >= _DNS_ONCE * window[2] and window[3] >= _DNS_LENGTH * len(seen):
            self._report(raw, TUNNEL, source, domain, when, f"{source} looked up {len(seen)} different long names under {domain} within 10 minutes")


# Remote actions that Zeek reads from Windows file sharing and remote calls.
_ADMIN_SHARE = re.compile(r"\\(?:ADMIN|[A-Z])\$\\?$", re.I)
_PROGRAM = re.compile(r"\.(?:exe|dll|sys|bat|cmd|ps1|vbs|js|hta|scr|msi)$", re.I)


def remote_action(record: Dict[str, Any], log: str) -> str:
    """A name for a remote Windows action that attackers use to move between computers, or ""."""
    if log == "dce_rpc":
        service, call = str(record.get("endpoint") or "").lower(), str(record.get("operation") or "")
        if call.startswith("CreateService"):
            return "remote_service"
        if call in ("SchRpcRegisterTask", "NetrJobAdd"):
            return "remote_task"
        if service == "iwbemservices" and call.startswith("ExecMethod"):
            return "remote_wmi"
    if log == "smb_files" and record.get("action") == "SMB::FILE_WRITE":
        if _ADMIN_SHARE.search(str(record.get("path") or "")) and _PROGRAM.search(str(record.get("name") or "")):
            return "program_copied"
    return ""
