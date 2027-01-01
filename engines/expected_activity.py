"""Computers whose scans, file copies and remote actions an operator has approved.

Logs alone cannot tell a backup server from an intruder doing the same things, so an operator
names the computers. Their activity is still recorded and returned as expected. It is not hidden,
and only the patterns that fit the role are covered: a listed scanner that starts calling a rare
destination still raises an alert.
"""
from __future__ import annotations

import ipaddress
import os
from typing import Any, Dict, List, Mapping, Optional, Tuple

ROLES: Dict[str, Tuple[str, frozenset]] = {
    "backup server": ("QC_EXPECTED_BACKUP", frozenset({"smb_spread", "host_sweep"})),
    "vulnerability scanner": ("QC_EXPECTED_SCANNERS", frozenset({"port_scan", "host_sweep", "smb_spread"})),
    "remote management": ("QC_EXPECTED_MANAGEMENT", frozenset({
        "smb_spread", "host_sweep", "remote_service", "remote_task", "remote_wmi", "program_copied"})),
}
# A wider entry would silence a large part of the network, so it is refused.
_SMALLEST_PREFIX = {4: 24, 6: 64}


class ExpectedActivity:
    def __init__(self, settings: Optional[Mapping[str, str]] = None) -> None:
        settings = os.environ if settings is None else settings
        self.errors: List[str] = []
        self._roles: List[Tuple[str, frozenset, List[Any]]] = []
        for role, (variable, covers) in ROLES.items():
            networks = []
            for entry in filter(None, (part.strip() for part in settings.get(variable, "").split(","))):
                try:
                    network = ipaddress.ip_network(entry)
                except ValueError:
                    self.errors.append(f"{variable}: {entry[:60]!r} is not an address or network")
                    continue
                if network.prefixlen < _SMALLEST_PREFIX[network.version]:
                    self.errors.append(f"{variable}: {entry} is too wide, use /{_SMALLEST_PREFIX[network.version]} or smaller")
                    continue
                networks.append(network)
            if networks:
                self._roles.append((role, covers, networks))

    def role(self, pattern: str, source: str) -> str:
        """The approved role that explains this pattern from this computer, or ""."""
        for role, covers, networks in self._roles:
            if pattern in covers:
                address = ipaddress.ip_address(source)
                if any(address in network for network in networks):
                    return role
        return ""
