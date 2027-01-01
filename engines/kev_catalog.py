"""CISA Known Exploited Vulnerabilities (KEV) catalog and banner-version matching.

What this can and cannot establish:

* KEV says a CVE *has been exploited somewhere*. It carries no version ranges and
  no CVSS scores, so KEV alone can never show that a host is affected.
* ``VERSION_RULES`` therefore pairs a KEV entry with the affected-version range and
  CVSS v3.1 score published by NVD. Only products whose version is visible in an
  ordinary service banner are listed.
* A match means "the advertised version is inside the published affected range".
  It is not proof of exploitability: distributions backport fixes without changing
  the advertised version, and some CVEs also need a particular module or setting.

Loading is offline and fails closed. This module never opens a network connection;
``scripts/update_kev_snapshot.py`` refreshes the bundled snapshot explicitly.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

KEV_SOURCE_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
SNAPSHOT_PATH = Path(__file__).resolve().parents[1] / "config" / "cisa-kev-snapshot.json"
NVD_RULES_RETRIEVED = "2026-12-31"
STALE_AFTER_DAYS = 30
_MAX_CATALOG_BYTES = 32 * 1024 * 1024
_CVE_ID = re.compile(r"CVE-\d{4}-\d{4,}")
_REQUIRED = ("cveID", "vendorProject", "product", "vulnerabilityName", "dateAdded")


class KevCatalogError(ValueError):
    """The catalog is missing, malformed, or internally inconsistent."""


@dataclass(frozen=True)
class VersionRule:
    cve_id: str
    product: str
    # (start inclusive, end, end is inclusive). None start means "from the beginning".
    ranges: Tuple[Tuple[Optional[str], str, bool], ...]
    cvss: float
    vector: str
    condition: str = ""
    track: str = ""


# Affected ranges and NVD-assigned CVSS v3.1 base scores, read from the NVD CVE API
# 2.0 on NVD_RULES_RETRIEVED. CVE-2015-3306 has no NVD-assigned v3.1 score; the
# CISA-ADP score published on the same NVD record is used.
VERSION_RULES: Tuple[VersionRule, ...] = (
    VersionRule("CVE-2021-41773", "apache_httpd", (("2.4.49", "2.4.49", True),), 9.8,
                "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                "Exposure depends on directory access configuration."),
    VersionRule("CVE-2021-42013", "apache_httpd", (("2.4.49", "2.4.50", True),), 9.8,
                "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                "Exposure depends on directory access configuration."),
    VersionRule("CVE-2019-0211", "apache_httpd", (("2.4.17", "2.4.38", True),), 7.8,
                "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
                "Local privilege escalation; needs code execution in a worker process."),
    VersionRule("CVE-2024-38475", "apache_httpd", (("2.4.0", "2.4.60", False),), 9.1,
                "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
                "Requires mod_rewrite with affected substitution rules."),
    VersionRule("CVE-2024-38474", "apache_httpd", (("2.4.0", "2.4.60", False),), 9.8,
                "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                "Requires mod_rewrite with affected substitution rules."),
    VersionRule("CVE-2024-23897", "jenkins", ((None, "2.442", False),), 9.8,
                "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", track="weekly"),
    VersionRule("CVE-2024-23897", "jenkins", ((None, "2.426.3", False),), 9.8,
                "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", track="lts"),
    VersionRule("CVE-2017-1000353", "jenkins", ((None, "2.56", True),), 9.8,
                "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", track="weekly"),
    VersionRule("CVE-2017-1000353", "jenkins", ((None, "2.46.1", True),), 9.8,
                "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", track="lts"),
    VersionRule("CVE-2015-3306", "proftpd", (("1.3.5", "1.3.5", True),), 10.0,
                "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
                "Requires mod_copy to be enabled."),
    VersionRule("CVE-2019-10149", "exim", (("4.87", "4.91", True),), 9.8,
                "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"),
    VersionRule("CVE-2018-6789", "exim", ((None, "4.90.1", False),), 9.8,
                "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"),
    VersionRule("CVE-2019-16928", "exim", (("4.92", "4.92.2", True),), 9.8,
                "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"),
    VersionRule("CVE-2010-4344", "exim", ((None, "4.70", False),), 9.8,
                "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"),
    VersionRule("CVE-2010-4345", "exim", ((None, "4.72", True),), 7.8,
                "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
                "Local privilege escalation from the exim user."),
    VersionRule("CVE-2017-7269", "iis", (("6.0", "6.0", True),), 9.8,
                "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                "Requires the WebDAV service."),
    VersionRule("CVE-2015-1427", "elasticsearch",
                ((None, "1.3.8", False), ("1.4.0", "1.4.3", False)), 9.8,
                "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"),
    VersionRule("CVE-2014-3120", "elasticsearch", ((None, "1.2.0", False),), 8.1,
                "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N"),
)

_PRODUCT_LABELS = {
    "apache_httpd": "Apache HTTP Server",
    "jenkins": "Jenkins",
    "proftpd": "ProFTPD",
    "exim": "Exim",
    "iis": "Microsoft IIS",
    "elasticsearch": "Elasticsearch",
}

# Each pattern is anchored to the place where the product identifies itself, so text
# that merely mentions a product elsewhere in a page cannot create a finding.
_VERSION = r"(\d+(?:[._]\d+)*[a-z]?\d*(?:[-_](?:rc|beta|alpha)\w*)?)"
_PRODUCT_PATTERNS: Tuple[Tuple[str, "re.Pattern[str]"], ...] = (
    ("apache_httpd", re.compile(r"^Server:[ \t]*Apache(?:/" + _VERSION + r")?(?=[\s(]|$)", re.I | re.M)),
    ("iis", re.compile(r"^Server:[ \t]*Microsoft-IIS(?:/" + _VERSION + r")?(?=\s|$)", re.I | re.M)),
    ("jenkins", re.compile(r"^X-Jenkins:[ \t]*" + _VERSION + r"[ \t]*\r?$", re.I | re.M)),
    ("exim", re.compile(r"^220[ -]\S+[ \t]+ESMTP[ \t]+Exim(?:[ \t]+" + _VERSION + r")?(?=\s|$)", re.I | re.M)),
    ("proftpd", re.compile(r"^220[ -].*?\bProFTPD(?:[ \t]+" + _VERSION + r")?(?=\s|$)", re.I | re.M)),
)


def identify_product(banner: str) -> Optional[Tuple[str, str]]:
    """Return ``(product, version)`` from a self-identifying banner; version may be ''."""
    if not isinstance(banner, str) or not banner:
        return None
    head, _, body = banner.replace("\r\n", "\n").partition("\n\n")
    # Jenkins is usually served by Jetty or behind a proxy, so prefer the application.
    for product in ("jenkins", "apache_httpd", "iis", "exim", "proftpd"):
        pattern = dict(_PRODUCT_PATTERNS)[product]
        found = pattern.search(head)
        if found:
            return product, (found.group(1) or "")
    if head.startswith("HTTP/") and body:
        try:
            info = json.loads(body)
        except ValueError:
            return None
        if isinstance(info, dict) and info.get("tagline") == "You Know, for Search":
            version = info.get("version")
            number = version.get("number") if isinstance(version, dict) else None
            return "elasticsearch", number if isinstance(number, str) else ""
    return None


def _version_key(text: str) -> Optional[Tuple[Tuple[int, ...], str]]:
    """Comparable release version, or None for prereleases and unparseable text."""
    match = re.fullmatch(r"(\d+(?:[._]\d+)*)([a-z]?\d*)", (text or "").strip().lower())
    if not match:
        return None
    numbers = [int(part) for part in re.split(r"[._]", match.group(1))]
    while len(numbers) > 1 and numbers[-1] == 0:
        numbers.pop()
    return tuple(numbers), match.group(2)


def _in_range(version: str, start: Optional[str], end: str, inclusive: bool) -> bool:
    observed, upper = _version_key(version), _version_key(end)
    lower = _version_key(start) if start is not None else None
    if observed is None or upper is None or (start is not None and lower is None):
        return False
    if lower is not None and observed < lower:
        return False
    return observed <= upper if inclusive else observed < upper


@dataclass(frozen=True)
class KevMatch:
    rule: VersionRule
    entry: Dict[str, Any]
    product: str
    version: str

    @property
    def severity(self) -> str:
        return "CRITICAL" if self.rule.cvss >= 9 else "HIGH" if self.rule.cvss >= 7 else "MEDIUM"

    @property
    def description(self) -> str:
        parts = [
            f"The service advertises {self.product} {self.version}, which is inside the affected range "
            f"NVD publishes for {self.rule.cve_id}.",
            f"CISA lists this CVE as exploited in the wild (added {self.entry['dateAdded']}).",
        ]
        if self.rule.condition:
            parts.append(self.rule.condition)
        parts.append("Based on the advertised version only: exploitation was not attempted, and a "
                     "distribution may have backported the fix without changing this version.")
        return " ".join(parts)


@dataclass
class KevCatalog:
    entries: Dict[str, Dict[str, Any]] = field(default_factory=dict)
    catalog_version: str = ""
    date_released: str = ""
    content_sha256: str = ""
    error: str = ""

    @property
    def loaded(self) -> bool:
        return bool(self.entries) and not self.error

    def is_known_exploited(self, cve_id: str) -> Optional[bool]:
        """True/False from a loaded catalog; None when there is no catalog to consult."""
        return (cve_id in self.entries) if self.loaded else None

    def match_banner(self, banner: str) -> List[KevMatch]:
        identified = identify_product(banner) if self.loaded else None
        if not identified or not identified[1]:
            return []
        product, version = identified
        track = ""
        if product == "jenkins":
            track = "lts" if len(re.split(r"[._]", version)) == 3 else "weekly"
        return [
            KevMatch(rule, self.entries[rule.cve_id], _PRODUCT_LABELS[product], version)
            for rule in VERSION_RULES
            if rule.product == product and rule.track in ("", track)
            and rule.cve_id in self.entries
            and any(_in_range(version, *bounds) for bounds in rule.ranges)
        ]

    def unversioned_note(self, banner: str) -> str:
        """Explain a recognized product whose version is hidden; never a finding."""
        identified = identify_product(banner) if self.loaded else None
        if not identified or _version_key(identified[1]) is not None:
            return ""
        return (f"{_PRODUCT_LABELS[identified[0]]} detected without a comparable release version; "
                "KEV applicability was not determined.")

    def status(self) -> Dict[str, Any]:
        age = None
        if self.loaded:
            released = datetime.fromisoformat(self.date_released.replace("Z", "+00:00"))
            age = max(0, (datetime.now(timezone.utc) - released).days)
        return {
            "loaded": self.loaded,
            "error": self.error or None,
            "source": "CISA KEV",
            "catalog_version": self.catalog_version or None,
            "date_released": self.date_released or None,
            "entries": len(self.entries),
            "content_sha256": self.content_sha256 or None,
            "age_days": age,
            "stale": None if age is None else age > STALE_AFTER_DAYS,
            # Deliberately separate from `entries`: most of KEV is not banner-visible.
            "version_matchable_cves": len({r.cve_id for r in VERSION_RULES if r.cve_id in self.entries}),
            "version_ranges_source": f"NVD, retrieved {NVD_RULES_RETRIEVED}",
        }


def parse_catalog(raw: bytes) -> KevCatalog:
    """Validate a CISA KEV document (or the bundled reduced snapshot)."""
    if len(raw) > _MAX_CATALOG_BYTES:
        raise KevCatalogError("catalog exceeds size limit")
    try:
        document = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        raise KevCatalogError("catalog is not valid UTF-8 JSON") from None
    if not isinstance(document, dict) or not isinstance(document.get("vulnerabilities"), list):
        raise KevCatalogError("catalog has no vulnerabilities list")
    items = document["vulnerabilities"]
    if not items or type(document.get("count")) is not int or document["count"] != len(items):
        raise KevCatalogError("catalog count does not match its entries")
    version, released = document.get("catalogVersion"), document.get("dateReleased")
    try:
        if not isinstance(version, str) or not version:
            raise ValueError
        if datetime.fromisoformat(released.replace("Z", "+00:00")).tzinfo is None:
            raise ValueError
    except (AttributeError, TypeError, ValueError):
        raise KevCatalogError("catalog version or release date is invalid") from None
    entries: Dict[str, Dict[str, Any]] = {}
    for item in items:
        if not isinstance(item, dict) or any(
            not isinstance(item.get(key), str) or not item[key].strip() for key in _REQUIRED
        ):
            raise KevCatalogError("catalog entry is missing a required field")
        cve_id = item["cveID"]
        if not _CVE_ID.fullmatch(cve_id) or cve_id in entries:
            raise KevCatalogError("catalog entry has an invalid or duplicate CVE ID")
        entries[cve_id] = item
    return KevCatalog(entries, version, released, hashlib.sha256(raw).hexdigest())


def load_catalog(path: Optional[str] = None) -> KevCatalog:
    """Load the configured catalog, or the bundled snapshot when none is configured.

    A configured file that cannot be used is reported as unavailable. It never falls
    back silently to older bundled data.
    """
    selected = path or os.environ.get("QC_KEV_CATALOG_FILE", "").strip() or str(SNAPSHOT_PATH)
    try:
        with open(selected, "rb") as handle:
            return parse_catalog(handle.read(_MAX_CATALOG_BYTES + 1))
    except OSError:
        return KevCatalog(error="catalog file is not readable")
    except KevCatalogError as exc:
        return KevCatalog(error=str(exc))
