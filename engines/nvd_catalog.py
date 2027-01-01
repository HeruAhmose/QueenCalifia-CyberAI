"""Match software versions seen in service banners to CVEs published by NVD.

* The bundled snapshot holds every NVD CVE whose affected configurations name one of
  ``PRODUCTS``, with NVD's version ranges and FIRST's EPSS score. Nothing here opens a
  network connection; ``scripts/update_nvd_snapshot.py`` refreshes the snapshot.
* A match means the advertised version is inside a range NVD lists as affected. It is not
  proof of exploitability: distributions backport fixes without changing the version, and
  some CVEs need a particular module, setting or platform.
* A version that is hidden or cannot be compared gives no match, and the scan says so.
* A CVE that NVD lists for every version of a product is not matched.
* NVD has stopped analyzing many newer CVEs. Those have no version ranges, so they cannot
  be matched here. "No findings" never means "no vulnerabilities".
"""
from __future__ import annotations

import functools
import json
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

SNAPSHOT_PATH = Path(__file__).resolve().parents[1] / "config" / "nvd-snapshot.json"
STALE_AFTER_DAYS = 14
_CVE_ID = re.compile(r"CVE-\d{4}-\d{4,}")
_V = r"(\d+(?:\.\d+)+[a-z]?\d*(?:[-.]?(?:rc|beta|alpha|m|p)\d*)?)"


class NvdCatalogError(ValueError):
    """The snapshot is missing, malformed or internally inconsistent."""


@dataclass(frozen=True)
class Product:
    label: str
    cpes: Tuple[str, ...]
    pattern: "re.Pattern[str]"


def _server(name: str, sep: str = "/") -> "re.Pattern[str]":
    return re.compile(r"^(?:Server|X-Powered-By):[^\n]*?(?<![\w-])" + name + sep + _V, re.I | re.M)


# Patterns are anchored to where a product names itself, so text that merely mentions a
# product elsewhere in a page cannot create a finding.
PRODUCTS: Dict[str, Product] = {
    "openssh": Product("OpenSSH", ("openbsd:openssh",), re.compile(r"^SSH-\d\.\d+-OpenSSH_(?:for_Windows_)?" + _V, re.M)),
    "apache_httpd": Product("Apache HTTP Server", ("apache:http_server",), _server("Apache")),
    "nginx": Product("nginx", ("f5:nginx", "nginx:nginx", "igor_sysoev:nginx", "f5:nginx_open_source"), _server("nginx")),
    "iis": Product("Microsoft IIS", ("microsoft:internet_information_services", "microsoft:internet_information_server",
                                     "microsoft:iis"), _server("Microsoft-IIS")),
    "openssl": Product("OpenSSL", ("openssl:openssl",), _server("OpenSSL")),
    "php": Product("PHP", ("php:php",), _server("PHP")),
    "lighttpd": Product("lighttpd", ("lighttpd:lighttpd",), _server("lighttpd")),
    "jetty": Product("Eclipse Jetty", ("eclipse:jetty", "mortbay:jetty", "jetty:jetty"),
                     re.compile(r"^Server:[ \t]*Jetty\((\d+(?:\.\d+)+)", re.I | re.M)),
    "tomcat": Product("Apache Tomcat", ("apache:tomcat",), re.compile(r"<(?:title|h3)>Apache Tomcat/" + _V, re.I)),
    "squid": Product("Squid", ("squid-cache:squid", "squid:squid"), _server("squid")),
    "werkzeug": Product("Werkzeug", ("palletsprojects:werkzeug",), _server("Werkzeug")),
    "jenkins": Product("Jenkins", ("jenkins:jenkins",), re.compile(r"^X-Jenkins:[ \t]*(\d+(?:\.\d+)+)[ \t]*$", re.I | re.M)),
    "exim": Product("Exim", ("exim:exim", "university_of_cambridge:exim"),
                    re.compile(r"^220[ -]\S+[ \t]+ESMTP[ \t]+Exim[ \t]+" + _V, re.I | re.M)),
    "proftpd": Product("ProFTPD", ("proftpd:proftpd", "proftpd_project:proftpd"),
                       re.compile(r"^220[ -][^\n]*?\bProFTPD[ \t]+" + _V, re.I | re.M)),
    "vsftpd": Product("vsftpd", ("vsftpd_project:vsftpd", "beasts:vsftpd"),
                      re.compile(r"^220[ -]\(?vsFTPd[ \t]+" + _V, re.I | re.M)),
    "mysql": Product("MySQL", ("oracle:mysql", "mysql:mysql", "oracle:mysql_server"),
                     re.compile(r"\A[^\n]{0,4}\n(\d\.\d+\.\d+)(?![^\x00]*MariaDB)[^\x00]*\x00")),
    "mariadb": Product("MariaDB", ("mariadb:mariadb",),
                       re.compile(r"\A[^\n]{0,4}\n(?:5\.5\.5-)?(\d+\.\d+\.\d+)-MariaDB")),
    "redis": Product("Redis", ("redis:redis", "redislabs:redis", "pivotal_software:redis"),
                     re.compile(r"^redis_version:(\d+(?:\.\d+)+)[ \t]*$", re.M)),
    "elasticsearch": Product("Elasticsearch", ("elastic:elasticsearch", "elasticsearch:elasticsearch"),
                             re.compile(r'"number"\s*:\s*"' + _V + r'"(?=.*"You Know, for Search")', re.S)),
}


# ─── Versions ────────────────────────────────────────────────────────────────

Key = Tuple[Tuple[int, ...], int, str, int]
# Release numbers, then either attached letters ("1.0.2zh", "9.6p1") or a prerelease word.
_VERSION = re.compile(r"(\d+(?:[._]\d+)*)(?:([a-z]{1,2})(\d*)|[-._]?(alpha|beta|rc|milestone|m|dev|pre)[-._]?(\d*))?")
_PRERELEASE = ("alpha", "beta", "rc", "m", "milestone", "dev", "pre", "a", "b")


def version_key(version: str, update: str = "") -> Optional[Key]:
    """A comparable key. Prereleases sort before the release; letters and patches after it."""
    match = _VERSION.fullmatch((version or "").strip().lower())
    if not match:
        return None
    numbers = [int(n) for n in re.split(r"[._]", match.group(1))]
    while len(numbers) > 1 and numbers[-1] == 0:
        numbers.pop()
    word, number = match.group(4) or match.group(2) or "", match.group(5) or match.group(3) or ""
    from_update = update not in ("", "*", "-")
    if from_update and not word:
        found = re.fullmatch(r"([a-z]*)[-_.]?(\d*)", update.lower())
        if not found:
            return None
        word, number = found.groups()
    # "1.3.5a" is a later release but update "a"/"alpha" on its own is a prerelease.
    early = word in _PRERELEASE and (len(word) > 1 or from_update or match.group(4) is not None)
    return tuple(numbers), (-1 if early else 1 if word else 0), word, int(number or 0)


def _affected(key: Key, entry: List[Any]) -> bool:
    version, update, _edition, start, start_incl, end, end_incl, _platforms = entry
    if version not in ("*", "-"):
        listed = version_key(version, update)
        if listed is None:
            return False
        # An unspecified update ("*") covers every patch level of that version, such as
        # OpenSSH 9.6p1 for 9.6. OpenSSL 1.1.1k is a different release from 1.1.1.
        return listed == key or (update == "*" and listed[2] == "" and key[2] == "p" and listed[0] == key[0])
    if version == "-":
        return False  # "Version not applicable" says nothing about this version.
    if start is None and end is None:
        return False  # Listed for every version ever released, so a version is no evidence.
    # NVD range ends are release numbers; the patch level is listed separately.
    base = key if key[2] != "p" else (key[0], 0, "", 0)
    if start is not None:
        low = version_key(start)
        if low is None or key < low or (not start_incl and base == low):
            return False
    if end is not None:
        high = version_key(end)
        if high is None:
            return False
        observed = key if high[2] == "p" else base
        if observed > high or (not end_incl and observed == high):
            return False
    return True


# ─── Catalog ─────────────────────────────────────────────────────────────────

def epss_sentence(epss: float) -> str:
    return f"EPSS estimates a {epss:.1%} chance of exploitation activity in the next 30 days."


@dataclass(frozen=True)
class NvdMatch:
    cve: Dict[str, Any]
    product: str
    version: str
    platforms: Tuple[str, ...]
    distribution: str

    @property
    def cve_id(self) -> str:
        return self.cve["id"]

    @property
    def cvss(self) -> float:
        return float(self.cve["cvss"] or 0.0)

    @property
    def severity(self) -> str:
        score = self.cvss
        return "CRITICAL" if score >= 9 else "HIGH" if score >= 7 else "MEDIUM" if score >= 4 or not score else "LOW"

    @property
    def epss(self) -> Optional[float]:
        return self.cve["epss"][0] if self.cve.get("epss") else None

    @property
    def description(self) -> str:
        parts = [self.cve["text"], f"The service advertises {self.product} {self.version}, which NVD lists as affected."]
        if self.cve["cvss"] is None:
            parts.append("NVD gives no CVSS score yet, so the severity shown is a placeholder.")
        if self.epss is not None:
            parts.append(epss_sentence(self.epss))
        if self.platforms:
            parts.append(f"Applies only together with: {', '.join(self.platforms)}.")
        if self.cve["disputed"]:
            parts.append("This CVE is disputed.")
        parts.append("Based on the advertised version only; exploitation was not attempted.")
        if self.distribution:
            parts.append(f"This is a {self.distribution} package, which may already include the fix. "
                         "Check the package version against the distribution's advisory.")
        return " ".join(parts)


@dataclass
class NvdCatalog:
    products: Dict[str, List[Dict[str, Any]]] = field(default_factory=dict)
    retrieved: str = ""
    epss_date: str = ""
    error: str = ""

    @property
    def loaded(self) -> bool:
        return bool(self.products) and not self.error

    @property
    def cve_count(self) -> int:
        return len({c["id"] for rows in self.products.values() for c in rows})

    @functools.cached_property
    def _epss(self) -> Dict[str, float]:
        return {c["id"]: c["epss"][0] for rows in self.products.values() for c in rows if c.get("epss")}

    def epss(self, cve_id: str) -> Optional[float]:
        """FIRST's estimate for a CVE, also for findings that came from another source such as KEV."""
        return self._epss.get(cve_id) if self.loaded else None

    def notes(self) -> List[str]:
        """What limits every result in this scan."""
        if not self.loaded:
            return [f"NVD matching unavailable: {self.error}."]
        status = self.status()
        return [f"NVD data is {status['age_days']} days old; newer CVEs are not matched."] if status["stale"] else []

    def match_version(self, product: str, version: str, banner: str = "") -> List[NvdMatch]:
        key = version_key(version)
        if key is None or not self.loaded:
            return []
        # Jenkins numbers its two release lines differently; NVD marks weekly releases "-".
        editions = None
        if product == "jenkins":
            editions = ("*", "lts") if len(version.split(".")) == 3 else ("*", "-")
        distro = re.search(r"Ubuntu|Debian|Red ?Hat|CentOS|Raspbian|AlmaLinux|Rocky|SUSE|Amazon|el\d(?=\D|$)", banner, re.I)
        found = []
        for cve in self.products.get(product, []):
            hits = [r for r in cve["ranges"] if _affected(key, r) and (editions is None or r[2] in editions)]
            if hits:
                # Any unconditional range makes the platform note unnecessary.
                platforms = () if any(not r[7] for r in hits) else tuple(sorted({p for r in hits for p in r[7]}))
                found.append(NvdMatch(cve, PRODUCTS[product].label, version, platforms, distro.group(0) if distro else ""))
        # Most likely to be exploited first, then most severe.
        return sorted(found, key=lambda m: (-(m.epss or 0), -m.cvss, m.cve_id))

    def match_banner(self, banner: str) -> List[NvdMatch]:
        return [m for product, version in identify(banner) for m in self.match_version(product, version, banner)]

    def status(self) -> Dict[str, Any]:
        age = None
        if self.loaded:
            age = max(0, (datetime.now(timezone.utc) - datetime.fromisoformat(self.retrieved.replace("Z", "+00:00"))).days)
        return {
            "loaded": self.loaded, "error": self.error or None, "source": "NVD", "retrieved": self.retrieved or None,
            "cves": self.cve_count, "products": [PRODUCTS[p].label for p in self.products], "age_days": age,
            "stale": None if age is None else age > STALE_AFTER_DAYS,
            "epss_source": "FIRST EPSS", "epss_date": self.epss_date or None,
        }


def identify(banner: str) -> List[Tuple[str, str]]:
    """Every (product, version) the banner names, such as Apache, OpenSSL and PHP together."""
    if not isinstance(banner, str) or not banner:
        return []
    text = banner[:16384].replace("\r\n", "\n")
    head = text.partition("\n\n")[0]
    found = []
    for product, spec in PRODUCTS.items():
        match = spec.pattern.search(text if product in ("tomcat", "elasticsearch", "mysql", "mariadb") else head)
        if match:
            found.append((product, match.group(1)))
    return found


def unmatched_note(banner: str) -> str:
    """Say so when a service introduced itself without a version that can be matched."""
    if identify(banner) or not re.search(r"^(?:Server:[^\n]*[a-z]|220[ -]|SSH-)", banner or "", re.I | re.M):
        return ""
    return ("No software version that NVD matching supports was advertised; missing CVE findings do not mean "
            "the service is unaffected.")


def parse_snapshot(raw: bytes) -> NvdCatalog:
    try:
        data = json.loads(raw.decode("utf-8"))
        products, retrieved = data["products"], data["retrieved"]
        datetime.fromisoformat(retrieved.replace("Z", "+00:00"))
        if set(products) != set(PRODUCTS):
            raise NvdCatalogError("snapshot does not cover the supported products; refresh it")
        for rows in products.values():
            if not rows:
                raise NvdCatalogError("snapshot has a product with no CVEs")
            for cve in rows:
                if not _CVE_ID.fullmatch(cve["id"]) or not cve["ranges"] or any(len(r) != 8 for r in cve["ranges"]):
                    raise NvdCatalogError("snapshot has an invalid CVE entry")
        catalog = NvdCatalog(products, retrieved, data["epss_date"])
        if catalog.cve_count != data["cves"]:
            raise NvdCatalogError("snapshot count does not match its entries")
        return catalog
    except NvdCatalogError:
        raise
    except (ValueError, KeyError, TypeError, AttributeError):
        raise NvdCatalogError("snapshot is not valid") from None


def load_snapshot(path: Optional[str] = None) -> NvdCatalog:
    """Load the snapshot, or an empty catalog that says why it is unavailable."""
    return _load(str(path or SNAPSHOT_PATH))


@functools.lru_cache(maxsize=4)
def _load(path: str) -> NvdCatalog:
    try:
        return parse_snapshot(Path(path).read_bytes())
    except OSError:
        return NvdCatalog(error="snapshot file is not readable")
    except NvdCatalogError as exc:
        return NvdCatalog(error=str(exc))
