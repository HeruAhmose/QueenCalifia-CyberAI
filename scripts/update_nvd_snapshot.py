#!/usr/bin/env python3
"""Refresh config/nvd-snapshot.json from NVD and FIRST EPSS. Operator-run; never automatic.

    python scripts/update_nvd_snapshot.py            # download and rewrite (about 4 minutes)
    python scripts/update_nvd_snapshot.py --check    # validate the bundled snapshot offline

Set NVD_API_KEY to raise NVD's rate limit. The requests name products only, never the
versions or hosts in use. This product uses data from the NVD API but is not endorsed or
certified by the NVD. EPSS scores are provided by FIRST (https://www.first.org/epss).
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from engines.nvd_catalog import PRODUCTS, SNAPSHOT_PATH, NvdCatalogError, parse_snapshot  # noqa: E402

NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
EPSS_URL = "https://api.first.org/data/v1/epss"


def _get(url: str, query: dict, headers: dict, pause: float) -> dict:
    request = urllib.request.Request(f"{url}?{urllib.parse.urlencode(query)}",
                                     headers={"User-Agent": "cve-snapshot", **headers})
    for attempt in range(4):
        time.sleep(pause * (attempt + 1))
        try:
            with urllib.request.urlopen(request, timeout=90) as response:
                return json.loads(response.read())
        except (urllib.error.URLError, TimeoutError, ValueError) as exc:
            failure = type(exc).__name__
    raise NvdCatalogError(f"{urllib.parse.urlsplit(url).hostname} did not answer ({failure})")


def _score(metrics: dict) -> tuple:
    """(score, vector): NVD's own assessment first, newest CVSS version first."""
    for name in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV40", "cvssMetricV2"):
        rows = sorted(metrics.get(name) or [], key=lambda m: m.get("type") != "Primary")
        if rows:
            return rows[0]["cvssData"]["baseScore"], rows[0]["cvssData"]["vectorString"]
    return None, ""


def _ranges(cve: dict, cpes: set) -> list:
    """Affected ranges for our product: [version, update, edition, from, from_incl, to, to_incl, platforms]."""
    found = []
    for config in cve.get("configurations", []):
        nodes = config.get("nodes", [])
        if config.get("negate") or any(node.get("negate") for node in nodes):
            continue
        for node in nodes:
            platforms = []
            if config.get("operator") == "AND":
                others = [n for n in nodes if n is not node]
                platforms = sorted({" ".join(m["criteria"].split(":")[3:5]).replace("_", " ")
                                    for n in others for m in n.get("cpeMatch", [])})[:6]
            for match in node.get("cpeMatch", []):
                # NVD escapes characters such as "+" with a backslash, never ":" in these fields.
                part = match["criteria"].split(":")
                if not match.get("vulnerable") or f"{part[3]}:{part[4]}" not in cpes:
                    continue
                found.append([
                    part[5].replace("\\", ""), part[6].replace("\\", ""), part[9],
                    match.get("versionStartIncluding") or match.get("versionStartExcluding"),
                    "versionStartExcluding" not in match,
                    match.get("versionEndIncluding") or match.get("versionEndExcluding"),
                    "versionEndExcluding" not in match, platforms,
                ])
    return found


def fetch() -> bytes:
    key = os.environ.get("NVD_API_KEY", "")
    headers, pause = ({"apiKey": key}, 0.7) if key else ({}, 6.2)
    products = {}
    for product, spec in PRODUCTS.items():
        rows = {}
        for cpe in spec.cpes:
            start, total = 0, 1
            while start < total:
                page = _get(NVD_URL, {"virtualMatchString": f"cpe:2.3:a:{cpe}", "startIndex": start}, headers, pause)
                total, start = page["totalResults"], start + max(1, len(page["vulnerabilities"]))
                for item in page["vulnerabilities"]:
                    cve = item["cve"]
                    ranges = _ranges(cve, set(spec.cpes))
                    if cve.get("vulnStatus") == "Rejected" or not ranges:
                        continue
                    score, vector = _score(cve.get("metrics", {}))
                    text = next((d["value"] for d in cve["descriptions"] if d["lang"] == "en"), "")
                    text = " ".join(text.split())
                    rows[cve["id"]] = {
                        "id": cve["id"], "cvss": score, "vector": vector, "published": cve["published"][:10],
                        "text": text if len(text) <= 300 else text[:297].rsplit(" ", 1)[0] + "...",
                        "disputed": any("disputed" in t.get("tags", []) for t in cve.get("cveTags", [])),
                        "ranges": ranges,
                    }
        products[product] = rows
        print(f"  {product}: {len(rows)} CVEs", flush=True)
    ids = sorted({cve_id for rows in products.values() for cve_id in rows})
    epss, scored = {}, ""
    for i in range(0, len(ids), 100):
        page = _get(EPSS_URL, {"cve": ",".join(ids[i:i + 100]), "limit": 100}, {}, 0.3)
        for row in page["data"]:
            epss[row["cve"]] = [round(float(row["epss"]), 5), round(float(row["percentile"]), 5)]
            scored = max(scored, row["date"])
    header = {
        "source": NVD_URL, "epss_source": EPSS_URL, "retrieved": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "epss_date": scored, "cves": len(ids),
        "notice": "This product uses data from the NVD API but is not endorsed or certified by the NVD.",
    }
    # One CVE per line keeps refreshes reviewable as an ordinary diff.
    blocks = []
    for product, rows in products.items():
        lines = ",\n".join(json.dumps({**rows[c], "epss": epss.get(c)}, ensure_ascii=False, separators=(",", ":"))
                           for c in sorted(rows))
        blocks.append(f'{json.dumps(product)}: [\n{lines}\n]')
    return (json.dumps(header, indent=1)[:-2] + ',\n "products": {\n' + ",\n".join(blocks) + "\n }\n}\n").encode("utf-8")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    try:
        raw = SNAPSHOT_PATH.read_bytes() if args.check else fetch()
        catalog = parse_snapshot(raw)
        if not args.check:
            SNAPSHOT_PATH.write_bytes(raw)
    except (OSError, NvdCatalogError) as exc:
        print(f"NVD_SNAPSHOT=FAIL {exc}", file=sys.stderr)
        return 1
    print(f"NVD_SNAPSHOT=OK retrieved={catalog.retrieved} cves={catalog.cve_count}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
