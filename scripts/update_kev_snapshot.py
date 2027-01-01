#!/usr/bin/env python3
"""Refresh config/cisa-kev-snapshot.json from CISA. Operator-run; never automatic.

    python scripts/update_kev_snapshot.py            # download and rewrite
    python scripts/update_kev_snapshot.py --check    # validate the bundled snapshot offline
    python scripts/update_kev_snapshot.py --stdin < kev.json
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from engines.kev_catalog import KEV_SOURCE_URL, SNAPSHOT_PATH, KevCatalogError, parse_catalog  # noqa: E402

KEEP = ("cveID", "vendorProject", "product", "vulnerabilityName", "dateAdded",
        "dueDate", "knownRansomwareCampaignUse")


def render_snapshot(raw: bytes) -> bytes:
    parse_catalog(raw)
    source = json.loads(raw)
    header = {
        "source": KEV_SOURCE_URL,
        "source_sha256": hashlib.sha256(raw).hexdigest(),
        "reduced_fields": list(KEEP),
        "catalogVersion": source["catalogVersion"],
        "dateReleased": source["dateReleased"],
        "count": source["count"],
    }
    rows = sorted(source["vulnerabilities"], key=lambda item: item["cveID"])
    # One entry per line keeps catalog refreshes reviewable as an ordinary diff.
    lines = ",\n".join(
        json.dumps({k: item[k] for k in KEEP if k in item}, ensure_ascii=False) for item in rows
    )
    body = json.dumps(header, indent=2)[:-2] + ',\n  "vulnerabilities": [\n' + lines + "\n  ]\n}\n"
    encoded = body.encode("utf-8")
    parse_catalog(encoded)
    return encoded


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--check", action="store_true")
    group.add_argument("--stdin", action="store_true")
    args = parser.parse_args()
    try:
        if args.check:
            catalog = parse_catalog(SNAPSHOT_PATH.read_bytes())
        else:
            if args.stdin:
                raw = sys.stdin.buffer.read()
            else:
                with urllib.request.urlopen(KEV_SOURCE_URL, timeout=30) as response:
                    raw = response.read()
            snapshot = render_snapshot(raw)
            catalog = parse_catalog(snapshot)
            SNAPSHOT_PATH.write_bytes(snapshot)
    except (OSError, KevCatalogError) as exc:
        print(f"KEV_SNAPSHOT=FAIL {exc}", file=sys.stderr)
        return 1
    print(f"KEV_SNAPSHOT=OK version={catalog.catalog_version} entries={len(catalog.entries)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
