"""Opt-in CLI for the offline, owner-controlled curated-learning lab."""
import argparse
import json
from pathlib import Path
import sqlite3
import stat
import sys

from core.curated_learning import Approval, ID, MAX_BATCH, MAX_BYTES, prepare
from core.curated_learning_worker import MAX_CYCLES, MIN_INTERVAL_SECONDS, MAX_INTERVAL_SECONDS, run_worker

MANIFEST_LIMIT = 24 * 1024
STATE = "qc-curated-lab.sqlite3"
APP_ID = 0x51434C42
WINDOWS_DEVICES = {"con", "prn", "aux", "nul", *(f"com{i}" for i in range(10)),
                   *(f"lpt{i}" for i in range(10))}
REPARSE = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)


def _reparse(info):
    return bool(getattr(info, "st_file_attributes", 0) & REPARSE)


def _dir(value):
    raw = Path(value)
    if raw.anchor.startswith(("\\\\", "//")) or ".." in raw.parts:
        raise ValueError("use a local directory without traversal")
    root = raw.absolute()
    if root == Path(root.anchor):
        raise ValueError("use a dedicated directory, not a volume root")
    for path in (*reversed(root.parents), root):
        info = path.lstat()
        if not stat.S_ISDIR(info.st_mode) or _reparse(info):
            raise ValueError("directory chain may not contain links or reparse points")
    return root


def _regular(path):
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or _reparse(info) or info.st_nlink != 1:
        raise ValueError("lab files must be regular, unlinked files")
    return info


def _read(path, limit):
    expected = _regular(path)
    if expected.st_size > limit:
        raise ValueError("lab file is too large")
    with path.open("rb") as handle:
        import os
        opened = os.fstat(handle.fileno())
        if (opened.st_dev, opened.st_ino) != (expected.st_dev, expected.st_ino):
            raise ValueError("lab file changed while opening")
        data = handle.read(limit + 1)
    if len(data) > limit:
        raise ValueError("lab file is too large")
    return data


def _strict_dict(pairs):
    entry = dict(pairs)
    if len(entry) != len(pairs):
        raise ValueError("duplicate manifest key")
    return entry


def load_snapshot(root):
    entries = json.loads(_read(root / "manifest.json", MANIFEST_LIMIT), object_pairs_hook=_strict_dict)
    if type(entries) is not list or len(entries) > MAX_BATCH:
        raise ValueError("manifest must be a bounded list")
    rows, inputs = [], {}
    for entry in entries:
        if type(entry) is not dict or set(entry) != {"source", "version", "subject", "digest"}:
            raise ValueError("unknown manifest fields or includes are not supported")
        row = Approval(**entry)
        if (type(row.source) is not str or not ID.fullmatch(row.source)
                or row.source in WINDOWS_DEVICES
                or type(row.version) is not int or not 1 <= row.version <= 2147483647
                or type(row.subject) is not str or type(row.digest) is not str):
            raise ValueError("invalid manifest values")
        key = (row.source, row.version)
        if key in inputs:
            raise ValueError("duplicate manifest entry")
        inputs[key] = _read(root / f"{row.source}.{row.version}.txt", MAX_BYTES)
        rows.append(row)
    return tuple(rows), inputs


def _open_state(root):
    path = root / STATE
    for suffix in ("-journal", "-wal", "-shm"):
        companion = path.with_name(path.name + suffix)
        try:
            companion.lstat()
        except FileNotFoundError:
            continue
        raise ValueError("unexpected SQLite sidecar; review lab state offline")
    try:
        _regular(path)
    except FileNotFoundError:
        with path.open("xb"):
            pass
    db = sqlite3.connect(path)
    try:
        app_id = db.execute("PRAGMA application_id").fetchone()[0]
        if app_id != APP_ID:
            if app_id != 0 or db.execute("SELECT 1 FROM sqlite_schema LIMIT 1").fetchone():
                raise ValueError("not a curated lab database")
            db.execute(f"PRAGMA application_id={APP_ID}")
        prepare(db)
        return db
    except Exception:
        db.close()
        raise


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--enable", action="store_true")
    parser.add_argument("--lab-dir")
    parser.add_argument("--interval", type=int, default=300)
    parser.add_argument("--cycles", type=int, default=1)
    args = parser.parse_args(argv)
    if not args.enable:
        print("QC_CURATED_LAB=DISABLED")
        return 0
    if not args.lab_dir:
        parser.error("--lab-dir is required when enabled")
    if not (MIN_INTERVAL_SECONDS <= args.interval <= MAX_INTERVAL_SECONDS
            and 1 <= args.cycles <= MAX_CYCLES):
        parser.error("cadence or cycle count outside bounds")
    try:
        root = _dir(args.lab_dir)
        db = _open_state(root)
        try:
            counts = run_worker(db, lambda: load_snapshot(root), enabled=True,
                                interval_seconds=args.interval, max_cycles=args.cycles)
        finally:
            db.close()
    except KeyboardInterrupt:
        print("QC_CURATED_LAB=INTERRUPTED")
        return 130
    except (OSError, ValueError, sqlite3.Error) as exc:
        print(f"QC_CURATED_LAB=FAILED ({type(exc).__name__})", file=sys.stderr)
        return 1
    print("QC_CURATED_LAB=COMPLETE QUARANTINED_PER_CYCLE=" + ",".join(map(str, counts)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
