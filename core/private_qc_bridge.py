"""Authenticated local-only private QC lab and curated public-note bridge."""
import argparse
from contextlib import closing
import getpass
import hashlib
import os
from pathlib import Path
import sqlite3
import sys

from core import curated_learning_cli as public_cli
from core.curated_learning import active
from core.curated_learning import ID as SOURCE_ID
from core.private_owner_lab import PrivateOwnerLab


def _private_database(root: Path, name: str) -> sqlite3.Connection:
    path = root / name
    for suffix in ("-journal", "-wal", "-shm"):
        companion = path.with_name(name + suffix)
        try:
            companion.lstat()
        except FileNotFoundError:
            continue
        raise ValueError("unexpected private SQLite sidecar")
    try:
        public_cli._regular(path)
    except FileNotFoundError:
        descriptor = os.open(path, os.O_EXCL | os.O_CREAT | os.O_WRONLY, 0o600)
        os.close(descriptor)
    return sqlite3.connect(path)


def _public_answer(root: Path, source: str) -> str:
    if not SOURCE_ID.fullmatch(source):
        raise ValueError("invalid public source identifier")
    path = root / public_cli.STATE
    try:
        public_cli._regular(path)
    except FileNotFoundError:
        return f"No approved public note for {source}. Quarantined notes are not used."
    with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)) as db:
        if db.execute("PRAGMA application_id").fetchone()[0] != public_cli.APP_ID:
            raise ValueError("not a curated public lab database")
        row = active(db, source)
    if row is None:
        return f"No approved public note for {source}. Quarantined notes are not used."
    version, digest, body = row
    raw = body.encode("utf-8")
    if hashlib.sha256(raw).hexdigest() != digest:
        raise ValueError("approved public note does not match its stored source digest")
    if len(raw) > 64000:
        excerpt = raw[:64000].decode("utf-8", errors="ignore")
        return (f"Approved public note excerpt (truncated): {source}, version {version}, "
                f"SHA-256 (full source) {digest}.\n\n{excerpt}")
    return f"Approved public note: {source}, version {version}, SHA-256 {digest}.\n\n{body}"


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--enable", action="store_true")
    parser.add_argument("--private-dir")
    parser.add_argument("--public-dir")
    sub = parser.add_subparsers(dest="action")
    sub.add_parser("new")
    show = sub.add_parser("lookup")
    show.add_argument("session")
    show.add_argument("source")
    correct = sub.add_parser("correct")
    correct.add_argument("session")
    correct.add_argument("turn", type=int)
    withdraw = sub.add_parser("withdraw-corrections")
    withdraw.add_argument("session")
    withdraw.add_argument("turn", type=int)
    sub.add_parser("stage-public")
    args = parser.parse_args(argv)
    if not args.enable:
        print("QC_PRIVATE_BRIDGE=DISABLED")
        return 0
    if not args.action or not args.private_dir or not args.public_dir:
        parser.error("enabled lab requires an action and distinct private/public directories")
    owner = os.getenv("QC_LAB_OWNER", "")
    digest = os.getenv("QC_LAB_OWNER_SHA256", "")
    try:
        private = public_cli._dir(args.private_dir)
        public = public_cli._dir(args.public_dir)
        if private == public or private in public.parents or public in private.parents:
            raise ValueError("private and public directories must be separate")
        if not sys.stdin.isatty():
            raise ValueError("interactive terminal required")
        secret = getpass.getpass("Dedicated lab credential: ")
        # Verify before creating or initializing local files.
        PrivateOwnerLab.check_credential(owner=owner, credential_digest=digest, secret=secret)
        with closing(_private_database(private, "qc-owner-sessions.sqlite3")) as sessions, \
             closing(_private_database(private, "qc-owner-corrections.sqlite3")) as corrections:
            lab = PrivateOwnerLab(sessions, corrections, owner=owner, credential_digest=digest, enabled=True)
            if args.action == "new":
                print("SESSION=" + lab.create_session(secret))
            elif args.action == "stage-public":
                return public_cli.main(["--enable", "--lab-dir", str(public)])
            elif args.action == "lookup":
                answer = _public_answer(public, args.source)
                turn = lab.record_assistant_turn(args.session, answer)
                # Use repr so sourced text cannot send terminal control sequences.
                print(f"TURN={turn}\n{answer!r}")
            elif args.action == "correct":
                correction = getpass.getpass("Explicit correction (input hidden): ")
                added = lab.submit_correction(secret, args.session, args.turn, correction)
                print("CORRECTION=" + ("QUARANTINED" if added else "NOT_NEW"))
            elif args.action == "withdraw-corrections":
                count = lab.withdraw_turn_corrections(secret, args.session, args.turn)
                print(f"CORRECTIONS_WITHDRAWN={count}")
    except (OSError, ValueError, sqlite3.Error):
        print("QC_PRIVATE_BRIDGE=REFUSED", file=sys.stderr)
        return 1
    except (EOFError, KeyboardInterrupt):
        return 130
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
