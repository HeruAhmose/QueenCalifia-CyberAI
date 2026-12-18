# Connected private QC lab

This isolated branch carries both the owner-only correction lab and the curated
public notes to a single entrypoint. The default command does not open files:

`python -B -m core.private_qc_bridge`

Use two dedicated, owner-controlled directories on a local filesystem, neither
nested in the other, without shared/network access. Do not point them at QC's
existing data or place them in source control. Configure `QC_LAB_OWNER` as the
stable owner principal and `QC_LAB_OWNER_SHA256` as the lowercase SHA-256
hex digest of a separate secret generated with `secrets.token_urlsafe(32)`.
Use a password manager to retain the token; the program asks for it
interactively. Do not substitute an existing admin credential.
Use an interactive terminal, not a pipe, and do not put the secret on the command line.

Commands (substitute the directories, then the returned IDs):

- `python -B -m core.private_qc_bridge --enable --private-dir ./private-lab --public-dir ./public-lab stage-public`
- `python -B -m core.private_qc_bridge --enable --private-dir ./private-lab --public-dir ./public-lab new`
- `python -B -m core.private_qc_bridge --enable --private-dir ./private-lab --public-dir ./public-lab lookup SESSION SOURCE`
- `python -B -m core.private_qc_bridge --enable --private-dir ./private-lab --public-dir ./public-lab correct SESSION TURN`

The public directory holds fixed-name `manifest.json` and its listed
hash-pinned `SOURCE.VERSION.txt` files. See [Curated Learning Lab](CURATED_LEARNING_LAB.md).
Staging never approves content. The server-side-style local adapter renders a
plain-text deterministic lookup of approved notes only, attests that output
and stores it in the private session. Pending notes produce an explicit
"No approved public note" result. A correction is prompted for interactively
and only enters the private pending queue. Public and private data use separate
SQLite stores. No transport, daemon, network collection, model, generative
answering, approval UI, or actual production integration is included.

Focused tests: `python -B -m pytest -q tests/test_private_qc_bridge.py`.
The approved note in the automated proof is a separately constructed
synthetic fixture; none of the real public notes was approved by this tool.

To remove pending corrections for exactly one owner-attested assistant turn:

`python -B -m core.private_qc_bridge --enable --private-dir ./private-lab --public-dir ./public-lab withdraw-corrections SESSION TURN`

The local lab authenticates the owner again, then atomically removes pending
correction text for that turn and retains a minimal withdrawal audit entry with
session/turn, content fingerprints, and UTC timestamp. An exact withdrawn
correction cannot be accidentally re-queued for that turn. Other turns and the
original assistant response remain unchanged. This is logical deletion from the
active queue, not secure erasure of SQLite pages, backups, or prior exports.
The withdrawal audit is local, not an immutable or independently held record.
