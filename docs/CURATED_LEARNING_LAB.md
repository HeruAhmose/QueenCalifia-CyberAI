# Curated learning lab

This opt-in library stages owner-curated UTF-8 educational source text in a dedicated SQLite database. It is not connected to the Classroom, Queen Califia's prompts or runtime, any scheduled process, or any live data. No tools interpret or execute the text.

1. A trusted local caller opens a dedicated database and calls `prepare`. The trusted reviewer controls the manifest, which pins source ID, version, subject, and exact SHA-256. Supply material as bytes from a vetted local location; this library does not open files or access a network.
2. Call `stage` with an explicit opt-in. One batch permits at most 32 sources/versions and 64 KiB per source. The stored immutable version and digest are the rerun checkpoint. Unapproved text is quarantined.
3. A human reviewer must inspect the content and record independent evaluation and canary results before promotion. The library requires these three caller assertions and exact provenance. It does not itself authenticate the reviewer, perform an evaluation or canary, or classify the text by content. A subject label is not a content safety guarantee. Do not treat calls to this library as a public API; use a restricted OS identity, protected manifest and database, and a single trusted writer.
4. `active` reads only the currently approved version. `rollback` requires a new human confirmation and a previously approved version. Inputs remain inert data; do not pass them untrusted to a tool-enabled model.

No installed scheduler or production integration is included. Keep any future pilot offline, manually triggered and separate from user data until evaluator evidence, durable reviewer attribution, authorization, retention, and crash recovery have been designed and verified.

Run the focused suite from the repository root: `python -B -m unittest discover -s tests -p test_curated_learning.py -v`.

## Running the bounded local worker

In a dedicated local Python process, call `prepare(db)`, then explicitly invoke
`run_worker(db, load_snapshot, enabled=True, interval_seconds=300, max_cycles=12)`.
The trusted `load_snapshot` callback returns a tuple of manifest approvals and a
dictionary of matching local bytes. Use a dedicated database connection with
normal SQLite transaction handling; if running in a thread, create that
connection in the worker thread. Do not use a runtime database.

The first poll happens immediately; successive polls wait at least 60 seconds
(up to 3,600 seconds). Each invocation is capped at 24 polls. Supply a
`threading.Event` via `stop=` to interrupt the wait. A poll already in progress
is not interrupted. Use a loader that is local and returns promptly. Omitting
`enabled=True` calls no loader and does nothing. Returned integers are the
number newly staged in each poll, not promotion counts. A restarted run can
safely replay prior versions against the same SQLite database. An invalid
snapshot raises and stops the worker without automatically retrying; prior
completed polls remain committed. Activation and rollback remain separate.

Run both focused suites: `python -B -m unittest discover -s tests -p 'test_curated_learning*.py' -v`.

## Local CLI

Run `python -B -m core.curated_learning_cli` to check that it defaults to off
without touching the filesystem. To run the lab, explicitly enable it and
supply a dedicated owner-only local directory:

`python -B -m core.curated_learning_cli --enable --lab-dir ./curated-lab --interval 60 --cycles 2`

Create `manifest.json` there as a JSON array with exactly `source`, `version`,
`subject`, and `digest` on each entry. For source `art-note`, version 1, the
only accepted input filename is `art-note.1.txt` under that same directory.
The digest is the SHA-256 of the exact file bytes. Only the named files are
opened. There are no includes or configurable input/state filenames. Lab
state is separate in `qc-curated-lab.sqlite3`. The manifest and documents may
be replaced between polls by the owner; write to a separate temporary file
and then replace the destination, placing text before replacing the manifest.
Interrupt with Ctrl+C. Output only gives counts, not source content.

Do not point this at shared, network-mounted, or concurrently hostile
directories. Link and reparse checks are safeguards, not an OS sandbox or
filesystem authentication. Keep the parent directories owner-controlled.
This command does not install a service, schedule background starts, or
provide a promotion command.
