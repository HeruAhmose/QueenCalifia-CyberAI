# Curated learning lab

This opt-in library stages owner-curated UTF-8 educational source text in a dedicated SQLite database. It is not connected to the Classroom, Queen Califia's prompts or runtime, any scheduled process, or any live data. No tools interpret or execute the text.

1. A trusted local caller opens a dedicated database and calls `prepare`. The trusted reviewer controls the manifest, which pins source ID, version, subject, and exact SHA-256. Supply material as bytes from a vetted local location; this library does not open files or access a network.
2. Call `stage` with an explicit opt-in. One batch permits at most 32 sources/versions and 64 KiB per source. The stored immutable version and digest are the rerun checkpoint. Unapproved text is quarantined.
3. A human reviewer must inspect the content and record independent evaluation and canary results before promotion. The library requires these three caller assertions and exact provenance. It does not itself authenticate the reviewer, perform an evaluation or canary, or classify the text by content. A subject label is not a content safety guarantee. Do not treat calls to this library as a public API; use a restricted OS identity, protected manifest and database, and a single trusted writer.
4. `active` reads only the currently approved version. `rollback` requires a new human confirmation and a previously approved version. Inputs remain inert data; do not pass them untrusted to a tool-enabled model.

No scheduled worker or production integration is included. Keep any future pilot offline, manually triggered and separate from user data until evaluator evidence, durable reviewer attribution, authorization, retention, and crash recovery have been designed and verified.

Run the focused suite from the repository root: `python -B -m unittest discover -s tests -p test_curated_learning.py -v`.
