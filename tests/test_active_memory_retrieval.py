"""Read-only fictional conversation recall contract.

Runs actual SQLite selectors from the conversation read paths with fabricated
records only. No gateway, provider, model, live memory, or operational engine
is imported or called.
"""
from __future__ import annotations

import ast
import importlib.util
import sqlite3
import sys
import tempfile
import types
import unittest
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
CONVERSATION = ROOT / "backend/modules/conversation"
USER = "fictional-subject-alpha"
OTHER = "fictional-subject-beta"
EXPIRED = "2000-01-01T00:00:00+00:00"
FUTURE = "2099-01-01T00:00:00+00:00"


@contextmanager
def fixture_db(path):
    connection = sqlite3.connect(path)
    connection.row_factory = sqlite3.Row
    try:
        yield connection
        connection.commit()
    finally:
        connection.close()


def fake_database():
    package = types.ModuleType("core")
    package.__path__ = []
    module = types.ModuleType("core.database")
    module.get_db = fixture_db
    return {"core": package, "core.database": module}


def load_active_view():
    path = CONVERSATION / "memory_view.py"
    if not path.exists():
        return None
    spec = importlib.util.spec_from_file_location("qc_fictional_memory_view", path)
    module = importlib.util.module_from_spec(spec)
    with patch.dict(sys.modules, fake_database()):
        spec.loader.exec_module(module)
    return module.load_active_memories


def selector(name, filename, active_view, **fixture_globals):
    # Compile ONLY the named memory selector from source, not a conversation
    # engine, model/provider or HTTP blueprint. Decorators are deliberately
    # not part of this local query contract, so no authentication is exercised.
    tree = ast.parse((CONVERSATION / filename).read_text(encoding="utf-8"))
    node = next(
        item for item in tree.body if isinstance(item, ast.FunctionDef) and item.name == name
    )
    node.decorator_list = []
    scope = {"get_db": fixture_db, "load_active_memories": active_view, **fixture_globals}
    exec(compile(ast.Module(body=[node], type_ignores=[]), "fictional-memory-selector", "exec"), scope)
    return scope[name]


class ActiveMemoryRetrievalContract(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = str(Path(self.temp.name) / "fictional.sqlite")
        # Use the exact table definition from the repository schema, without
        # starting its database adapter or executing any other table definitions.
        schema = next(
            line for line in (ROOT / "core/database.py").read_text(encoding="utf-8").splitlines()
            if line.startswith("CREATE TABLE IF NOT EXISTS memories (")
        )
        with fixture_db(self.path) as connection:
            connection.execute(schema)
            journal_schema = next(
                line for line in (ROOT / "core/database.py").read_text(encoding="utf-8").splitlines()
                if line.startswith("CREATE TABLE IF NOT EXISTS conversation_memory_assertions (")
            )
            connection.execute(journal_schema)
        self.active = load_active_view()
        self.engine = selector("_load_memories", "engine.py", self.active)
        self.mapping = selector("_load_memory_map", "hardening.py", self.active)
        self.request = types.SimpleNamespace(args={"user_id": USER})
        self.route = selector(
            "get_memories", "routes.py", self.active,
            request=self.request,
            current_app=types.SimpleNamespace(config={"settings": types.SimpleNamespace(db_path=self.path)}),
            jsonify=lambda value: value,
        )

    def add(self, key, value, *, subject=USER, expiry=None, confidence=0.95, created="2024-01-01T00:00:00+00:00"):
        with fixture_db(self.path) as connection:
            connection.execute(
                "INSERT INTO memories(user_id,key,value,confidence,source,created_at,expires_at) VALUES(?,?,?,?,?,?,?)",
                (subject, key, value, confidence, "fictional-reviewed-fixture", created, expiry),
            )

    def display(self, subject=USER):
        self.request.args["user_id"] = subject
        with patch.dict(sys.modules, fake_database()):
            return self.route()["memories"]

    def representative(self):
        self.add("project", "fiction-old")
        self.add("project", "fiction-current", confidence=0.91, created="2025-01-01T00:00:00+00:00")
        self.add("format", "stable-reference", expiry=FUTURE)
        self.add("retired", "fiction-retired", expiry=EXPIRED)
        self.add("unstable", "fiction-untrusted", expiry="invalid timestamp")
        self.add("withdrawn", "fiction-old-valid")
        self.add("withdrawn", "fiction-new-expired", expiry=EXPIRED)
        self.add("project", "other-person", subject=OTHER)

    def test_model_context_only_contains_one_active_value_per_key(self):
        self.representative()
        rows = self.engine(self.path, USER)
        self.assertEqual([(row["key"], row["value"]) for row in rows], [
            ("format", "stable-reference"), ("project", "fiction-current")
        ])
        self.assertTrue(all(set(row) == {"key", "value", "confidence"} for row in rows))

    def test_symbolic_recall_matches_active_model_context(self):
        self.representative()
        self.assertEqual(self.mapping(self.path, USER), {
            "project": "fiction-current", "format": "stable-reference"
        })

    def test_memory_display_same_active_values_and_existing_metadata(self):
        self.representative()
        rows = self.display()
        self.assertEqual([row["key"] for row in rows], ["format", "project"])
        self.assertEqual(rows[1], {
            "key": "project", "value": "fiction-current", "confidence": 0.91,
            "source": "fictional-reviewed-fixture", "created_at": "2025-01-01T00:00:00+00:00",
        })

    def test_expired_latest_assertion_never_revives_older_even_unexpired(self):
        self.add("choice", "older-still-unexpired", expiry=FUTURE)
        self.add("choice", "latest-expired", expiry=EXPIRED)
        for rows in (self.engine(self.path, USER), self.display()):
            self.assertEqual(rows, [])
        self.assertEqual(self.mapping(self.path, USER), {})

    def test_malformed_latest_assertion_never_revives_older(self):
        self.add("choice", "older-still-valid")
        self.add("choice", "latest-invalid", expiry="not-a-date")
        self.assertEqual(self.engine(self.path, USER), [])
        self.assertEqual(self.mapping(self.path, USER), {})
        self.assertEqual(self.display(), [])

    def test_bad_including_naive_and_blank_expiration_fails_closed(self):
        for i, expiry in enumerate(("", "2001-01-01", "2099-01-01T00:00:00", "nonsense")):
            self.add(f"item-{i}", f"fictional-{i}", expiry=expiry)
        self.add("valid", "legitimate", expiry=FUTURE)
        self.assertEqual(self.mapping(self.path, USER), {"valid": "legitimate"})

    def test_expiry_boundary_uses_aware_time_including_offsets(self):
        self.assertIsNotNone(self.active)
        now = datetime(2026, 1, 1, tzinfo=timezone.utc)
        self.add("equal", "equal", expiry="2026-01-01T00:00:00Z")
        self.add("past", "past", expiry="2026-01-01T00:59:59+01:00")
        self.add("future", "future", expiry="2026-01-01T01:00:01+01:00")
        self.add("permanent", "permanent")
        self.assertEqual([row["key"] for row in self.active(self.path, USER, now=now)], ["permanent", "future"])

    def test_subject_provenance_preserved_on_overlapping_keys(self):
        self.add("project", "alpha-value")
        self.add("project", "beta-value", subject=OTHER)
        self.assertEqual(self.mapping(self.path, USER), {"project": "alpha-value"})
        self.assertEqual(self.mapping(self.path, OTHER), {"project": "beta-value"})
        self.assertEqual([row["value"] for row in self.display(OTHER)], ["beta-value"])

    def test_many_inactive_latest_rows_do_not_starve_older_valid_distinct_keys(self):
        self.add("stable", "older-valid")
        for i in range(80):
            self.add(f"inactive-{i}", "expired", expiry=EXPIRED)
        self.assertEqual(self.mapping(self.path, USER), {"stable": "older-valid"})
        self.assertEqual([row["key"] for row in self.engine(self.path, USER)], ["stable"])

    def test_prior_versions_do_not_consume_output_slots(self):
        for i in range(35):
            self.add("crowded", f"version-{i}")
        self.add("stable", "stable-value")
        self.assertEqual([(row["key"], row["value"]) for row in self.engine(self.path, USER, 2)], [
            ("stable", "stable-value"), ("crowded", "version-34")
        ])
        self.assertEqual(len(self.display()), 2)

    def test_returned_context_is_bounded_and_most_recent_first(self):
        self.assertIsNotNone(self.active)
        for i in range(40):
            self.add(f"distinct-{i}", f"value-{i}")
        self.assertEqual(len(self.active(self.path, USER, 100)), 30)
        self.assertEqual(self.engine(self.path, USER, 3)[0]["key"], "distinct-39")
        self.assertEqual(len(self.display()), 20)

    def test_selectors_never_mutate_historical_or_expired_records(self):
        self.representative()
        def all_rows():
            with fixture_db(self.path) as connection:
                return [tuple(row) for row in connection.execute("SELECT * FROM memories ORDER BY id")]
        before = all_rows()
        self.engine(self.path, USER)
        self.mapping(self.path, USER)
        self.display()
        self.assertEqual(all_rows(), before)
        self.assertEqual(len(before), 8)

    def test_no_records_is_empty_for_all_call_sites(self):
        self.assertEqual(self.engine(self.path, USER), [])
        self.assertEqual(self.mapping(self.path, USER), {})
        self.assertEqual(self.display(), [])


if __name__ == "__main__":
    unittest.main()
