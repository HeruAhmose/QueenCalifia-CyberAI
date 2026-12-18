import hashlib
import sqlite3
from threading import Event
import unittest

from core.curated_learning import Approval, active, prepare, promote
from core.curated_learning_worker import run_worker


def version(n, body):
    return (Approval("studio", n, "art", hashlib.sha256(body).hexdigest()),), {("studio", n): body}


class CadenceTest(unittest.TestCase):
    def setUp(self):
        self.db = sqlite3.connect(":memory:")
        self.addCleanup(self.db.close)
        prepare(self.db)

    def test_two_cycles_new_version_stays_quarantined(self):
        first = version(1, b"First curated note")
        second = version(2, b"Revised curated note")
        snapshots = iter((first, second))
        waits = []

        def wait(seconds):
            waits.append(seconds)
            self.assertIsNone(active(self.db, "studio"))
            promote(self.db, first[0][0], reviewer_confirmed=True,
                    evaluation_passed=True, canary_passed=True)
            return False

        self.assertEqual(run_worker(self.db, lambda: next(snapshots), enabled=True,
                                    interval_seconds=60, max_cycles=2, wait=wait), (1, 1))
        self.assertEqual(waits, [60])
        self.assertEqual(active(self.db, "studio"), (1, first[0][0].digest, "First curated note"))
        self.assertEqual(self.db.execute(
            "SELECT version,approved FROM curated_quarantine ORDER BY version").fetchall(),
            [(1, 1), (2, 0)])

    def test_disabled_stopped_and_invalid_cadence_do_not_load(self):
        def forbidden():
            self.fail("loader must not run")
        self.assertEqual(run_worker(self.db, forbidden), ())
        event = Event()
        event.set()
        self.assertEqual(run_worker(self.db, forbidden, enabled=True, stop=event), ())
        with self.assertRaises(ValueError):
            run_worker(self.db, forbidden, enabled=True, interval_seconds=59)
        with self.assertRaises(ValueError):
            run_worker(self.db, forbidden, enabled=True, max_cycles=25)

    def test_stop_prevents_second_load(self):
        attempts = []

        def load():
            attempts.append(1)
            return version(1, b"Fixture")

        self.assertEqual(run_worker(self.db, load, enabled=True, max_cycles=3,
                                    wait=lambda seconds: True), (1,))
        self.assertEqual(attempts, [1])

    def test_bad_snapshot_stops_without_promoting(self):
        rows, _ = version(1, b"Fixture")
        with self.assertRaises(ValueError):
            run_worker(self.db, lambda: (rows, {("studio", 1): b"Not the approved bytes"}),
                       enabled=True)
        self.assertIsNone(active(self.db, "studio"))
        self.assertEqual(self.db.execute("SELECT COUNT(*) FROM curated_quarantine").fetchone()[0], 0)
