"""Bounded foreground supervisor for a local curated-learning worker.

Run in a dedicated, owner-controlled process/thread with its own SQLite
connection. The caller supplies a trusted, local-only manifest snapshot loader.
Neither this module nor the staging library starts a service or reads a path.
"""
import sqlite3
from threading import Event
from typing import Callable

from core.curated_learning import Approval, stage

MIN_INTERVAL_SECONDS = 60
MAX_INTERVAL_SECONDS = 3600
MAX_CYCLES = 24

Snapshot = tuple[tuple[Approval, ...], dict[tuple[str, int], bytes]]


def run_worker(db: sqlite3.Connection, load_snapshot: Callable[[], Snapshot], *,
               enabled: bool = False, interval_seconds: int = 300,
               max_cycles: int = 12, stop: Event | None = None,
               wait: Callable[[float], bool] | None = None) -> tuple[int, ...]:
    """Run an immediate poll, then wait between polls; return counts staged.

    False/omitted opt-in never calls the loader. A stop or loader/staging error
    ends the run. The first invalid cycle raises; no automatic retry/promotion.
    A caller-supplied wait is intended for deterministic tests.
    """
    if enabled is not True:
        return ()
    if (type(interval_seconds) is not int
            or not MIN_INTERVAL_SECONDS <= interval_seconds <= MAX_INTERVAL_SECONDS
            or type(max_cycles) is not int or not 1 <= max_cycles <= MAX_CYCLES):
        raise ValueError("worker cadence or cycle count outside bounds")
    event = stop if stop is not None else Event()
    pause = wait if wait is not None else event.wait
    counts = []
    for index in range(max_cycles):
        if event.is_set() or (index and pause(interval_seconds)) or event.is_set():
            break
        manifest, inputs = load_snapshot()
        counts.append(stage(db, manifest, inputs, enabled=True))
    return tuple(counts)
