"""Let several worker processes on one computer count log records together.

Detection compares records with each other, so one process must see them all. The first worker
that receives logs becomes the counter. The others hand their batches to it over a local
connection: a private socket file, or a loopback port on Windows. When the counter stops, the
operating system releases its lock and the next worker takes over, starting with empty counts,
as after a restart.

This is used only under Gunicorn with more than one worker. Nothing starts before the first batch.
"""
from __future__ import annotations

import hashlib
import json
import logging
import os
import secrets
import socket
import stat
import sys
import tempfile
import threading
import time
from enum import Enum
from multiprocessing import connection
from pathlib import Path
from typing import Any, Dict, List, Optional

try:
    import fcntl
except ImportError:  # Windows
    fcntl = None  # type: ignore[assignment]
    import msvcrt

logger = logging.getLogger("queencalifia.shared_intake")
_ANSWER_SECONDS = 90   # Shorter than the 120 or 180 seconds Gunicorn allows a request.
_TAKEOVER_SECONDS = 3
_HANDSHAKE_SECONDS = 5


def worker_count(arguments: Optional[List[str]] = None, environment: Optional[Any] = None) -> int:
    """How many workers this Gunicorn command starts. 1 when not running under Gunicorn."""
    given = arguments is not None
    arguments = sys.argv if arguments is None else arguments
    environment = os.environ if environment is None else environment
    if not given and "gunicorn.arbiter" not in sys.modules:
        return 1
    words = environment.get("GUNICORN_CMD_ARGS", "").split() + list(arguments)
    found = environment.get("WEB_CONCURRENCY", "")
    for index, word in enumerate(words):
        if word in ("-w", "--workers") and index + 1 < len(words):
            found = words[index + 1]
        elif word.startswith("--workers="):
            found = word.partition("=")[2]
        elif word.startswith("-w") and word[2:].isdigit():
            found = word[2:]
    return int(found) if str(found).isdigit() and int(found) > 0 else 1


def _meeting_place() -> Path:
    """One folder per group of workers: they share the parent process and this code."""
    name = hashlib.sha256(f"{os.getppid()}|{Path(__file__).resolve()}".encode()).hexdigest()[:16]
    return Path(tempfile.gettempdir()) / f"qc-intake-{name}"


def _plain(value: Any) -> Any:
    """The same values the API sends: severities and categories by name."""
    if isinstance(value, Enum):
        return value.name
    if isinstance(value, dict):
        return {key: _plain(item) for key, item in value.items()}
    return [_plain(item) for item in value] if isinstance(value, (list, tuple)) else value


class SharedIntake:
    def __init__(self, intake: Any, folder: Optional[Path] = None) -> None:
        self._intake = intake
        self._folder = Path(folder) if folder else _meeting_place()
        self._guard = threading.Lock()
        self._lock_file: Any = None
        self._listener: Any = None

    # ── Becoming the counter ──

    def _private_folder(self) -> None:
        self._folder.mkdir(mode=0o700, exist_ok=True)
        found = os.lstat(self._folder)
        if not stat.S_ISDIR(found.st_mode):
            raise OSError("the shared folder is not a folder")
        if hasattr(os, "getuid") and (found.st_uid != os.getuid() or found.st_mode & 0o077):
            raise OSError("the shared folder belongs to someone else or is open to others")

    def _is_counter(self) -> bool:
        with self._guard:
            if self._lock_file:
                return True
            self._private_folder()
            handle = open(self._folder / "lock", "a+b")
            try:
                if fcntl:
                    fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
                else:
                    handle.seek(0)
                    msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
            except OSError:
                handle.close()
                return False
            try:
                self._open_door()
            except Exception:
                handle.close()
                raise
            self._lock_file = handle
            return True

    def _open_door(self) -> None:
        key = secrets.token_bytes(32)
        place: Any = ("127.0.0.1", 0)
        if hasattr(socket, "AF_UNIX") and os.name == "posix":
            # A socket file in the private folder is faster, and no network can reach it.
            place = str(self._folder / "socket")
            Path(place).unlink(missing_ok=True)
        self._listener = connection.Listener(place, backlog=64)
        note = self._folder / f"address.{os.getpid()}"
        note.unlink(missing_ok=True)
        with os.fdopen(os.open(note, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as out:
            json.dump({"place": self._listener.address, "key": key.hex()}, out)
        os.replace(note, self._folder / "address")
        threading.Thread(target=self._welcome, args=(key,), name="qc-shared-intake", daemon=True).start()

    def _welcome(self, key: bytes) -> None:
        while True:
            try:
                visitor = self._listener.accept()
            except OSError:
                return
            threading.Thread(target=self._serve, args=(visitor, key), daemon=True).start()

    def _serve(self, visitor: Any, key: bytes) -> None:
        with visitor:
            try:
                if not self._greet(visitor, key):
                    return
                batch = json.loads(visitor.recv_bytes())
                answer = self._intake.sources_seen() if batch.get("ask") == "sources" else \
                    self._intake.ingest(batch["format"], batch["records"], include_ocsf=batch["include_ocsf"])
                visitor.send_bytes(json.dumps({"result": _plain(answer)}).encode())
            except (EOFError, OSError, connection.AuthenticationError):
                return
            except Exception:
                logger.exception("a batch from another worker could not be read")
                try:
                    visitor.send_bytes(b'{"failed": true}')
                except OSError:
                    pass

    @staticmethod
    def _greet(visitor: Any, key: bytes) -> bool:
        # A visitor that says nothing must not hold this thread for good.
        timer = threading.Timer(_HANDSHAKE_SECONDS, visitor.close)
        timer.daemon = True
        timer.start()
        try:
            connection.deliver_challenge(visitor, key)
            connection.answer_challenge(visitor, key)
            return True
        finally:
            timer.cancel()

    # ── Handing a batch over ──

    def _hand_over(self, batch: bytes) -> Dict[str, Any]:
        found = json.loads((self._folder / "address").read_text())
        place = tuple(found["place"]) if isinstance(found["place"], list) else found["place"]
        with connection.Client(place, authkey=bytes.fromhex(found["key"])) as counter:
            counter.send_bytes(batch)
            if not counter.poll(_ANSWER_SECONDS):
                raise _Unanswered("the counting worker did not answer in time")
            try:
                answer = json.loads(counter.recv_bytes())
            except (EOFError, OSError) as exc:
                raise _Unanswered("the counting worker stopped") from exc
        if "result" not in answer:
            raise RuntimeError("the counting worker could not read this batch")
        return answer["result"]

    def ingest(self, log_format: str, records: List[Any], include_ocsf: bool = False) -> Dict[str, Any]:
        batch, give_up = b"", time.monotonic() + _TAKEOVER_SECONDS
        while True:
            try:
                if self._is_counter():
                    return self._intake.ingest(log_format, records, include_ocsf=include_ocsf)
                batch = batch or json.dumps({"format": log_format, "records": records, "include_ocsf": include_ocsf}).encode()
                return self._hand_over(batch)
            except (OSError, EOFError, ValueError, KeyError, connection.AuthenticationError) as exc:
                # Between two counters, the address on file is missing or out of date for a moment.
                if time.monotonic() < give_up and not isinstance(exc, _Unanswered):
                    time.sleep(0.05)
                    continue
                logger.warning("counting this batch on its own: %s", exc)
                # Missing a pattern across workers is better than losing the records.
                return {**self._intake.ingest(log_format, records, include_ocsf=include_ocsf), "counted_separately": True}

    def sources_seen(self) -> Dict[str, float]:
        """What the counter has received. Asking never makes this worker the counter."""
        own = self._intake.sources_seen()
        if self._lock_file or not (self._folder / "address").exists():
            return own
        try:
            counted = self._hand_over(b'{"ask": "sources"}')
        except (OSError, EOFError, ValueError, KeyError, RuntimeError, connection.AuthenticationError):
            return own  # The counter has stopped, and its counts went with it.
        return {key: max(own.get(key, 0), counted.get(key, 0)) for key in own.keys() | counted.keys()}

    def close(self) -> None:
        with self._guard:
            if self._listener:
                self._listener.close()
            if self._lock_file:
                self._lock_file.close()
            self._listener = self._lock_file = None


class _Unanswered(OSError):
    """The batch was sent, so sending it again could count it twice."""


def share(intake: Any) -> Any:
    """The intake itself, or one that counts together with the other workers."""
    return SharedIntake(intake) if worker_count() > 1 else intake
