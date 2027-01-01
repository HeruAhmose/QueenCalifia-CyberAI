"""Worker processes count together, and no batch is lost when one of them stops."""
import json
import os
import subprocess
import sys
import threading
import time
from multiprocessing import connection
from pathlib import Path

import pytest

from engines import shared_intake
from engines.shared_intake import SharedIntake, worker_count
from tests.test_log_intake import conn

ROOT = Path(__file__).resolve().parents[1]
WORKER = """
import json, sys
from core.tamerian_mesh import TamerianSecurityMesh
from engines.log_intake import LogIntake
from engines.shared_intake import SharedIntake
worker = SharedIntake(LogIntake(TamerianSecurityMesh()), sys.argv[1])
for line in sys.stdin:
    answer = worker.ingest("zeek", json.loads(line))
    print(json.dumps([[d["signature_id"] for d in answer["detections"]], answer.get("counted_separately", False),
                      worker._lock_file is not None]), flush=True)
"""


@pytest.fixture
def workers(tmp_path):
    started = [subprocess.Popen([sys.executable, "-c", WORKER, str(tmp_path / "meet")], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                text=True, cwd=ROOT, env={**os.environ, "PYTHONPATH": str(ROOT)}) for _ in range(3)]
    yield started
    for worker in started:
        worker.kill()
        worker.communicate()


def send(worker, *records):
    worker.stdin.write(json.dumps(records) + "\n")
    worker.stdin.flush()
    return json.loads(worker.stdout.readline())


def reach(number):
    return conn(number * 20, dst=f"10.0.1.{number}", port=445)


def test_an_attack_split_between_processes_is_found_once_and_survives_a_stop(workers):
    answers = [send(workers[i % 3], reach(i + 1)) for i in range(12)]   # each process alone sees 4 of 12
    assert [found for found, _, _ in answers] == [[]] * 9 + [["SIG-NET-014"]] + [[]] * 2
    assert [counter for _, _, counter in answers[:3]] == [True, False, False]
    assert not any(alone for _, alone, _ in answers)

    workers[0].kill()
    workers[0].wait()
    answers = [send(workers[1 + i % 2], reach(i + 1)) for i in range(12)]
    assert [found for found, _, _ in answers].count(["SIG-NET-014"]) == 1
    assert [counter for _, _, counter in answers[:2]] == [True, False] and not any(alone for _, alone, _ in answers)


class Recorder:
    def __init__(self, answer=None, wait=0.0):
        self.seen, self.answer, self.wait = [], answer or {"ok": 1}, wait

    def ingest(self, log_format, records, include_ocsf=False):
        time.sleep(self.wait)
        self.seen.append((log_format, records, include_ocsf))
        return dict(self.answer)


@pytest.fixture
def pair(tmp_path):
    made = [SharedIntake(Recorder(), tmp_path / "meet") for _ in range(2)]
    made[0].ingest("zeek", [0])
    yield made
    for one in made:
        one.close()


def test_batches_arrive_unchanged(pair):
    records = [{"a": "\u00e9\u2192", "n": 1.5, "z": None}, "line"]
    assert pair[1].ingest("okta", records, include_ocsf=True) == {"ok": 1}
    assert pair[0]._intake.seen[-1] == ("okta", records, True) and pair[1]._intake.seen == []


def test_the_api_answer_is_the_same_from_either_worker(tmp_path):
    from api.gateway import _serialize_result
    from core.tamerian_mesh import TamerianSecurityMesh
    from engines.log_intake import LogIntake
    records = [reach(i) for i in range(1, 13)]
    alone = LogIntake(TamerianSecurityMesh()).ingest("zeek", records, include_ocsf=True)
    first, second = (SharedIntake(LogIntake(TamerianSecurityMesh()), tmp_path / "meet") for _ in range(2))
    try:
        first.ingest("zeek", [conn()])
        answer = _serialize_result(second.ingest("zeek", records, include_ocsf=True))
    finally:
        first.close()
    expected = json.loads(json.dumps(_serialize_result(alone)))
    for event in expected["ocsf_events"] + answer["ocsf_events"]:
        event.get("metadata", {}).pop("uid", None)   # random for each event
    assert answer["detections"] and answer == expected


def test_many_batches_at_once(pair):
    threads = [threading.Thread(target=pair[1].ingest, args=("zeek", [i])) for i in range(1, 25)]
    [t.start() for t in threads]
    [t.join(20) for t in threads]
    assert sorted(r[0] for _, r, _ in pair[0]._intake.seen) == list(range(25)) and pair[1]._intake.seen == []


def test_a_wrong_key_is_turned_away(pair):
    port = pair[0]._listener.address[1]
    with pytest.raises((connection.AuthenticationError, EOFError, OSError)):
        connection.Client(("127.0.0.1", port), authkey=b"wrong")
    assert pair[1].ingest("zeek", [1]) == {"ok": 1} and len(pair[0]._intake.seen) == 2


def test_a_silent_visitor_does_not_block_the_others(pair):
    with connection.Client(("127.0.0.1", pair[0]._listener.address[1])):
        began = time.monotonic()
        assert pair[1].ingest("zeek", [1]) == {"ok": 1}
        assert time.monotonic() - began < 2


def test_an_unanswered_batch_is_counted_here_and_says_so(pair, monkeypatch):
    monkeypatch.setattr(shared_intake, "_ANSWER_SECONDS", 0.1)
    pair[0]._intake.wait = 1
    assert pair[1].ingest("zeek", [1]) == {"ok": 1, "counted_separately": True}
    time.sleep(1.5)
    assert len(pair[1]._intake.seen) == 1 and len(pair[0]._intake.seen) == 2   # sent once, never again


def test_a_batch_waits_while_a_new_counter_takes_over(pair):
    address = pair[0]._folder / "address"
    kept = address.read_text()
    address.unlink()
    threading.Timer(0.4, address.write_text, (kept,)).start()
    assert pair[1].ingest("zeek", [1]) == {"ok": 1} and len(pair[0]._intake.seen) == 2


def test_an_unusable_folder_does_not_stop_the_intake(tmp_path):
    (tmp_path / "file").write_text("x")
    alone = SharedIntake(Recorder(), tmp_path / "file")
    shared_intake_wait = shared_intake._TAKEOVER_SECONDS
    shared_intake._TAKEOVER_SECONDS = 0
    try:
        assert alone.ingest("zeek", [1]) == {"ok": 1, "counted_separately": True}
    finally:
        shared_intake._TAKEOVER_SECONDS = shared_intake_wait


def test_a_reading_error_on_the_counter_reaches_the_caller(pair):
    pair[0]._intake.ingest = lambda *a, **k: 1 / 0
    with pytest.raises(RuntimeError):
        pair[1].ingest("zeek", [1])


@pytest.mark.parametrize("arguments,environment,count", [
    (["gunicorn", "app:app"], {}, 1), (["gunicorn", "--workers", "2"], {}, 2), (["gunicorn", "-w", "3"], {}, 3), (["gunicorn", "-w4"], {}, 4),
    (["gunicorn", "--workers=5"], {}, 5), (["gunicorn"], {"WEB_CONCURRENCY": "6"}, 6), (["gunicorn"], {"GUNICORN_CMD_ARGS": "-w 7"}, 7),
    (["gunicorn", "--workers", "1"], {"WEB_CONCURRENCY": "4"}, 1), (["gunicorn", "--workers", "x"], {}, 1),
])
def test_worker_count(arguments, environment, count):
    assert worker_count(arguments, environment) == count


def test_one_process_is_left_alone():
    plain = object()
    assert worker_count() == 1 and shared_intake.share(plain) is plain
