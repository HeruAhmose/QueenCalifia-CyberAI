"""The training harness must report failure to its caller, not just print it."""
from __future__ import annotations

import http.server
import os
import subprocess
import sys
import threading
from pathlib import Path

import pytest

from scripts import qc_sovereign_training as harness

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "qc_sovereign_training.py"


@pytest.mark.parametrize("outcomes,expected", [
    ([True, True], 0), ([True, False], 1), ([False], 1), ([True, None], 1), ([], 2),
])
def test_exit_code_reflects_results(outcomes, expected):
    assert harness.exit_code({"results": [{"passed": value} for value in outcomes]}) == expected


def test_exit_code_when_nothing_ran():
    assert harness.exit_code(None) == 2


@pytest.fixture
def backend():
    servers = []

    def start(chat_status):
        class Handler(http.server.BaseHTTPRequestHandler):
            def _reply(self, status):
                self.rfile.read(int(self.headers.get("Content-Length") or 0))
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b'{"reply": "ok"}')

            def do_GET(self):
                self._reply(200)

            def do_POST(self):
                self._reply(chat_status)

            def log_message(self, *args):
                pass

        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        servers.append(server)
        return f"http://127.0.0.1:{server.server_port}"

    yield start
    for server in servers:
        server.shutdown()
        server.server_close()


def _run(url, phase):
    env = {**os.environ, "QC_BASE_URL": url, "QC_API_KEY": "", "QC_ADMIN_KEY": "", "NO_PROXY": "127.0.0.1"}
    return subprocess.run([sys.executable, str(SCRIPT), "--phase", phase, "--no-report", "--health-retries", "1"],
                          env=env, capture_output=True, timeout=60).returncode


def test_process_exit_status(backend):
    assert _run(backend(200), "infrastructure") == 0
    assert _run(backend(500), "infrastructure") == 1
    assert _run(backend(200), "no-such-phase") == 2
