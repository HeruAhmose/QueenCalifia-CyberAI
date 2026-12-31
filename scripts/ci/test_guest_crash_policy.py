"""Offline policy and rendered Compose tests plus isolated hosted process probe."""
import json
import os
import re
import stat
from types import SimpleNamespace
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/edge"))
import guest_crash_policy as P

SERVICES = {"valkey", "api", "worker", "frontend", "caddy", "cloudflared"}


def validate_compose(obj):
    services = obj["services"]
    if set(services) != SERVICES:
        raise ValueError("unexpected service inventory")
    for name, svc in services.items():
        core = svc.get("ulimits", {}).get("core")
        # Compose's normalized JSON may omit zero-valued soft/hard fields.
        # Source declarations and a real disposable process are checked below.
        if (type(core) is not dict or not set(core) <= {"soft", "hard", "single"}
                or any(type(x) is not int or x != 0 for x in core.values())):
            raise ValueError("missing or nonzero core limits: " + name)
        if svc.get("ports") or svc.get("privileged") or svc.get("network_mode") == "host":
            raise ValueError("unexpected exposure: " + name)
    if services["valkey"].get("user") != "10001:10001":
        raise ValueError("Valkey identity changed")
    if obj["networks"]["queue"].get("internal") is not True:
        raise ValueError("queue not internal")


class GuestCrashPolicy(unittest.TestCase):
    def test_explicit_candidate_only(self):
        result = P.classify("/dev/null", "0", (0, 0),
                            uses_pid="0", null_device=True)
        self.assertTrue(result["candidate_policy_match"])
        self.assertFalse(result["independent_acceptance"])
        self.assertFalse(result["production_authorized"])

    def test_piped_privileged_unknown_and_unlimited_rejected(self):
        for args in (("|/usr/share/apport/apport", "0", (0, 0)),
                     ("core", "0", (0, 0)), ("/dev/null", "2", (0, 0)),
                     ("/dev/null", "0", (0, -1)),
                     ("/dev/null", "0", (False, False)), (None, "0", (0, 0)),
                     ("/dev/null", None, (0, 0)), ("/dev/null", "0", None),
                     ("/dev/null.%p", "0", (0, 0)),
                     ("/dev/null ", "0", (0, 0))):
            with self.subTest(args=args):
                self.assertFalse(P.classify(*args, uses_pid="0",
                                           null_device=True)["candidate_policy_match"])

    def test_suffix_and_device_fail_closed(self):
        for pid, device in (("1", True), (None, True), ("0", False),
                            ("0", None), ("0", 1)):
            self.assertFalse(P.classify("/dev/null", "0", (0, 0),
                                       uses_pid=pid, null_device=device)["candidate_policy_match"])

    def test_null_device_type_and_number(self):
        for mode, major, minor, expected in (
                (stat.S_IFCHR, 1, 3, True), (stat.S_IFCHR, 1, 5, False),
                (stat.S_IFREG, 1, 3, False), (stat.S_IFLNK, 1, 3, False),
                (stat.S_IFBLK, 1, 3, False)):
            st = SimpleNamespace(st_mode=mode, st_rdev=os.makedev(major, minor))
            self.assertEqual(P.is_null_device(st), expected)
        self.assertTrue(P.observe_null_device())

    def test_unit_explicit_hard_and_soft_zero(self):
        unit = (ROOT / "deploy/edge/systemd/queen-califia-edge.service").read_text()
        self.assertEqual([line for line in unit.splitlines()
                          if line.startswith("LimitCORE=")], ["LimitCORE=0:0"])

    def test_rendered_compose(self):
        # Never read a real .env.edge; render copied source with synthetic inputs.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            edge = root / "deploy/edge"
            edge.mkdir(parents=True)
            source = edge / "docker-compose.edge.yml"
            shutil.copyfile(ROOT / "deploy/edge/docker-compose.edge.yml", source)
            body = source.read_text()
            for name in SERVICES:
                self.assertEqual(len(re.findall(
                    r"^  " + name + r":\n    ulimits:\n      core:\n        soft: 0\n        hard: 0\n",
                    body, flags=re.M)), 1, name)
            (root / ".env.edge").write_text("")
            env = {"PATH": os.environ["PATH"], "HOME": str(root),
                   "CF_TUNNEL_TOKEN": "synthetic-not-a-token"}
            raw = subprocess.check_output(["docker", "compose", "--project-directory",
                str(edge), "-f", str(source), "--profile", "*", "config", "--format", "json"],
                env=env, cwd=edge, timeout=30)
            obj = json.loads(raw)
            print("Normalized core fields:", {n: v.get("ulimits", {}).get("core")
                                               for n, v in obj["services"].items()})
            validate_compose(obj)
            obj["services"]["valkey"]["ulimits"]["core"]["hard"] = -1
            with self.assertRaisesRegex(ValueError, "nonzero core"):
                validate_compose(obj)


    def test_disposable_effective_process_limits(self):
        self.assertEqual(os.environ.get("RUNNER_ENVIRONMENT"), "github-hosted")
        self.assertEqual(os.environ.get("GITHUB_ACTIONS"), "true")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            fixture = root / "compose.yml"
            source = (ROOT / "deploy/edge/docker-compose.edge.yml").read_text()
            block = re.search(r"^  valkey:\n(    ulimits:\n      core:\n        soft: 0\n        hard: 0\n)", source, re.M)
            self.assertIsNotNone(block)
            fixture.write_text("services:\n  probe:\n"
                "    image: valkey/valkey:9.1.4-alpine3.24\n"
                "    network_mode: none\n    user: '10001:10001'\n" + block.group(1))
            command = ["docker", "compose", "-f", str(fixture)]
            try:
                raw = subprocess.check_output(command + ["run", "--rm", "--no-deps",
                    "--entrypoint", "/bin/sh", "probe", "-c",
                    "grep 'Max core file size' /proc/1/limits"],
                    cwd=root, timeout=180, text=True)
                self.assertRegex(raw, r"Max core file size\s+0\s+0\s+bytes")
                print("QC_DISPOSABLE_COMPOSE_PROCESS_CORE_LIMITS=PASS")
            finally:
                subprocess.run(command + ["down", "--remove-orphans"],
                               cwd=root, timeout=30, check=True)


    def test_disposable_valkey_supervisor_and_server_limits(self):
        self.assertEqual(os.environ.get("RUNNER_ENVIRONMENT"), "github-hosted")
        self.assertEqual(os.environ.get("GITHUB_ACTIONS"), "true")
        with tempfile.TemporaryDirectory(prefix="qc-core-ci-") as tmp:
            root = Path(tmp)
            fixture = root / "compose.yml"
            source = (ROOT / "deploy/edge/docker-compose.edge.yml").read_text()
            block = re.search(r"^  valkey:\n(    ulimits:\n      core:\n        soft: 0\n        hard: 0\n)", source, re.M)
            self.assertIsNotNone(block)
            fixture.write_text("services:\n  probe:\n"
                "    image: valkey/valkey:9.1.4-alpine3.24\n"
                "    network_mode: none\n    user: '10001:10001'\n"
                "    tmpfs: ['/data:rw,nosuid,nodev,uid=10001,gid=10001,mode=0700']\n"
                "    command: ['valkey-server', '--bind', '127.0.0.1', '--port', '6379', '--save', '', '--appendonly', 'no']\n"
                + block.group(1))
            command = ["docker", "compose", "--project-name", root.name.lower(),
                       "-f", str(fixture)]
            def call(*args):
                return subprocess.check_output(command + list(args), cwd=root,
                                               text=True, timeout=180).strip()
            try:
                # Retain the actual image entrypoint; no live mounts or credentials.
                call("up", "-d", "--no-build", "probe")
                cid = call("ps", "-q", "probe")
                self.assertRegex(cid, r"^[a-f0-9]{12,64}$")
                import time
                for _ in range(30):
                    check = subprocess.run(["docker", "exec", cid, "valkey-cli", "PING"],
                                           capture_output=True, text=True, timeout=5)
                    if check.returncode == 0 and check.stdout.strip() == "PONG":
                        break
                    time.sleep(1)
                else:
                    self.fail("disposable Valkey did not become ready")
                raw = subprocess.check_output(["docker", "exec", cid, "sh", "-c",
                    'for f in /proc/[0-9]*/comm; do '
                    'n=$(cat "$f" 2>/dev/null) || continue; '
                    'case "$n" in tini|valkey-server) '
                    'printf "%s %s " "$n" "${f%/comm}"; '
                    'grep "^PPid:" "${f%/comm}/status" | tr "\\n" " "; '
                    'grep "Max core file size" "${f%/comm}/limits";; esac; done'
                    ], text=True, timeout=15)
                # procfs pads its column-oriented limits output with spaces.
                lines = [line.rstrip() for line in raw.splitlines()]
                self.assertEqual(len(lines), 2, raw)
                self.assertTrue(any(re.fullmatch(
                    r"tini /proc/1 PPid:\s+0\s+Max core file size\s+0\s+0\s+bytes", l)
                    for l in lines), raw)
                self.assertTrue(any(re.fullmatch(
                    r"valkey-server /proc/[1-9][0-9]* PPid:\s+1\s+Max core file size\s+0\s+0\s+bytes", l)
                    for l in lines), raw)
                print("QC_DISPOSABLE_VALKEY_TINI_AND_SERVER_CORE_LIMITS=PASS")
            finally:
                subprocess.run(command + ["down", "--remove-orphans"],
                               cwd=root, timeout=30, check=True)


if __name__ == "__main__":
    unittest.main(verbosity=2)
