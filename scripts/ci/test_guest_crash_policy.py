"""Offline policy tests and rendered Compose validation, no container startup."""
import json
import os
import re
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
        result = P.classify("core", "0", (0, 0))
        self.assertTrue(result["candidate_policy_match"])
        self.assertFalse(result["independent_acceptance"])
        self.assertFalse(result["production_authorized"])

    def test_piped_privileged_unknown_and_unlimited_rejected(self):
        for args in (("|/usr/share/apport/apport", "0", (0, 0)),
                     ("core", "2", (0, 0)), ("core", "0", (0, -1)),
                     ("core", "0", (False, False)), (None, "0", (0, 0)),
                     ("core", None, (0, 0)), ("core", "0", None),
                     (" /tmp/core", "0", (0, 0))):
            with self.subTest(args=args):
                self.assertFalse(P.classify(*args)["candidate_policy_match"])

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
                str(edge), "-f", str(source), "config", "--format", "json"],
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


if __name__ == "__main__":
    unittest.main(verbosity=2)
