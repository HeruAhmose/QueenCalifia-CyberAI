"""Offline policy tests and rendered Compose validation, no container startup."""
import json
import os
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
        if (type(core) is not dict or set(core) != {"soft", "hard"}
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
            (root / ".env.edge").write_text("")
            env = {"PATH": os.environ["PATH"], "HOME": str(root),
                   "CF_TUNNEL_TOKEN": "synthetic-not-a-token"}
            raw = subprocess.check_output(["docker", "compose", "--project-directory",
                str(edge), "-f", str(source), "config", "--format", "json"],
                env=env, cwd=edge, timeout=30)
            obj = json.loads(raw)
            validate_compose(obj)
            obj["services"]["valkey"]["ulimits"]["core"]["hard"] = -1
            with self.assertRaisesRegex(ValueError, "nonzero core"):
                validate_compose(obj)


if __name__ == "__main__":
    unittest.main(verbosity=2)
