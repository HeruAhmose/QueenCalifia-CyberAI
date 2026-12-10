"""Reconciliation is observation only; no real credentials or network."""
import hashlib
import io
from pathlib import Path
import sys
import unittest
import uuid

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "edge"))
import filerest_reconcile as r
from filerest_multirange import CHUNK, md5, TransportError


class Reconciliation(unittest.TestCase):
    def setUp(self):
        self.data = b"A"*CHUNK + b"B"*17
        self.name = str(uuid.uuid4()) + "-rest-multirange-canary.age"
        self.calls = []

    def check(self, remote=None, status=200, fault=None, **kw):
        def request(method, path, headers, body, limit):
            self.assertIn(method, ("HEAD", "GET"))
            self.assertEqual(path, "/qc-delivery-canary/"+self.name)
            self.assertIsNone(body)
            self.calls.append(method)
            if method == "HEAD":
                if status != 200:
                    return status, {"x-ms-error-code": "ResourceNotFound" if status == 404 else "AuthorizationPermissionMismatch"}, b""
                return 200, {"content-length": str(len(remote)), "etag": '"stable"'}, b""
            start, end = map(int, headers["x-ms-range"][6:].split("-"))
            data = remote[start:end+1]
            h = {"content-range": f"bytes {start}-{end}/{len(remote)}", "content-md5": md5(data), "etag": '"stable"'}
            if fault == "etag": h["etag"] = '"changed"'
            if fault == "md5": h["content-md5"] = "invalid"
            if fault == "range": h["content-range"] = "invalid"
            return 206, h, data
        args = dict(source=io.BytesIO(self.data), size=len(self.data),
                    expected_sha=hashlib.sha256(self.data).hexdigest(), name=self.name,
                    request=request, guard=lambda: None)
        args.update(kw)
        result = r.observe(**args)
        self.assertFalse(result["cloud_write"])
        self.assertFalse(result["retry_authorized"])
        self.assertFalse(result["adoption_authorized"])
        return result

    def test_exact(self):
        self.assertEqual(self.check(self.data)["state"], "exact_at_observation")
        self.assertEqual(self.calls, ["HEAD", "GET", "GET"])

    def test_absent_and_denied(self):
        self.assertEqual(self.check(status=404)["state"], "absent_at_observation")
        self.assertEqual(self.check(status=403)["state"], "unverified")

    def test_partial_and_wrong_size(self):
        result = self.check(self.data[:CHUNK] + bytes(17))
        self.assertEqual(result["state"], "divergent_content")
        self.assertEqual([x["matches"] for x in result["ranges"]], [True, False])
        self.assertEqual(self.check(self.data[:-1])["state"], "divergent_size")

    def test_unstable_or_corrupt_transport(self):
        for fault in ("etag", "md5", "range"):
            self.assertEqual(self.check(self.data, fault=fault)["state"], "unverified")

    def test_invalid_source(self):
        with self.assertRaises(TransportError):
            self.check(self.data, expected_sha="0"*64)
        self.assertEqual(self.calls, [])


if __name__ == "__main__":
    unittest.main(verbosity=2)
