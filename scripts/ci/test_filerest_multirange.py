"""Offline request-boundary tests. No Azure contact or real credentials."""
import copy
import hashlib
import io
from pathlib import Path
import sys
import unittest
import uuid

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "edge"))
import filerest_multirange as f


class Fake:
    def __init__(self, fail=None):
        self.calls = []
        self.file = None
        self.fail = fail

    def request(self, method, path, headers, body, limit):
        assert path.startswith("/qc-delivery-canary/")
        self.calls.append((method, path, headers.copy(), limit))
        n = len(self.calls)
        if self.fail == n:
            raise TimeoutError("simulated uncertainty")
        h = {"x-ms-request-id": str(uuid.uuid4())}
        if method == "HEAD":
            return 404, {**h, "x-ms-error-code": "ResourceNotFound"}, b""
        if method == "PUT" and not path.endswith("?comp=range"):
            assert body == b""
            self.file = bytearray(int(headers["x-ms-content-length"]))
            return 201, h, b""
        start, end = map(int, headers["x-ms-range"][6:].split("-"))
        if method == "PUT":
            assert headers["Content-MD5"] == f.md5(body)
            self.file[start:end+1] = body
            return 201, h, b""
        data = bytes(self.file[start:end+1])
        return 206, {**h, "content-range": f"bytes {start}-{end}/{len(self.file)}",
                     "content-md5": f.md5(data), "etag": '"stable"'}, data


class Contract(unittest.TestCase):
    def setUp(self):
        self.data = b"A" * f.CHUNK + b"B" * 17
        self.name = str(uuid.uuid4()) + "-rest-multirange-canary.age"
        self.sha = hashlib.sha256(self.data).hexdigest()
        self.journal = []

    def run_case(self, fake, **kw):
        args = dict(source=io.BytesIO(self.data), size=len(self.data),
                    expected_sha=self.sha, name=self.name, request=fake.request,
                    persist=lambda r: self.journal.append(copy.deepcopy(r)), guard=lambda: None)
        args.update(kw)
        return f.transfer(**args)

    def test_success(self):
        fake = Fake()
        result = self.run_case(fake)
        self.assertTrue(result["accepted"])
        self.assertFalse(result["atomic_no_overwrite"])
        self.assertEqual(result["readback_sha256"], self.sha)
        self.assertEqual(len(result["ranges"]), 2)
        self.assertEqual(len(result["requests"]), 6)
        self.assertEqual(bytes(fake.file), self.data)

    def test_every_request_interruption(self):
        for n in range(1, 7):
            with self.subTest(n=n):
                self.journal.clear()
                fake = Fake(fail=n)
                with self.assertRaises(TimeoutError):
                    self.run_case(fake)
                self.assertEqual(len(fake.calls), n)
                self.assertFalse(self.journal[-1]["accepted"])
                self.assertIsNone(self.journal[-1]["requests"][-1]["response"])
                self.assertTrue(self.journal[-1]["phase"].endswith("_intent"))

    def test_source_and_scope_rejected_before_request(self):
        for args in ({"expected_sha": "0"*64}, {"name": "../qc-backup/a.age"},
                     {"size": 0}, {"chunk": 1}, {"size": len(self.data)-1}):
            fake = Fake()
            with self.assertRaises(f.TransportError):
                self.run_case(fake, **args)
            self.assertEqual(fake.calls, [])

    def test_existing_destination_stops(self):
        fake = Fake()
        def request(*args):
            fake.calls.append(args)
            return 200, {}, b""
        with self.assertRaises(f.TransportError):
            self.run_case(fake, request=request)
        self.assertEqual(len(fake.calls), 1)

    def test_corruption_and_etag_change_stop(self):
        for kind in ("corrupt", "etag", "range", "md5"):
            with self.subTest(kind=kind):
                fake = Fake()
                def request(*args):
                    status, headers, data = fake.request(*args)
                    if len(fake.calls) == 6:
                        if kind == "corrupt":
                            data = b"X"*len(data)
                            headers["content-md5"] = f.md5(data)
                        elif kind == "etag":
                            headers["etag"] = '"changed"'
                        elif kind == "range":
                            headers["content-range"] = "bytes 0-0/1"
                        else:
                            headers["content-md5"] = "wrong"
                    return status, headers, data
                with self.assertRaises(f.TransportError):
                    self.run_case(fake, request=request)
                self.assertFalse(self.journal[-1]["accepted"])

    def test_guard_before_mutation(self):
        fake = Fake()
        count = 0
        def guard():
            nonlocal count
            count += 1
            if count == 2:
                raise f.TransportError("gate closed to delivery")
        with self.assertRaises(f.TransportError):
            self.run_case(fake, guard=guard)
        self.assertEqual(len(fake.calls), 1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
