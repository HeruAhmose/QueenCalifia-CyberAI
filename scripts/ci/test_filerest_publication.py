"""Offline publication tests, no Azure contact."""
import copy
import hashlib
import io
from pathlib import Path
import sys
import unittest
import uuid

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "edge"))
import filerest_publication as p
from filerest_multirange import CHUNK, md5, TransportError


class Publication(unittest.TestCase):
    def setUp(self):
        self.a, self.b, self.final = (str(uuid.uuid4()) + suffix for suffix in (p.STAGE, p.STAGE, p.FINAL))
        self.x, self.y = b"A"*CHUNK+b"x", b"B"*CHUNK+b"y"
        self.remote = {self.a: self.x, self.b: self.y}
        self.tags = {self.a: '"a"', self.b: '"b"'}
        self.calls = []
        self.journal = []
        self.fault = None

    def request(self, method, path, headers, body, limit):
        self.calls.append((method, path))
        self.assertTrue(path.startswith("/qc-delivery-canary/"))
        name = path.split("/")[-1].removesuffix("?comp=rename")
        h = {"x-ms-request-id": str(uuid.uuid4())}
        if method == "PUT":
            self.assertEqual(path, "/qc-delivery-canary/"+self.final+"?comp=rename")
            self.assertEqual(headers["x-ms-file-rename-replace-if-exists"], "false")
            self.assertEqual(body, b"")
            source = headers["x-ms-file-rename-source"].split("/")[-1]
            self.assertEqual(headers["x-ms-file-rename-source"], "https://testaccount.file.core.windows.net/qc-delivery-canary/"+source)
            if name in self.remote:
                if self.fault == "timeout":
                    raise TimeoutError()
                if self.fault == "unexpected_success":
                    return 200, h, b""
                if self.fault == "unrelated_conflict":
                    return 409, {**h, "x-ms-error-code": "SharingViolation"}, b""
                if self.fault == "changed_tag":
                    self.tags[name] = '"changed"'
                if self.fault == "corrupted_destination":
                    self.remote[name] = b"C"*len(self.x)
                if self.fault == "lost_source":
                    self.remote.pop(source)
                return 409, {**h, "x-ms-error-code": "ResourceAlreadyExists"}, b""
            self.remote[name] = self.remote.pop(source)
            self.tags[name] = self.tags.pop(source)
            return 200, h, b""
        if name not in self.remote:
            return 404, {**h, "x-ms-error-code": "ResourceNotFound"}, b""
        data = self.remote[name]
        h.update(etag=self.tags[name], **{"content-length": str(len(data))})
        if method == "HEAD":
            return 200, h, b""
        self.assertEqual(method, "GET")
        start, end = map(int, headers["x-ms-range"][6:].split("-"))
        part = data[start:end+1]
        self.assertEqual(len(part), limit)
        return 206, {**h, "content-range": f"bytes {start}-{end}/{len(data)}", "content-md5": md5(part)}, part

    def execute(self, **kw):
        sources = [(io.BytesIO(x), len(x), hashlib.sha256(x).hexdigest()) for x in (self.x,self.y)]
        args = dict(authority="testaccount.file.core.windows.net",
                    names=(self.a,self.b,self.final), sources=sources,
                    request=self.request, persist=lambda r:self.journal.append(copy.deepcopy(r)), guard=lambda:None)
        args.update(kw)
        return p.publish_collision_control(**args)

    def test_success(self):
        q = self.execute()
        self.assertTrue(q["accepted"])
        self.assertFalse(q["immutable_retention_verified"])
        self.assertFalse(q["retry_authorized"])
        self.assertEqual(self.remote,{self.final:self.x,self.b:self.y})
        self.assertEqual(len(q["requests"]),19)
        self.assertEqual(len(self.journal),39)
        for i,event in enumerate(q["requests"]):
            self.assertIsNone(self.journal[2*i]["requests"][-1]["response"])
            self.assertEqual(self.journal[2*i+1]["requests"][-1],event)

    def test_collision_failures(self):
        for fault in ("timeout","unexpected_success","unrelated_conflict","changed_tag","corrupted_destination","lost_source"):
            with self.subTest(fault=fault):
                self.setUp()
                self.fault=fault
                with self.assertRaises((TransportError,TimeoutError)):
                    self.execute()
                self.assertFalse(self.journal[-1]["accepted"])

    def test_existing_destination(self):
        self.remote[self.final]=b"previous"
        self.tags[self.final]='"existing"'
        with self.assertRaises(TransportError):
            self.execute()
        self.assertEqual(len(self.calls),1)
        self.assertEqual(self.remote[self.final],b"previous")

    def test_invalid_scope(self):
        for kw in ({"authority":"evil.example"},{"names":(self.a,self.b,"../qc-backup/file.age")},
                   {"names":(self.a,self.a,self.final)}):
            with self.assertRaises(TransportError):
                self.execute(**kw)
        self.assertEqual(self.calls,[])

    def test_guard_failure_before_first_rename(self):
        count=0
        def guard():
            nonlocal count
            count+=1
            if count==5:
                raise TransportError("closed gate check failed")
        with self.assertRaises(TransportError):
            self.execute(guard=guard)
        self.assertEqual(len(self.calls),4)
        self.assertEqual(self.remote,{self.a:self.x,self.b:self.y})


if __name__=="__main__":
    unittest.main(verbosity=2)
