"""Review-only synthetic publication contract, extracted from the R13 experiment.

No live CLI, credentials, upload, retry, delete or operational archive support.
Caller must bind the authenticated HTTPS transport to the supplied authority,
independently establish accepted staging evidence, and persist journal snapshots
durably. This tests a non-replacing rename, not immutable storage.
"""
import hashlib
import re
import uuid
from filerest_multirange import CHUNK, LIMIT, SHARE, md5, require

STAGE = "-rest-multirange-canary.age"
FINAL = "-rest-published-canary.age"
MISSING = {"ResourceNotFound", "FileNotFound"}
CONFLICT = {"ResourceAlreadyExists", "FileAlreadyExists", "RenameCannotOverwriteDestinationFile"}


def valid(name, suffix):
    try:
        return isinstance(name, str) and name[36:] == suffix and str(uuid.UUID(name[:36])) == name[:36]
    except ValueError:
        return False


def publish_collision_control(authority, names, sources, request, persist, guard):
    """Exercise two verified staged synthetic sources and a fresh final name.

    sources is a pair of (seekable ciphertext, byte count, expected SHA-256).
    request(method, path, headers, body, limit) returns status, lowercase
    headers and bytes. The caller must enforce the exact reserved paths and
    no-replacement headers independently; no retries or redirect following.
    """
    require(isinstance(authority, str) and re.fullmatch(r"[a-z0-9]{3,24}\.file\.core\.windows\.net", authority),
            "invalid storage authority")
    a, b, final = names
    require(valid(a, STAGE) and valid(b, STAGE) and valid(final, FINAL)
            and len(set(names)) == 3, "invalid reserved names")
    def path(name):
        return "/" + SHARE + "/" + name
    def pin(source):
        stream, size, digest = source
        require(type(size) is int and 0 < size <= LIMIT
                and isinstance(digest, str) and re.fullmatch(r"[0-9a-f]{64}", digest), "invalid source")
        stream.seek(0)
        whole = hashlib.sha256()
        ranges = []
        for start in range(0, size, CHUNK):
            count = min(CHUNK, size-start)
            data = stream.read(count)
            require(len(data) == count, "short source")
            whole.update(data)
            ranges.append(hashlib.sha256(data).hexdigest())
        require(not stream.read(1) and whole.hexdigest() == digest, "source mismatch")
        return size, digest, ranges
    first, second = [pin(s) for s in sources]
    require(first[1] != second[1], "controls must differ")
    report = {"schema": "qc-filerest-publication-review-v1", "names": list(names),
              "source_bytes": [first[0], second[0]], "source_sha256": [first[1], second[1]],
              "requests": [], "accepted": False, "retry_authorized": False,
              "immutable_retention_verified": False}
    ids = set()
    def call(label, method, name, headers=None, body=None, limit=65536, rename=False):
        guard()
        cid = str(uuid.uuid4())
        event = {"operation": label, "method": method, "name": name,
                 "client_request_id": cid, "response": None}
        report["requests"].append(event)
        persist(report)
        status, h, data = request(method, path(name) + ("?comp=rename" if rename else ""),
                                   {**(headers or {}), "x-ms-client-request-id": cid}, body, limit)
        rid = h.get("x-ms-request-id")
        event["response"] = {"status": status, "request_id": rid, "code": h.get("x-ms-error-code")}
        persist(report)
        require(isinstance(rid, str) and re.fullmatch(r"[0-9a-fA-F-]{36}", rid)
                and rid not in ids, "invalid request correlation")
        ids.add(rid)
        require(len(data) <= limit, "oversize response")
        return status, h, data
    def absent(label, name):
        status, h, _ = call(label, "HEAD", name)
        require(status == 404 and h.get("x-ms-error-code") in MISSING, "absence not established")
    def exact(label, name, pinned):
        size, digest, expected = pinned
        status, h, _ = call(label+"_head", "HEAD", name)
        tag = h.get("etag")
        require(status == 200 and h.get("content-length") == str(size)
                and isinstance(tag, str) and bool(tag), "HEAD mismatch")
        whole = hashlib.sha256()
        for i, start in enumerate(range(0, size, CHUNK)):
            count = min(CHUNK, size-start)
            end = start+count-1
            status, h, data = call(label+"_range", "GET", name,
                {"x-ms-range": f"bytes={start}-{end}", "x-ms-range-get-content-md5": "true"}, limit=count)
            require(status == 206 and len(data) == count and h.get("etag") == tag
                    and h.get("content-range") == f"bytes {start}-{end}/{size}"
                    and h.get("content-md5") == md5(data)
                    and hashlib.sha256(data).hexdigest() == expected[i], "readback mismatch")
            whole.update(data)
        require(whole.hexdigest() == digest, "whole ciphertext mismatch")
        return tag
    def rename(label, source):
        return call(label, "PUT", final, {
            "x-ms-file-rename-source": "https://" + authority + path(source),
            "x-ms-file-rename-replace-if-exists": "false", "Content-Length": "0"},
            b"", rename=True)
    absent("final_absent", final)
    exact("stage_a_before", a, first)
    status, _, _ = rename("publish", a)
    require(status == 200, "publication rename failed")
    absent("stage_a_absent", a)
    tag = exact("published_before_collision", final, first)
    exact("stage_b_before_collision", b, second)
    status, h, _ = rename("collision", b)
    require(status == 409 and h.get("x-ms-error-code") in CONFLICT, "expected collision not established")
    require(exact("published_after_collision", final, first) == tag, "destination version changed")
    exact("stage_b_after_collision", b, second)
    guard()
    report.update(accepted=True, publication_verified=True, collision_rejected=True,
                  published_unchanged=True, collision_source_preserved=True)
    persist(report)
    return report
