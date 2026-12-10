"""Review-only FileREST multi-range transport core. No credentials or live CLI.

Caller supplies authenticated request, durable journal and closed-gate check.
Only synthetic canary names are permitted in this first review increment.
Create File is NOT atomic create-if-absent. No retry, delete or resume.
"""
import base64
import hashlib
import re
import uuid

CHUNK = 4 * 1024 * 1024
LIMIT = 64 * 1024 * 1024
NAME = re.compile(r"[0-9a-f-]{36}-rest-multirange-canary\.age")
SHARE = "qc-delivery-canary"


class TransportError(ValueError):
    pass


def require(ok, message):
    if not ok:
        raise TransportError(message)


def md5(data):
    return base64.b64encode(hashlib.md5(data, usedforsecurity=False).digest()).decode("ascii")


def transfer(source, size, expected_sha, name, request, persist, guard, chunk=CHUNK):
    """Stream a seekable synthetic ciphertext through an injected REST transport.

    request(method, path, headers, body, limit) -> (status, lowercase headers, bytes).
    The caller binds the HTTPS authority, token, version and backup intent.
    persist(record) must durably journal each intent before any remote write.
    A failed run is not resumable by this function.
    """
    require(type(size) is int and 0 < size <= LIMIT, "invalid size")
    require(type(chunk) is int and 1024 * 1024 <= chunk <= CHUNK, "invalid range size")
    require(re.fullmatch(r"[0-9a-f]{64}", expected_sha) is not None, "invalid digest")
    require(NAME.fullmatch(name) is not None and str(uuid.UUID(name[:36])) == name[:36],
            "synthetic UUID filename required")
    path = "/" + SHARE + "/" + name
    # Bind complete input before first mutation; bounded reads only.
    source.seek(0)
    h = hashlib.sha256()
    remaining = size
    while remaining:
        data = source.read(min(chunk, remaining))
        require(len(data) == min(chunk, remaining), "short source")
        h.update(data)
        remaining -= len(data)
    require(not source.read(1) and h.hexdigest() == expected_sha, "source mismatch")
    source.seek(0)
    record = {"schema": "qc-filerest-multirange-review-v1", "name": name,
              "bytes": size, "sha256": expected_sha, "accepted": False,
              "atomic_no_overwrite": False, "ranges": [], "requests": []}

    def call(label, method, suffix="", headers=None, body=None, limit=65536):
        guard()
        cid = str(uuid.uuid4())
        record["phase"] = label + "_intent"
        record["client_request_id"] = cid
        event = {"operation": label, "client_request_id": cid, "response": None}
        record["requests"].append(event)
        persist(record)
        status, response, result = request(method, path + suffix,
            {**(headers or {}), "x-ms-client-request-id": cid}, body, limit)
        record["last_response"] = {"status": status, "request_id": response.get("x-ms-request-id"),
                                   "error_code": response.get("x-ms-error-code")}
        event["response"] = dict(record["last_response"])
        record["phase"] = label + "_response"
        persist(record)
        require(len(result) <= limit, "oversize response")
        return status, response, result

    status, headers, _ = call("absence", "HEAD")
    require(status == 404 and headers.get("x-ms-error-code") in ("ResourceNotFound", "FileNotFound"),
            "absence not established")
    status, _, _ = call("create", "PUT", headers={
        "x-ms-type": "file", "x-ms-content-length": str(size),
        "Content-Length": "0", "x-ms-file-attributes": "None",
        "x-ms-file-creation-time": "now", "x-ms-file-last-write-time": "now",
        "x-ms-file-permission": "inherit"}, body=b"")
    require(status == 201, "create failed")
    sent = hashlib.sha256()
    for start in range(0, size, chunk):
        count = min(chunk, size-start)
        data = source.read(count)
        require(len(data) == count, "source truncated")
        sent.update(data)
        end = start + count - 1
        row = {"start": start, "end": end, "sha256": hashlib.sha256(data).hexdigest(),
               "written": False}
        record["ranges"].append(row)
        status, headers, _ = call("range", "PUT", "?comp=range", {
            "x-ms-range": f"bytes={start}-{end}", "x-ms-write": "update",
            "Content-Length": str(count), "Content-MD5": md5(data)}, data)
        require(status == 201, "range upload failed")
        row["written"] = True
        persist(record)
    require(not source.read(1) and sent.hexdigest() == expected_sha, "source changed")
    received = hashlib.sha256()
    etag = None
    for row in record["ranges"]:
        start, end = row["start"], row["end"]
        count = end-start+1
        status, headers, data = call("readback", "GET", headers={
            "x-ms-range": f"bytes={start}-{end}",
            "x-ms-range-get-content-md5": "true"}, limit=count)
        require(status == 206 and len(data) == count
                and headers.get("content-range") == f"bytes {start}-{end}/{size}"
                and headers.get("content-md5") == md5(data)
                and hashlib.sha256(data).hexdigest() == row["sha256"], "range readback mismatch")
        current = headers.get("etag")
        require(isinstance(current, str) and bool(current) and (etag is None or current == etag),
                "readback ETag changed")
        etag = current
        received.update(data)
        row["readback_verified"] = True
        persist(record)
    guard()
    require(received.hexdigest() == expected_sha, "whole file mismatch")
    record["accepted"] = True
    record["phase"] = "verified"
    record["readback_sha256"] = received.hexdigest()
    persist(record)
    return record
