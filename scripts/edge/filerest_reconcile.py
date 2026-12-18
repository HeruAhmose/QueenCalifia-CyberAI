"""Read-only reconciliation of a bounded synthetic FileREST attempt.

The caller must pin the local attempt, source ciphertext and journal independently.
No write, deletion, retry, adoption or promotion of a remote object is authorized.
A matching observation is not immutable retention or proof of who wrote the file.
"""
import hashlib
import re
import uuid
from filerest_multirange import CHUNK, LIMIT, NAME, SHARE, md5, require


def observe(source, size, expected_sha, name, request, guard, chunk=CHUNK):
    require(type(size) is int and 0 < size <= LIMIT, "invalid size")
    require(type(chunk) is int and 1024*1024 <= chunk <= CHUNK, "invalid range size")
    require(re.fullmatch(r"[0-9a-f]{64}", expected_sha) is not None, "invalid digest")
    require(NAME.fullmatch(name) is not None and str(uuid.UUID(name[:36])) == name[:36],
            "synthetic UUID filename required")
    source.seek(0)
    expected = []
    h = hashlib.sha256()
    for start in range(0, size, chunk):
        count = min(chunk, size-start)
        data = source.read(count)
        require(len(data) == count, "short source")
        h.update(data)
        expected.append(hashlib.sha256(data).hexdigest())
    require(not source.read(1) and h.hexdigest() == expected_sha, "source mismatch")
    path = "/" + SHARE + "/" + name
    report = {"schema": "qc-filerest-reconciliation-v1", "name": name,
              "expected_bytes": size, "expected_sha256": expected_sha,
              "state": "unverified", "requests": [], "ranges": [],
              "cloud_write": False, "retry_authorized": False, "adoption_authorized": False}

    def call(method, headers, limit):
        guard()
        cid = str(uuid.uuid4())
        status, response, data = request(method, path, {**headers, "x-ms-client-request-id": cid}, None, limit)
        report["requests"].append({"method": method, "client_request_id": cid,
            "status": status, "request_id": response.get("x-ms-request-id"),
            "error_code": response.get("x-ms-error-code")})
        require(len(data) <= limit, "oversize response")
        return status, response, data

    status, headers, _ = call("HEAD", {}, 65536)
    if status == 404 and headers.get("x-ms-error-code") in ("ResourceNotFound", "FileNotFound"):
        report["state"] = "absent_at_observation"
    elif status == 200:
        length = headers.get("content-length", "")
        tag = headers.get("etag")
        if not isinstance(length, str) or not re.fullmatch(r"[0-9]{1,20}", length) or not isinstance(tag, str) or not tag:
            return report
        report["observed_bytes"] = int(length)
        if int(length) != size:
            report["state"] = "divergent_size"
            return report
        received = hashlib.sha256()
        for i, start in enumerate(range(0, size, chunk)):
            count = min(chunk, size-start)
            end = start+count-1
            status, headers, data = call("GET", {"x-ms-range": f"bytes={start}-{end}",
                       "x-ms-range-get-content-md5": "true"}, count)
            if (status != 206 or len(data) != count or headers.get("etag") != tag
                or headers.get("content-range") != f"bytes {start}-{end}/{size}"
                or headers.get("content-md5") != md5(data)):
                return report
            digest = hashlib.sha256(data).hexdigest()
            received.update(data)
            report["ranges"].append({"start": start, "end": end, "matches": digest == expected[i]})
        guard()
        report["observed_sha256"] = received.hexdigest()
        report["state"] = ("exact_at_observation" if received.hexdigest() == expected_sha
                           and all(r["matches"] for r in report["ranges"]) else "divergent_content")
    guard()
    return report
