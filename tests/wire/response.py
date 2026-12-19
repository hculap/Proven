"""Strict response checks. Missing fields, extras and type coercion are failures."""

from __future__ import annotations

import json
import re
from hashlib import sha256

from .corpus import Case


class Mismatch(AssertionError):
    """The executable's observations differ from the expected behavior."""


def require(condition: bool, message: str) -> None:
    if not condition:
        raise Mismatch(message)


def _unique(pairs: list[tuple]) -> dict:
    obj = {}
    for key, value in pairs:
        require(key not in obj, f"duplicate JSON key {key!r}")
        obj[key] = value
    return obj


def check_response(case: Case, raw: bytes) -> bytes:
    """Check a complete HTTP/1.1 reply up to connection close and return its body."""
    head, sep, body = raw.partition(b"\r\n\r\n")
    require(bool(sep), "missing CRLF header separator")
    status, *lines = head.split(b"\r\n")
    match = re.fullmatch(rb"HTTP/1\.1 ([1-5][0-9]{2}) [\x20-\x7e\t\x80-\xff]*", status)
    require(bool(match), f"malformed status {status!r}")
    require(int(match[1]) == case.status, f"expected {case.status}, got {status!r}")

    headers = {}
    for line in lines:
        name, colon, value = line.partition(b":")
        require(
            bool(colon and re.fullmatch(rb"[!#$%&'*+.^_`|~a-zA-Z0-9-]+", name)),
            f"malformed response header {line!r}",
        )
        require(
            bool(re.fullmatch(rb"[\t\x20-\x7e\x80-\xff]*", value)),
            f"control bytes in response header {line!r}",
        )
        key = name.lower()
        if key in {b"connection", b"content-type", b"content-length", b"allow"}:
            require(key not in headers, f"duplicate response header {key!r}")
        headers[key] = value.strip(b" \t")
    require(headers.get(b"connection", b"").lower() == b"close", "expected Connection: close")
    require(
        headers.get(b"content-type", b"").lower() == b"application/json",
        "expected Content-Type: application/json",
    )
    require(b"transfer-encoding" not in headers, "response used transfer encoding")
    if case.allow is not None:
        require(headers.get(b"allow") == case.allow.encode(), f"expected Allow: {case.allow}")
    if case.head:
        require(not body and b"content-length" not in headers, "body or Content-Length on HEAD")
        return body

    length = headers.get(b"content-length", b"")
    require(
        length.isdigit() and (length.lstrip(b"0") or b"0") == str(len(body)).encode(),
        f"Content-Length {length!r} does not describe {len(body)} bytes",
    )
    if isinstance(case.body, bytes):
        require(case.body == body, f"OpenAPI bytes differ, received SHA-256 {sha256(body).hexdigest()}")
    else:
        try:
            actual = json.loads(body.decode("utf-8"), object_pairs_hook=_unique)
        except (ValueError, RecursionError) as exc:
            raise Mismatch(f"invalid JSON response ({exc})") from exc
        # Python considers True == 1 and 1.0 == 1. Preserve all scalar types.
        require(
            isinstance(actual, dict)
            and actual.keys() == case.body.keys()
            and all(type(actual[k]) is type(v) and actual[k] == v for k, v in case.body.items()),
            f"expected {case.body!r}, got {actual!r}",
        )
    return body
