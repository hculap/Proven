"""Public examples and raw requests for the non-inventory G7 wire fixture."""

from __future__ import annotations

import json
from collections.abc import Iterator
from copy import deepcopy
from dataclasses import dataclass

from wire.corpus import HOST, MEDIA, frame, post, request
from wire.response import require

from .expect import ERRORS, LIMITS, MODES, canonical, decoded, fields

BASE = {
    "text": "memo", "active": True, "delta": -17, "offset": -9007199254740993,
    "serial": 123, "counter": 9007199254740993, "mode": "ready", "revision": 23,
    "samples": [1, -3, 0],
    "detail": {"note": "reply", "enabled": False, "marks": [-2, 4]},
}
POST = b"POST /echo HTTP/1.1"
NUMBER_PATHS = ("delta", "offset", "serial", "counter", "revision", "samples[]", "detail.marks[]")


@dataclass(frozen=True)
class Vector:
    name: str
    wire: bytes
    status: int
    body: dict | bytes
    field: str | None = None
    allow: str | None = None
    operation: str | None = "echo"

    @property
    def head(self) -> bool:
        return self.wire.startswith(b"HEAD ")

    @property
    def payload(self) -> bytes:
        return self.wire.partition(b"\r\n\r\n")[2]


def _echo(name: str, expected: dict, raw: bytes | None = None) -> Vector:
    return Vector(name, post(canonical(expected) if raw is None else raw, target=b"/echo"), 200, expected)


def _error(name: str, raw: bytes, field: str | None = None, *, malformed: bool = False) -> Vector:
    error = "invalid_json_profile" if malformed else "invalid_input"
    return Vector(name, post(raw, target=b"/echo"), 400 if malformed else 422, {"error": error}, field)


def _change(path: str, value, *, omit: bool = False) -> dict:
    obj = deepcopy(BASE)
    parent = obj
    *prefix, key = path.split(".")
    for step in prefix:
        parent = parent[step]
    if omit:
        del parent[key]
    elif key.endswith("[]"):
        parent[key[:-2]][0] = value
    else:
        parent[key] = value
    return obj


def _token(key: str, literal: bytes) -> bytes:
    """Replace one complete field token so malformed numbers/strings stay raw."""
    pieces = key.removesuffix("[]").split(".")
    current = BASE
    for part in pieces:
        current = current[part]
    marker = canonical(pieces[-1]) + b":"
    old = marker + canonical(current)
    raw = canonical(BASE)
    require(raw.count(old) == 1, f"ambiguous token marker for {key}")
    if key.endswith("[]"):
        literal = b"[" + b",".join([literal, *map(canonical, current[1:])]) + b"]"
    return raw.replace(old, marker + literal)


def _success() -> Iterator[Vector]:
    yield _echo("identity", BASE)
    yield _echo("revision-absent", _change("revision", None, omit=True))
    yield _echo("mode-busy", _change("mode", "busy"))
    yield _echo("active-false", _change("active", False))
    yield _echo("detail-enabled", _change("detail.enabled", True))
    yield _echo("nested-escapes", _change("detail.note", "🍒\0\n"),
                _token("detail.note", br'"\ud83c\udf52\u0000\n"'))
    yield _echo("alternate", {
        "text": "", "active": False, "delta": 31, "offset": 42,
        "serial": 0, "counter": 0, "mode": "busy",
        "samples": [], "detail": {"note": "", "enabled": True, "marks": []},
    })
    for name in ("text", "detail.note"):
        for label, text in (("ascii", "x" * 256), ("utf8", "é" * 128), ("astral", "🗺" * 64),
                            ("combining", "Café/Cafe\u0301"), ("punctuation", "«Łódź»\n海")):
            yield _echo(f"{name}-{label}", _change(name, text))
    for label, literal, expected in (
        ("escapes", br'"\"\\\/\b\f\n\r\t\u0000"', '"\\/\b\f\n\r\t\0'),
        ("pair", br'"\uD83C\uDF3D"', "🌽"),
        ("upper-surrogate-bound", br'"\udbff\udfff"', "\U0010ffff"),
        ("lower-surrogate-bound", br'"\ud800\udc00"', "\U00010000"),
        ("escaped-256", b'"' + br'\u00e9' * 128 + b'"', "é" * 128),
    ):
        yield _echo(label, _change("text", expected), _token("text", literal))
    raw = canonical(BASE).replace(b'"text":', br'"t\u0065xt":').replace(b'"ready"', br'"r\u0065ady"')
    yield _echo("escaped-key-and-enum", BASE, b"\r\n " + raw + b"\t ")
    yield _echo("descending-keys", BASE, json.dumps(dict(reversed(BASE.items()))).encode())
    yield _echo("max-body", BASE, canonical(BASE).ljust(1024, b" "))

    for path, spec in fields().items():
        if isinstance(spec, dict) and "list" in spec:
            n = spec["max"]
            yield _echo(f"{path}-full", _change(path, [i % 3 - 1 for i in range(n)]))
            continue
        kind = spec["optional"] if isinstance(spec, dict) else spec
        if kind in LIMITS:
            lo, hi = LIMITS[kind]
            for label, value in (("min", lo), ("zero", 0), ("max", hi)):
                yield _echo(f"{path}-{label}", _change(path, value))


def _field_failures() -> Iterator[Vector]:
    for path, spec in fields().items():
        if not path.endswith("[]") and not (isinstance(spec, dict) and "optional" in spec):
            yield _error(f"{path}-missing", canonical(_change(path, None, omit=True)), path)
        yield _error(f"{path}-null", canonical(_change(path, None)), path)
        if isinstance(spec, dict) and "list" in spec:
            yield _error(f"{path}-overflow", canonical(_change(path, [1] * (spec["max"] + 1))), path)
            yield _error(f"{path}-object", canonical(_change(path, {})), path)
            continue
        kind = spec["optional"] if isinstance(spec, dict) else spec
        if kind in LIMITS:
            lo, hi = LIMITS[kind]
            for label, value in (("low", lo - 1), ("high", hi + 1), ("quoted", "1"), ("bool", True)):
                yield _error(f"{path}-{label}", canonical(_change(path, value)), path)
        elif kind == "string":
            for label, value in (("number", 0), ("long", "a" * 257), ("wide", "é" * 128 + "a")):
                yield _error(f"{path}-{label}", canonical(_change(path, value)), path)
        elif kind == "bool":
            yield _error(f"{path}-integer", canonical(_change(path, 1)), path)
            yield _error(f"{path}-string", canonical(_change(path, "false")), path)
        elif kind == "Mode":
            for label, value in (("case", "READY"), ("other", "offline"), ("ordinal", 0)):
                yield _error(f"{path}-{label}", canonical(_change(path, value)), path)
        elif kind == "Detail":
            yield _error("detail-array", canonical(_change(path, [])), path)
        else:
            raise ValueError(f"No independent negative expectations for {path}")


def _profile_failures() -> Iterator[Vector]:
    raw = canonical(BASE)
    for name, body in (
        ("unknown", canonical({**BASE, "extra": 1})),
        ("unknown-nested", canonical(_change("detail.extra", "x"))),
        ("duplicate", raw[:-1] + b',"text":"memo"}'),
        ("duplicate-decoded", raw[:-1] + br',"t\u0065xt":"after"}'),
        ("duplicate-nested", raw.replace(b'"enabled":', br'"en\u0061bled":true,"enabled":')),
        ("unknown-duplicate", raw[:-1] + br',"x":1,"\u0078":1}'),
        ("array-root", b"[]"), ("scalar-root", b"true"), ("null-root", b"null"),
        ("over-depth", _token("samples", b"[" * 8 + b"1" + b"]" * 8)),
        ("long-integer", _token("counter", b"9" * 200)),
        ("escaped-overflow", _token("text", b'"' + br'\u00e9' * 128 + b'a"')),
        ("unpaired-high", _token("text", br'"\ud800"')),
        ("unpaired-low", _token("text", br'"\udc00"')),
        ("wrong-order", _token("text", br'"\udfff\udbff"')),
        ("wrong-pair", _token("text", br'"\ud800\u0000"')),
        ("nested-unpaired", _token("detail.note", br'"\ud800"')),
    ):
        yield _error(name, body)
    for key in NUMBER_PATHS:
        for name, token in (("negative-zero", b"-0"), ("fraction", b"1.0"), ("exponent", b"1e0")):
            yield _error(f"{key}-{name}", _token(key, token))
    for name, body in (
        ("empty", b""), ("truncated", raw[:-1]), ("trailing", raw + b"{}"),
        ("trailing-comma", raw[:-1] + b",}"), ("empty-number", _token("offset", b"")),
        ("overflow-junk", _token("counter", b"9" * 100 + b"x")),
        ("unknown-trailing", raw[:-1] + b',"unexpected":true}x'),
        ("duplicate-trailing", raw[:-1] + b',"text":"memo"}x'),
        ("bad-after-depth", _token("samples", b"[" * 8 + b"1" + b"]" * 8) + b"x"),
        ("nested-truncated-utf8", _token("detail.note", b'"\xf0\x9f"')),
        ("malformed-key-escape", raw.replace(b'"text":', br'"t\u06ext":')),
        ("bad-escape", _token("text", br'"\x41"')),
        ("truncated-escape", _token("text", br'"\u123"')),
        ("control", _token("text", b'"line\nbreak"')),
        ("unescaped-nul", _token("text", b'"\x00"')),
        ("invalid-byte", _token("text", b'"\xff"')),
        ("invalid-continuation", _token("text", b'"\xc3("')),
        ("overlong-utf8", _token("text", b'"\xc0\x80"')),
        ("encoded-surrogate", _token("text", b'"\xed\xa0\x80"')),
        ("above-unicode", _token("text", b'"\xf4\x90\x80\x80"')),
        ("truncated-utf8", _token("text", b'"\xf0\x9f"')),
        ("invalid-key-utf8", raw.replace(b'"text":', b'"\xff":')),
    ):
        yield _error(name, body, malformed=True)
    for key in NUMBER_PATHS:
        for name, token in (("plus", b"+1"), ("leading-zero", b"01"), ("leading-negative", b"-01")):
            yield _error(f"{key}-{name}", _token(key, token), malformed=True)


def _protocol() -> Iterator[Vector]:
    raw = canonical(BASE)
    wire = post(raw, target=b"/echo")
    length = b"Content-Length: " + str(len(raw)).encode()
    pad = 8192 - wire.index(b"\r\n\r\n") - 4 - len(b"\r\nX-Pad: ")
    large = wire.replace(b"\r\n\r\n", b"\r\nX-Pad: " + b"a" * pad + b"\r\n\r\n", 1)
    yield Vector("max-headers", large, 200, BASE)
    yield Vector("charset", post(raw, target=b"/echo", media=MEDIA + b"; charset=utf-8"), 200, BASE)
    for label, broken, code, error in (
        ("missing-host", frame(POST, [MEDIA, length], raw), 400, "bad_request"),
        ("duplicate-length", frame(POST, [HOST, MEDIA, length, length], raw), 400, "bad_request"),
        ("duplicate-type", frame(POST, [HOST, MEDIA, MEDIA, length], raw), 400, "bad_request"),
        ("transfer-encoding", frame(POST, [HOST, MEDIA, length, b"Transfer-Encoding: chunked"], raw),
         400, "bad_request"),
        ("expect", frame(POST, [HOST, MEDIA, length, b"Expect: 100-continue"], raw), 400, "bad_request"),
        ("get-body", frame(b"GET /echo HTTP/1.1", [HOST, length], raw), 400, "bad_request"),
        ("unknown", request("GET", "/missing"), 404, "route_not_found"),
        ("missing-length", frame(POST, [HOST, MEDIA]), 411, "length_required"),
        ("oversized", post(raw.ljust(1025), target=b"/echo"), 413, "body_too_large"),
        ("media", post(raw, target=b"/echo", media=b"Content-Type: text/plain"), 415, "unsupported_media_type"),
        ("query", post(raw, target=b"/echo?other=1"), 422, "invalid_input"),
        ("headers", large.replace(b"X-Pad: ", b"X-Pad: x", 1), 431, "headers_too_large"),
    ):
        yield Vector("transport-" + label, broken, code, {"error": error},
                     operation="echo" if code in {415, 422} else None)
    for method in ("GET", "HEAD"):
        yield Vector(f"method-{method}", request(method, "/echo"), 405, {"error": "method_not_allowed"},
                     allow="POST", operation=None)


def vectors() -> list[Vector]:
    return [*_success(), *_field_failures(), *_profile_failures(), *_protocol()]


def _field_values(value: dict, path: str) -> list:
    for segment in path.removesuffix("[]").split("."):
        if segment not in value:
            return []
        value = value[segment]
    return value if path.endswith("[]") else [value]


def _isolated_change(case: Vector) -> bytes | None:
    """Prove each tagged input differs from BASE in the selected slot alone."""
    data = decoded(case.payload)
    path = case.field
    require(path in fields(), f"{case.name}: unknown field {path}")
    values = _field_values(data, path)
    require(values or not path.endswith("[]"), f"{case.name}: missing list element")
    value = values[0] if values else None
    expected = _change(path, value, omit=not values)
    require(canonical(data) == canonical(expected) != canonical(BASE), f"{case.name}: wrong field mutation")
    return canonical(value) if values else None


def coverage(cases: list[Vector]) -> dict:
    """Check that the protected suite actually exercises each declared field."""
    require(len({x.name for x in cases}) == len(cases), "duplicate case name")
    require({x.operation for x in cases if x.operation} == {"echo"}, "missing or untested operation")
    successes = []
    failing_fields = {}
    for case in cases:
        if case.status == 200:
            require(case.operation == "echo" and case.wire.startswith(POST + b"\r\n")
                    and len(case.payload) <= 1024, case.name)
            require(canonical(decoded(case.payload)) == canonical(case.body), f"{case.name}: inconsistent echo")
            successes.append(case.body)
        elif case.status in (400, 422) and case.body["error"] != "bad_request":
            require(len(case.payload) <= 1024, f"{case.name}: body would mask validation error")
            if case.field:
                require(case.status == 422 and case.operation == "echo"
                        and case.wire.startswith(POST + b"\r\n"), f"{case.name}: wrong negative route")
                failing_fields.setdefault(case.field, set()).add(_isolated_change(case))
    projection = fields()
    require(failing_fields.keys() == projection.keys(), "missing negative field coverage")
    evidence = {}
    for path, spec in projection.items():
        groups = [_field_values(body, path) for body in successes]
        seen = [item for group in groups for item in group]
        require(bool(seen), f"{path}: missing positive coverage")
        bad = failing_fields[path]
        evidence[path] = {"acceptedMessages": sum(bool(group) for group in groups), "distinctRejections": len(bad)}
        require(b"null" in bad, f"{path}: untested explicit null")
        optional = isinstance(spec, dict) and "optional" in spec
        if not optional and not path.endswith("[]"):
            require(None in bad, f"{path}: untested omission")
        if isinstance(spec, dict) and "list" in spec:
            require({0, spec["max"]} <= {len(value) for value in seen}, f"{path}: untested array length")
            require(canonical([1] * (spec["max"] + 1)) in bad, f"{path}: untested array overflow")
            continue
        if optional:
            require([] in groups, f"{path}: absent optional not tested")
            spec = spec["optional"]
        if spec in LIMITS:
            lo, hi = LIMITS[spec]
            require(all(type(value) is int for value in seen) and {lo, hi} <= set(seen),
                    f"{path}: missing numeric boundary")
            require({canonical(lo - 1), canonical(hi + 1)} <= bad, f"{path}: missing integer overflow")
        if spec == "Mode":
            require(set(seen) == set(MODES), "untested enum")
            require({b'"READY"', b'"offline"'} <= bad, "untested invalid enum")
        if spec == "bool":
            require({canonical(x) for x in seen} == {b"true", b"false"}, f"{path}: untested boolean")
            require(b"1" in bad, f"{path}: untested boolean coercion")
        if spec == "string":
            require({0, 256} <= {len(x.encode()) for x in seen}, f"{path}: untested string boundary")
            require(canonical("é" * 128 + "a") in bad, f"{path}: missing UTF-8 byte limit")
    for code, errors in ERRORS.items():
        require({x.body["error"] for x in cases if x.status == int(code)} == set(errors),
                f"{code}: untested response variant")
    return {"vectors": len(cases), "valid": len(successes), "fieldPaths": sorted(projection),
            "fieldTests": evidence, "operationIds": ["echo"]}
