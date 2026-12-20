"""Private examples fixed by operation intent. They contain no application code."""

from dataclasses import dataclass

from support import packed


@dataclass(frozen=True)
class Probe:
    label: str
    wire: bytes
    status: int
    result: dict | bytes | None
    allow: str | None = None


def request(method, path, body=b"", *, media="application/json", length=True, extra=()):
    lines = [f"{method} {path} HTTP/1.1", "Host: 127.0.0.1:8080", "Connection: close"]
    if body or method == "POST":
        if length:
            lines.append(f"Content-Length: {len(body)}")
        if media:
            lines.append("Content-Type: " + media)
    return ("\r\n".join([*lines, *extra]) + "\r\n\r\n").encode("ascii") + body


def get(path, result):
    return Probe(path, request("GET", path), 200, result)


def post(path, body, result, **headers):
    raw = body if isinstance(body, bytes) else packed(body)
    return Probe(path, request("POST", path, raw, **headers), 200, result)


def error(method, path, status, code, body=b"", *, allow=None, **headers):
    raw = body if isinstance(body, bytes) else packed(body)
    return Probe(f"{path} {code}", request(method, path, raw, **headers),
                 status, None if method == "HEAD" else {"error": code}, allow)


def invalid(path, raw):
    return error("POST", path, 422, "invalid_input", raw)


def bad_post(path, good):
    yield error("GET", path, 405, "method_not_allowed", allow="POST")
    yield error("HEAD", path, 405, "method_not_allowed", allow="POST")
    yield error("POST", path, 411, "length_required", length=False)
    yield error("POST", path, 415, "unsupported_media_type", good, media="text/plain")
    yield error("POST", path, 413, "body_too_large", b" " * 1025)
    yield invalid(path + "?unrecognized=0", good)
    for raw in (b"", b"{", b'{"a":+2}', b'{"a":02}', b'{"a":"\xff"}', b"{}{}"):
        yield error("POST", path, 400, "invalid_json_profile", raw)
    for raw in (b"[]", b"null", b'{"extra":1}', b'{"a":0,"a":0}'):
        yield invalid(path, raw)


def wrong_number(path, field, other=b""):
    key = packed(field)
    for value in (b"-1", b"4294967296", b"9" * 100, b"true", b"null", b'"1"', b"1e0", b"1.0", b"[]"):
        yield invalid(path, b"{" + other + key + b":" + value + b"}")
    yield invalid(path, b"{}")
    yield invalid(path, b"{" + other + key + b":1," + key + b":1}")
    yield invalid(path, b"{" + other + key + b':1,"extra":2}')


def ready(version):
    for path, obj in [("/ready", {"ready": True})] + ([("/version", {"version": 1})] if version else []):
        yield get(path, obj)
        yield get(path + "?", obj)
        yield error("GET", path + "?field=1", 422, "invalid_input")
        yield error("POST", path, 405, "method_not_allowed", {}, allow="GET")
        yield error("GET", path + "/", 404, "route_not_found")
    yield get("/ready", {"ready": True})


def larger():
    path = "/larger"
    yield from bad_post(path, {"x": 1, "y": 2})
    for key, other in [("x", b'"y":1,'), ("y", b'"x":1,')]:
        yield from wrong_number(path, key, other)
        yield invalid(path, {key: 1})
    high = 4294967295
    for a, b, expected in (
        (0, 0, 0), (0, 1, 1), (1, 0, 1), (8, 8, 8), (9, 8, 9), (8, 9, 9),
        (0, high, high), (high, 0, high), (high, high, high), (high - 1, high, high),
        (2147483648, 2147483647, 2147483648), (2147483647, 2147483648, 2147483648),
    ):
        yield post(path, {"x": a, "y": b}, {"value": expected})
    yield post(path, b' { "y":3 , "\\u0078":99 } ', {"value": 99})


def advance():
    path = "/advance"
    yield from bad_post(path, {"value": 1})
    yield from wrong_number(path, "value")
    for value in (100, 101, 4294967295):
        yield invalid(path, {"value": value})
    for value, expected in zip(range(100), range(1, 101), strict=True):
        yield post(path, {"value": value}, {"value": expected})


def grade():
    path = "/grade"
    for query in ("", "?", "?x=75", "?score", "?score=", "?score=60&score=60", "?score=60&x=1"):
        yield error("GET", path + query, 422, "invalid_input")
    for value in ("-1", "+1", "00", "01", "60.0", "%36%30", "101", "4294967295", "4294967296", "9" * 100):
        yield error("GET", path + "?score=" + value, 422, "invalid_input")
    for values, expected in [(range(60), False), (range(60, 101), True)]:
        for score in values:
            yield get(f"/grade?score={score}", {"passing": expected})
    yield error("POST", path + "?score=60", 405, "method_not_allowed", {}, allow="GET")


def credits():
    state = "/remaining"
    yield get(state, {"remaining": 10})
    yield from bad_post("/use", {})
    yield get(state, {"remaining": 10})
    yield error("POST", state, 405, "method_not_allowed", {}, allow="GET")
    for left in (9, 8, 7, 6, 5, 4, 3, 2, 1, 0):
        yield post("/use", b" {} \n", {"remaining": left}, media="application/json; charset=utf-8")
        yield get(state, {"remaining": left})
        yield invalid("/use", {"unrecognized": False})
        yield error("GET", state + "?field=1", 422, "invalid_input")
        yield get(state, {"remaining": left})
    for _ in range(2):
        yield error("POST", "/use", 409, "empty", {})
        yield get(state, {"remaining": 0})


def votes():
    root = "/polls"
    for path, valid in [(root, {"id": 1}), (root + "/2/votes", {"option": 2})]:
        yield from bad_post(path, valid)
        field = next(iter(valid))
        yield from wrong_number(path, field)
        for value in (0, 3, 4294967295):
            yield invalid(path, {field: value})
    yield invalid(root, b'{"id":1,"\\u0069d":2}')
    for invalid_id in ("0", "3", "01", "-1", "+1", "abc", "%31", "4294967296"):
        path = root + "/" + invalid_id
        for suffix in ("", "/results"):
            yield error("GET", path + suffix, 422, "invalid_input")
        yield invalid(path + "/votes", {"option": 1})
    for slot in (1, 2):
        path = f"/polls/{slot}"
        yield error("GET", path, 404, "unknown_poll")
        yield error("GET", path + "/results", 404, "unknown_poll")
        yield error("POST", path + "/votes", 404, "unknown_poll", {"option": 1})
        yield invalid(path + "/votes", {"option": 3})
        yield error("GET", path + "?id=1", 422, "invalid_input")
        yield error("POST", path, 405, "method_not_allowed", {"id": slot}, allow="GET")
    yield post(root, {"id": 1}, {"id": 1})
    yield get("/polls/1", {"id": 1})
    yield get("/polls/1/results", {"id": 1, "first": 0, "second": 0})
    yield error("POST", root, 409, "poll_exists", {"id": 1})
    yield post("/polls/1/votes", {"option": 1}, {"id": 1, "option": 1, "count": 1})
    yield error("GET", "/polls/2", 404, "unknown_poll")
    yield error("POST", "/polls/2/votes", 404, "unknown_poll", {"option": 2})
    yield post(root, b' {"\\u0069d": 2} ', {"id": 2})
    yield get("/polls/2/results", {"id": 2, "first": 0, "second": 0})

    def inspect(a, b, c, d):
        yield get("/polls/1/results", {"id": 1, "first": a, "second": b})
        yield get("/polls/2/results", {"id": 2, "first": c, "second": d})

    yield from inspect(1, 0, 0, 0)
    # Include a full unselected option. Read every count after every vote
    # and refusal. These are finite expected traces from the stated seed.
    for slot, option, indices, counts in (
        (1, 1, range(2, 101), lambda n: (n, 0, 0, 0)),
        (2, 2, range(1, 101), lambda n: (100, 0, 0, n)),
        (1, 2, range(1, 101), lambda n: (100, n, 0, 100)),
        (2, 1, range(1, 101), lambda n: (100, 100, n, 100)),
    ):
        path = f"/polls/{slot}"
        for n in indices:
            yield post(path + "/votes", {"option": option}, {"id": slot, "option": option, "count": n})
            yield from inspect(*counts(n))
            if n in (2, 99, 100):
                yield error("POST", root, 409, "poll_exists", {"id": slot})
                yield from inspect(*counts(n))
                yield invalid(path + "/votes", {"option": 0})
                yield from inspect(*counts(n))
                yield get(path, {"id": slot})
        for _ in range(2):
            yield error("POST", path + "/votes", 409, "option_full", {"option": option})
            yield from inspect(*counts(100))


def sessions(task, oas):
    fixed = {"AI01": lambda: ready(False), "AI02": lambda: ready(True), "AI10": lambda: ready(False),
             "AI04": larger, "AI05": advance, "AI06": credits, "AI09": grade, "G7": votes}
    schema = get("/openapi.json", oas)
    yield [schema, error("GET", "/missing", 404, "route_not_found"), *fixed[task](), schema]
    if task == "AI06":
        yield [get("/remaining", {"remaining": 10}), post("/use", {}, {"remaining": 9}),
               get("/remaining", {"remaining": 9})]
    if task == "G7":
        yield [error("GET", "/polls/1/results", 404, "unknown_poll"),
               error("GET", "/polls/2", 404, "unknown_poll"), post("/polls", {"id": 2}, {"id": 2}),
               post("/polls/2/votes", {"option": 2}, {"id": 2, "option": 2, "count": 1}),
               get("/polls/2/results", {"id": 2, "first": 0, "second": 1}),
               error("GET", "/polls/1", 404, "unknown_poll")]
