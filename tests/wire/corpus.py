"""Requests and expectations authored directly from PRD §§05.2–05.3, A and A.1."""

from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass

from .oracle import INITIAL, Decision, Stock, decide

HOST = b"Host: 127.0.0.1:8080"
MEDIA = b"Content-Type: application/json"
CLOSE = b"Connection: close"
POST = b"POST /reservations HTTP/1.1"
GOOD = b'{"id":1,"quantity":3}'
HEALTH = b"GET /health HTTP/1.1"
CODES = {
    "bad_request": 400,
    "invalid_json_profile": 400,
    "route_not_found": 404,
    "unknown_product": 404,
    "method_not_allowed": 405,
    "insufficient_stock": 409,
    "length_required": 411,
    "body_too_large": 413,
    "unsupported_media_type": 415,
    "invalid_input": 422,
    "headers_too_large": 431,
}


def frame(first: bytes, headers: list[bytes], body: bytes = b"") -> bytes:
    return b"\r\n".join([first, *headers, b"", body])


def request(method: str, target: str, *headers: bytes) -> bytes:
    return frame(f"{method} {target} HTTP/1.1".encode("ascii"), [HOST, *headers])


def post(body: bytes, *, media: bytes | None = MEDIA, target: bytes = b"/reservations") -> bytes:
    headers = [HOST]
    if media is not None:
        headers.append(media)
    headers.extend([b"Content-Length: " + str(len(body)).encode(), CLOSE])
    return frame(b"POST " + target + b" HTTP/1.1", headers, body)


def order(item: int, quantity: int) -> bytes:
    return post(b'{"id":%d,"quantity":%d}' % (item, quantity))


@dataclass(frozen=True)
class Case:
    name: str
    wire: bytes
    operation: str | None
    status: int
    body: dict | bytes
    stock: Stock = INITIAL
    entered: bool = False
    allow: str | None = None

    @property
    def trace(self) -> bytes:
        calls = [
            int(self.entered and self.operation == symbol)
            for symbol in ("reserve", "get_inventory", "can_reserve")
        ]
        return "PROVEN_TRACE {} {} {} {}\n".format(self.operation or "-", *calls).encode("ascii")

    @property
    def head(self) -> bool:
        return self.wire.startswith(b"HEAD ")


def domain(name: str, wire: bytes, operation: str, result: Decision) -> Case:
    return Case(name, wire, operation, result.status, result.body, result.stock, result.entered)


def inventory(name: str, stock: Stock, item: int, quantity: int | None = None) -> Case:
    if quantity is None:
        wire, operation = request("GET", f"/inventory/{item}"), "get_inventory"
    else:
        wire, operation = order(item, quantity), "reserve"
    return domain(name, wire, operation, decide(stock, operation, item, quantity))


def reject(
    name: str, wire: bytes, error: str, operation: str | None = None, *, allow: str | None = None
) -> Case:
    return Case(name, wire, operation, CODES[error], {"error": error}, allow=allow)


def health(name: str, stock: Stock = INITIAL) -> Case:
    return Case(name, request("GET", "/health"), "health", 200, {"ok": True}, stock)


def schema(name: str, oas: bytes, stock: Stock = INITIAL) -> Case:
    return Case(name, request("GET", "/openapi.json"), "openapi", 200, oas, stock)


def journey(oas: bytes) -> Iterator[Case]:
    # The normative example is literal and independent even of the oracle.
    yield health("01")
    yield Case(
        "02", request("GET", "/inventory/1"), "get_inventory", 200, {"id": 1, "available": 10}, entered=True
    )
    yield Case("03", post(GOOD), "reserve", 200, {"id": 1, "reserved": 3, "available": 7}, (7, 4), True)
    yield Case("04", order(1, 8), "reserve", 409, {"error": "insufficient_stock"}, (7, 4), True)
    yield Case("05", order(3, 1), "reserve", 404, {"error": "unknown_product"}, (7, 4), True)
    yield Case("06", order(2, 0), "reserve", 422, {"error": "invalid_input"}, (7, 4))
    yield Case("07", order(2, 4), "reserve", 200, {"id": 2, "reserved": 4, "available": 0}, (7, 0), True)
    yield Case("08", order(2, 1), "reserve", 409, {"error": "insufficient_stock"}, (7, 0), True)
    yield Case("09", order(1, 7), "reserve", 200, {"id": 1, "reserved": 7, "available": 0}, (0, 0), True)
    yield schema("10", oas, (0, 0))
    # Restart is performed by the runner between steps 10 and 11.
    yield Case(
        "11", request("GET", "/inventory/2"), "get_inventory", 200, {"id": 2, "available": 4}, entered=True
    )


def pipelined() -> Case:
    """Two legal POSTs on one connection. Only the first may enter the handler."""
    return Case(
        "pipelined",
        order(1, 3) + order(2, 4),
        "reserve",
        200,
        {"id": 1, "reserved": 3, "available": 7},
        (7, 4),
        True,
    )


def after_debit() -> Iterator[Case]:
    """Check that rejecting malformed input cannot reset existing state."""
    debit = inventory("before-malformed", INITIAL, 1, 3)
    yield debit
    debit = inventory("before-malformed-two", debit.stock, 2, 1)
    yield debit
    yield Case(
        "malformed-after-debit",
        post(GOOD[:-1]),
        "reserve",
        400,
        {"error": "invalid_json_profile"},
        debit.stock,
    )
    yield Case(
        "missing-after-debit", post(b'{"id":2}'), "reserve", 422, {"error": "invalid_input"}, debit.stock
    )


def delayed_header(wire: bytes) -> tuple[bytes, bytes]:
    """Complete CRLF CRLF only on the second send, and withhold the last body byte."""
    cut = wire.index(b"\r\n\r\n") + 3
    return wire[:cut], wire[cut:-1]


def _padded(header_size: int, body: bytes) -> bytes:
    prefix = post(body).split(b"\r\n\r\n")[0] + b"\r\nX-Pad: "
    return prefix + b"a" * (header_size - len(prefix) - 4) + b"\r\n\r\n" + body


def boundaries() -> Iterator[Case]:
    correct = decide(INITIAL, "reserve", 1, 3)
    for size in (8191, 8192, 8193):
        wire = _padded(size, GOOD)
        name = f"headers-{size}"
        if size > 8192:
            yield reject(name, wire, "headers_too_large")
        else:
            yield domain(name, wire, "reserve", correct)
    yield domain("maxima-1024", _padded(8192, GOOD.ljust(1024)), "reserve", correct)
    for size in (1023, 1024, 1025):
        wire = post(GOOD.ljust(size))
        name = f"body-{size}"
        if size > 1024:
            yield reject(name, wire, "body_too_large")
        else:
            yield domain(name, wire, "reserve", correct)
    # docs/reviews/owner-decisions.md, HTTP precedence. A nonempty GET
    # body is malformed even when the ordinary size check would yield 413.
    for size in (1024, 1025):
        wire = frame(HEALTH, [HOST, b"Content-Length: %d" % size], b"x" * size)
        yield reject(f"get-body-{size}", wire, "bad_request")


def _inputs() -> Iterator[Case]:
    for item in (0, 1, 2, 3, 65535, 65536, 4294967297):
        yield inventory(f"path-{item}", INITIAL, item)
        yield inventory(f"post-id-{item}", INITIAL, item, 1)
    for token in ("01", "-1", "+1", "abc", "%31", "1.0", "1e0", "9" * 100):
        name = token if len(token) < 30 else "100-nines"
        yield reject(
            "path-token-" + name, request("GET", "/inventory/" + token), "invalid_input", "get_inventory"
        )
    for quantity in (-1, 0, 1, 9, 10, 11, 1000000, 1000001, 4294967297):
        yield inventory(f"quantity-{quantity}", INITIAL, 1, quantity)
    yield inventory("unknown-zero", INITIAL, 3, 0)
    yield inventory("product-two-equality", INITIAL, 2, 4)
    yield inventory("product-two-insufficient", INITIAL, 2, 5)

    for label, token in (
        ("fraction", b"1.0"),
        ("exponent", b"1e0"),
        ("zero-padding", b"01"),
        ("plus", b"+1"),
        ("string", b'"1"'),
        ("null", b"null"),
        ("boolean", b"true"),
        ("array", b"[]"),
        ("nesting", b"{}"),
        ("negative-leading-zero", b"-01"),
        ("minus", b"-"),
        ("missing", b""),
        ("vertical-tab", b"\x0b1"),
        ("overflow-junk", b"9" * 100 + b"x"),
    ):
        for field in ("id", "quantity"):
            body = (
                b'{"id":' + token + b',"quantity":1}'
                if field == "id"
                else b'{"id":1,"quantity":' + token + b"}"
            )
            yield reject(f"lexical-{field}-{label}", post(body), "invalid_json_profile", "reserve")

    for label, body in (
        ("empty", b""),
        ("only-whitespace", b" \t\r\n"),
        ("bom", b"\xef\xbb\xbf" + GOOD),
        ("duplicate-id", b'{"id":1,"id":2,"quantity":3}'),
        ("duplicate-quantity", b'{"id":1,"quantity":3,"quantity":3}'),
        ("duplicate-extra", b'{"extra":1,"id":1,"extra":2,"quantity":3}'),
        ("unclosed", GOOD[:-1]),
        ("trailing-comma", GOOD[:-1] + b",}"),
        ("escaped-key", rb'{"i\u0064":1,"quantity":3}'),
        ("two-documents", GOOD + GOOD),
        ("trailing-nul", GOOD + b"\0"),
        ("non-ascii-key", b'{"\xc3\xa9":1}'),
        ("non-ascii-number", b'{"id":\xd9\xa1,"quantity":3}'),
        ("control-in-name", b'{"i\rd":1,"quantity":3}'),
        ("extra-null", b'{"id":2,"x":null}'),
        ("invalid-after-overflow", b'{"quantity":' + b"9" * 100 + b',"id":"1"}'),
        ("invalid-after-range", b'{"quantity":0,"id":"1"}'),
        ("array-root", b"[]"),
        ("scalar-root", b"0"),
    ):
        yield reject("profile-" + label, post(body), "invalid_json_profile", "reserve")

    for label, body in (
        ("empty", b"{}"),
        ("no-id", b'{"quantity":1}'),
        ("no-quantity", b'{"id":1}'),
        ("extra", b'{"id":1,"quantity":3,"x":1}'),
        ("case", b'{"ID":1,"quantity":3}'),
        ("empty-key", b'{"":1,"quantity":3}'),
        ("negative-zero", b'{"id":1,"quantity":-0}'),
        ("100-nines", b'{"id":1,"quantity":' + b"9" * 100 + b"}"),
        ("max-token", b'{"id":1,"quantity":' + b"9" * (1024 - len(GOOD) + 1) + b"}"),
        ("overflow-id", b'{"id":' + b"9" * 100 + b',"quantity":1}'),
    ):
        yield reject("fields-" + label, post(body), "invalid_input", "reserve")
    for label, body in (
        ("reversed", b'{"quantity":3,"id":1}'),
        ("whitespace", b' \r\n{ \t"id" \r: 1 ,\n "quantity" : 3\t} \n'),
    ):
        yield domain("valid-" + label, post(body), "reserve", decide(INITIAL, "reserve", 1, 3))


def _protocol(extension: bool) -> Iterator[Case]:
    length = b"Content-Length: 21"
    for label, wire in (
        ("no-host", frame(HEALTH, [])),
        ("duplicate-host", frame(HEALTH, [HOST, b"hOsT: x"])),
        ("empty-host", frame(HEALTH, [b"HOST:\t "])),
        ("duplicate-length", frame(POST, [HOST, MEDIA, length, b"content-length: 21"], GOOD)),
        ("unequal-length", frame(POST, [HOST, MEDIA, length, b"Content-Length: 1"], GOOD)),
        ("duplicate-media", frame(POST, [HOST, MEDIA, MEDIA, length], GOOD)),
        ("unequal-media", frame(POST, [HOST, MEDIA, b"content-TYPE: text/plain", length], GOOD)),
        ("duplicate-media-get", frame(HEALTH, [HOST, MEDIA, b"CONTENT-TYPE: application/json"])),
        ("transfer-encoding", frame(HEALTH, [HOST, b"Transfer-Encoding: chunked"])),
        ("te-and-length", frame(POST, [HOST, MEDIA, length, b"TRANSFER-ENCODING: identity"], GOOD)),
        ("expect", frame(POST, [HOST, MEDIA, length, b"eXpect: 100-continue"], GOOD)),
        ("folded", frame(HEALTH, [HOST, b"X-Test: a", b" b"])),
        ("space-before-colon", frame(HEALTH, [HOST, b"Foo : a"])),
        ("missing-colon", frame(HEALTH, [HOST, b"Broken"])),
        ("get-body", frame(HEALTH, [HOST, b"Content-Length: 1"], b"x")),
        ("bad-version", frame(b"GET /health HTTP/1.0", [HOST])),
        ("bad-form", frame(b"GET http://localhost/health HTTP/1.1", [HOST])),
        ("non-ascii", frame(b"GET /inventory/\x80 HTTP/1.1", [HOST])),
        ("embedded-lf", frame(HEALTH, [HOST, b"X: x\nY: y"])),
        ("missing-host-before-route", frame(b"POST /missing HTTP/1.1", [MEDIA, length], GOOD)),
        ("missing-host-before-escape", frame(b"GET /%68ealth HTTP/1.1", [])),
    ):
        yield reject("framing-" + label, wire, "bad_request")
    for label, value in (
        ("plus", b"+21"),
        ("minus", b"-21"),
        ("list", b"21,21"),
        ("space", b"2 1"),
        ("blank", b" \t"),
        ("junk", b"21x"),
        ("long-junk", b"9" * 100 + b"x"),
    ):
        yield reject(
            "bad-length-" + label,
            frame(POST, [HOST, MEDIA, b"Content-Length: " + value], GOOD),
            "bad_request",
        )
    for label, value in (("huge", b"9" * 100), ("wrap", b"4294967317")):
        yield reject(
            "length-" + label, frame(POST, [HOST, MEDIA, b"Content-Length: " + value]), "body_too_large"
        )
    yield reject("no-length", frame(POST, [HOST, MEDIA]), "length_required")
    yield reject("no-length-unknown", frame(b"POST /missing HTTP/1.1", [HOST]), "length_required")
    yield reject(
        "no-length-escape", frame(b"POST /res%65rvations HTTP/1.1", [HOST, MEDIA]), "length_required"
    )
    # Escaped literals are invalid without decoding. They select no route.
    # By contrast, /inventory/%31 selects get_inventory with an invalid ID.
    yield reject("escape-health", request("GET", "/%68ealth"), "invalid_input")
    yield reject("escape-inventory", request("GET", "/invent%6fry/1"), "invalid_input")
    yield reject("escape-reserve", post(GOOD, target=b"/res%65rvations"), "invalid_input")
    yield domain(
        "header-case-and-ows",
        frame(POST, [b"hoST:x", b"CONTENT-Type: application/json", b"coNtEnt-LenGth:\t 0021 \t"], GOOD),
        "reserve",
        decide(INITIAL, "reserve", 1, 3),
    )
    yield domain(
        "valid-charset",
        post(GOOD, media=MEDIA + b"; charset=utf-8"),
        "reserve",
        decide(INITIAL, "reserve", 1, 3),
    )
    yield Case("valid-get-zero", request("GET", "/health", b"Content-Length: 0"), "health", 200, {"ok": True})
    for label, media in (
        ("none", None),
        ("text", b"Content-Type: text/plain"),
        ("parameter", MEDIA + b"; q=0.1"),
        ("charset", MEDIA + b"; charset=latin1"),
    ):
        yield reject("media-" + label, post(GOOD, media=media), "unsupported_media_type", "reserve")
    yield reject("media-before-lexer", post(b"[", media=None), "unsupported_media_type", "reserve")
    yield reject("path-before-media", post(GOOD, target=b"/missing", media=None), "route_not_found")
    yield reject(
        "method-before-media", post(GOOD, target=b"/health", media=None), "method_not_allowed", allow="GET"
    )

    missing = [
        "/missing",
        "/HEALTH",
        "/health/",
        "/inventory/",
        "/inventory",
        "/inventory/1/",
        "/inventory//1",
        "/inventory/1/other",
        "/inventory/./1",
        "/reservations/",
    ]
    if not extension:
        missing.append("/inventory/1/can-reserve?quantity=3")
    for index, target in enumerate(missing):
        yield reject(f"route-{index}", request("GET", target), "route_not_found")
    yield reject("head-unknown", request("HEAD", "/missing"), "route_not_found")
    for method, target, allow in (
        ("GET", "/reservations", "POST"),
        ("PUT", "/inventory/1", "GET"),
        ("DELETE", "/openapi.json", "GET"),
        ("HEAD", "/health", "GET"),
        ("HEAD", "/reservations", "POST"),
        ("get", "/health", "GET"),
    ):
        yield reject(
            "method-" + method + "-" + target[1:].replace("/", "-"),
            request(method, target),
            "method_not_allowed",
            allow=allow,
        )
    for name, target, operation in (
        ("health", "/health?x=1", "health"),
        ("read", "/inventory/1?id=2", "get_inventory"),
        ("repeat", "/inventory/1?x=1&x=1", "get_inventory"),
        ("openapi", "/openapi.json?q=1", "openapi"),
    ):
        yield reject("query-" + name, request("GET", target), "invalid_input", operation)
    yield reject("query-post", post(GOOD, target=b"/reservations?x=1"), "invalid_input", "reserve")
    yield Case("query-empty", request("GET", "/health?"), "health", 200, {"ok": True})


def corpus(extension: bool = False) -> Iterator[Case]:
    yield from _inputs()
    yield from _protocol(extension)
    yield from boundaries()


def eligibility() -> Iterator[Case]:
    """T13 wire subset including both products and changed answers after POST."""
    prefix = "/inventory/1/can-reserve"
    for name, suffix in (
        ("missing", ""),
        ("empty-query", "?"),
        ("empty", "?quantity="),
        ("repeated", "?quantity=3&quantity=3"),
        ("unknown-field", "?quantity=3&x=1"),
        ("wrong-field", "?qty=3"),
        ("plus", "?quantity=+1"),
        ("minus", "?quantity=-1"),
        ("padded", "?quantity=01"),
        ("percent", "?quantity=%31"),
        ("junk", "?quantity=1e0"),
        ("huge", "?quantity=" + "9" * 100),
    ):
        yield reject("eligibility-" + name, request("GET", prefix + suffix), "invalid_input", "can_reserve")
    yield reject(
        "eligibility-bad-path",
        request("GET", "/inventory/01/can-reserve?quantity=1"),
        "invalid_input",
        "can_reserve",
    )
    yield reject(
        "eligibility-wrong-method", request("PUT", prefix + "?quantity=1"), "method_not_allowed", allow="GET"
    )
    stock = INITIAL
    for phase, checks in (
        (
            "before",
            (
                (1, 3),
                (1, 10),
                (1, 11),
                (2, 4),
                (2, 5),
                (3, 1),
                (3, 0),
                (1, 0),
                (1, 1000000),
                (1, 1000001),
                (0, 1),
                (65535, 1),
                (65536, 1),
            ),
        ),
        ("after", ((1, 7), (1, 8), (1, 10), (2, 4), (2, 5), (3, 1))),
    ):
        if phase == "after":
            change = inventory("eligibility-change", stock, 1, 3)
            yield change
            stock = change.stock
        for item, q in checks:
            target = f"/inventory/{item}/can-reserve?quantity={q}"
            yield domain(
                f"eligibility-{phase}-{item}-{q}",
                request("GET", target),
                "can_reserve",
                decide(stock, "can_reserve", item, q),
            )
