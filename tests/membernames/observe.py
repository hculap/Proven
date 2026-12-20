"""Measure JSON member-name handling. The 257-letter calls have no expected answer."""

import base64
import hashlib
import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from general.cases import Vector
from general.expect import canonical, decoded, exact_response
from wire import launch
from wire.corpus import post, request
from wire.local import Artifact, Log, encoded, now, receive
from wire.response import check_response, require

MODE = "e" * 256
ROUTES = {
    "/keys/256": ("boundary", "EdgeMember"),
    "/keys/257": ("wider", "WideMember"),
    "/values": ("values", "ScalarValues"),
}


def schema(oas):
    doc = decoded(oas, oas=True)
    require(doc["openapi"] == "3.1.0" and set(doc["paths"]) == set(ROUTES)
            and doc["x-proven-wire-profile"]["name"] == "general-v1", "operation set")
    for route, (name, model) in ROUTES.items():
        fields = {"mode": dict(type="string", enum=["ok", MODE]), "text": dict(type="string", maxLength=256)}
        example = {"mode": "ok", "text": "ok"}
        if route != "/values":
            key = "k" * int(route.rsplit("/", 1)[1])
            fields, example = {key: {"type": "boolean"}}, {key: True}
        shape = dict(type="object", required=sorted(fields), properties=fields, additionalProperties=False)
        require(canonical(doc["components"]["schemas"][model]) == canonical(shape), "wrong model " + model)
        op = doc["paths"][route]["post"]
        require(set(doc["paths"][route]) == {"post"} and op["operationId"] == name
                and op["x-proven-contract-ids"] == [name.title() + "Exact"]
                and op["requestBody"]["required"] is True, "wrong binding " + name)
        expected = dict(schema={"$ref": "#/components/schemas/" + model}, example=example)
        for media in (op["requestBody"], op["responses"]["200"]):
            require(canonical(media["content"]["application/json"]) == canonical(expected), name)


def vectors(oas):
    """Emit (label, request bytes, control or None). No assertion concerns the wider route's answer."""
    wire = request("GET", "/openapi.json")
    yield "schema", wire, Vector("schema", wire, 200, oas, operation="openapi")
    invalid = (422, {"error": "invalid_input"})
    syntax = (400, {"error": "invalid_json_profile"})
    oversized = (413, {"error": "body_too_large"})
    for n in (256, 257):
        key = b"k" * n
        literal = b'{"' + key + b'":true}'
        escaped = literal.replace(b"k", br"\u006b", 1)
        cases = {
            "literal": literal,
            "escaped": escaped,
            "false": literal.replace(b"true", b"false"),
            "near": literal.replace(b'k"', b'K"'),
            "missing": b"{}",
            "duplicate": literal[:-1] + b"," + escaped[1:],
            "malformed": literal[:-1],
            "invalid-escape": escaped.replace(br"\u006b", br"\u006g"),
            "invalid-utf8": literal.replace(b"k", b"\xff", 1),
            "1024": literal.ljust(1024),
            "1025": literal.ljust(1025),
        }
        controls = {
            "literal": (200, {"k" * 256: True}), "escaped": (200, {"k" * 256: True}),
            "false": (200, {"k" * 256: False}), "near": invalid, "missing": invalid,
            "duplicate": invalid, "malformed": syntax, "invalid-escape": syntax,
            "invalid-utf8": syntax, "1024": (200, {"k" * 256: True}), "1025": oversized,
        }
        for kind, body in cases.items():
            label = f"key-{n}-{kind}"
            raw = post(body, target=f"/keys/{n}".encode())
            control = Vector(label, raw, *controls[kind], operation="boundary") if n == 256 else None
            yield label, raw, control
    for label, mode, text, accepted in (
        ("limits", MODE, "x" * 256, True), ("long-text", MODE, "x" * 257, False),
        ("wide-limit", "ok", "é" * 128, True), ("long-wide", "ok", "é" * 128 + "x", False),
        ("long-enum", MODE + "e", "", False), ("after-errors", "ok", "ok", True),
    ):
        body = {"mode": mode, "text": text}
        raw = post(canonical(body), target=b"/values")
        check = (200, body) if accepted else invalid
        yield label, raw, Vector(label, raw, *check, operation="values")


def inspect(request_row, row):
    label, wire, control = request_row
    require(row["case"] == label and base64.b64decode(row["requestBase64"], validate=True) == wire,
            "request mismatch " + label)
    require(row["close"] == "eof" or (label.endswith("-1025") and row["close"] == "reset"),
            "no observed close " + label)
    raw = base64.b64decode(row["responseBase64"], validate=True)
    line, marker, payload = raw.partition(b"\r\n\r\n")
    status = re.match(rb"HTTP/1\.1 ([1-5][0-9][0-9]) ", line)
    require(marker and status, "no HTTP result " + label)
    item = dict(case=label, status=int(status[1]), bodyBytes=len(wire.partition(b"\r\n\r\n")[2]),
                responseSha256=hashlib.sha256(raw).hexdigest())
    if control is None:
        return dict(**item, assessment="OBSERVED", response=decoded(payload))
    content = check_response(control, raw)
    if isinstance(control.body, dict):
        exact_response(content, control.body)
    return dict(**item, assessment="CONTROL_MATCH")


def replay(path, run, digest, oas):
    schema(oas)
    rows = [json.loads(line) for line in path.read_bytes().splitlines()]
    require(rows and all(r["runId"] == run and r["suite"] == "membernames" and r["pid"] == rows[0]["pid"]
                         for r in rows), "mixed observations")
    cases = list(vectors(oas))
    starts = [r for r in rows if r["event"] == "sockets" and r["stage"] == "start"]
    after = len(starts) + 1
    require(starts and [r["event"] for r in rows] == ["launch"] + ["sockets"] * len(starts)
            + ["live-identity", "machine-premises"] + ["exchange"] * len(cases) + ["sockets", "stop"],
            "incomplete exchange log")
    launch.check(rows[after + 1])
    require(all(r["role"] == "production" and r["sha256"] == digest for r in (rows[0], rows[after]))
            and rows[0]["port"] == 8080 and 13 not in rows[0]["blockedAtLaunch"]
            and rows[-2]["stage"] == "stop" and rows[-2]["processSocketCount"] == 1
            and all(len(r["rows"]) == 1 and r["rows"][0]["local"] == "0100007F:1F90"
                    and r["rows"][0]["state"] == "0A" for r in (starts[-1], rows[-2]))
            and starts[-1]["rows"][0]["inode"] == rows[-2]["rows"][0]["inode"]
            and rows[-1]["exit"] in (0, -15), "changed process or listener")
    records = [inspect(case, row) for case, row in zip(cases, rows[after + 2:-2], strict=True)]
    return dict(status="OBSERVED", sha256=digest, runId=run, records=records)


if __name__ == "__main__":
    run_id, binary, checksum, directory, doc = sys.argv[1:]
    document = Path(doc).read_bytes()
    schema(document)
    log = Log(Path(directory), run_id, "membernames", 8080, False)
    with log.server(Artifact(Path(binary).absolute(), checksum, "production")) as server:
        for case, wire, _ in vectors(document):
            response = bytearray()
            closed = None
            try:
                with server.connected() as client:
                    client.sendall(wire)
                    closed = receive(client, response, now() + 7)
                server.live()
            finally:
                log.event("exchange", pid=server.pid, case=case, requestBase64=encoded(wire),
                          responseBase64=encoded(response), close=closed)
    print(json.dumps(replay(log.path / "events.jsonl", run_id, checksum, document), sort_keys=True))
