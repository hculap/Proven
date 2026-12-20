"""Independent general-v1 expectations for the two distinct, ordered path slots."""

import base64
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from general.cases import Vector
from general.expect import canonical, decoded, exact_response
from general.run import _exchange
from wire import launch
from wire.corpus import request
from wire.local import Artifact, Log
from wire.response import check_response, require

TEMPLATE = "/pairs/{z}/{a}"
TYPES = {"a": "i32", "z": "u64"}
RANGES = {
    "a": dict(type="integer", minimum=-2147483648, maximum=2147483647),
    "z": dict(type="integer", minimum=0, maximum=18446744073709551615),
}
EXAMPLE = {"z": 4294967296, "a": -7}


def check_document(raw):
    doc = decoded(raw, oas=True)
    require(doc["openapi"] == "3.1.0" and set(doc["paths"]) == {TEMPLATE}
            and set(doc["paths"][TEMPLATE]) == {"get"}
            and doc["x-proven-wire-profile"]["name"] == "general-v1", "unexpected operation set")
    op = doc["paths"][TEMPLATE]["get"]
    require(op["operationId"] == "pair" and op["x-proven-contract-ids"] == ["PairRead"],
            "different contract")
    # OpenAPI links by name. Its list order does not determine capture order.
    params = sorted(op["parameters"], key=lambda p: p["name"])
    expected = [{"name": k, "in": "path", "required": True, "schema": RANGES[k],
                 "example": EXAMPLE[k]} for k in ("a", "z")]
    require(canonical(params) == canonical(expected), "wrong type or example for path name")
    media = op["responses"]["200"]["content"]["application/json"]
    require(canonical(media) == canonical(dict(schema={"$ref": "#/components/schemas/PairValue"},
                                               example=EXAMPLE)), "wrong response contract")
    shape = doc["components"]["schemas"]["PairValue"]
    require(canonical(shape) == canonical(dict(type="object", required=["a", "z"],
                                               additionalProperties=False, properties=RANGES)),
            "wrong response field types")


def vectors(oas):
    """Literal expected results. No parsing or routing code from the system under test."""
    yield Vector("schema", request("GET", "/openapi.json"), 200, oas, operation="openapi")
    for label, target, z, a in (
        ("order", "/pairs/7/11", 7, 11),
        ("swapped", "/pairs/11/7", 11, 7),
        ("wide", "/pairs/4294967296/-7", 4294967296, -7),
        ("minima", "/pairs/0/-2147483648", 0, -2147483648),
        ("maxima", "/pairs/18446744073709551615/2147483647", 18446744073709551615, 2147483647),
        ("wide-zero", "/pairs/9223372036854775808/0", 9223372036854775808, 0),
    ):
        yield Vector(label, request("GET", target), 200, {"z": z, "a": a}, operation="pair")

    for label, suffix in (
        ("swapped-incompatible", "-7/4294967296"),
        ("z-negative", "-1/4"), ("z-overflow", "18446744073709551616/1"),
        ("a-underflow", "1/-2147483649"), ("a-overflow", "1/2147483648"),
        ("z-zero-prefix", "01/2"), ("a-zero-prefix", "2/01"),
        ("a-negative-zero", "2/-0"), ("a-negative-prefix", "2/-01"),
        ("z-plus", "+1/2"), ("a-plus", "1/+2"),
        ("z-word", "wrong/2"), ("a-word", "2/wrong"),
        ("z-escape", "%31/2"), ("a-escape", "1/%32"),
        ("shadow-path", "1/2?a=3&z=4"),
    ):
        yield Vector(label, request("GET", "/pairs/" + suffix), 422, {"error": "invalid_input"},
                     operation="pair")
    for label, target in (
        ("absent", "/pairs/7"), ("empty-z", "/pairs//7"), ("empty-a", "/pairs/7/"),
        ("extra", "/pairs/7/11/9"), ("trailing", "/pairs/7/11/"),
    ):
        yield Vector(label, request("GET", target), 404, {"error": "route_not_found"}, operation=None)
    for method in ("PUT", "HEAD"):
        yield Vector("method-" + method, request(method, "/pairs/7/11"), 405,
                     {"error": "method_not_allowed"}, allow="GET", operation=None)
    yield Vector("after-errors", request("GET", "/pairs/3/-2"), 200, {"z": 3, "a": -2},
                 operation="pair")


def replay(events, run_id, digest, oas):
    """Rebuild the expected request stream, disregarding the recorder's expected fields."""
    check_document(oas)
    cases = list(vectors(oas))
    require(len({case.name for case in cases}) == len(cases), "duplicate test case")
    rows = [json.loads(line) for line in events.read_bytes().splitlines()]
    require(rows and all(r["runId"] == run_id and r["suite"] == "pathorder"
                         and r["pid"] == rows[0]["pid"] for r in rows), "mixed service observations")
    # A sampled socket can still be entering LISTEN. Only the final start sample
    # must be the listening descriptor. No exchanges may precede the live check.
    start = [r for r in rows if r["event"] == "sockets" and r["stage"] == "start"]
    expected = (["launch"] + ["sockets"] * len(start) + ["live-identity", "machine-premises"]
                + ["exchange"] * len(cases) + ["sockets", "stop"])
    require(start and [r["event"] for r in rows] == expected, "missing or extra service event")
    require(rows[0]["port"] == 8080 and 13 not in rows[0]["blockedAtLaunch"]
            and all(r["sha256"] == digest and r["role"] == "production"
                    for r in (rows[0], rows[1 + len(start)])), "different executable")
    launch.check(rows[2 + len(start)])
    require(len(start[-1]["rows"]) == 1 and rows[-2]["stage"] == "stop"
            and rows[-2]["processSocketCount"] == len(rows[-2]["rows"]) == 1
            and all(r["rows"][0]["local"] == "0100007F:1F90" and r["rows"][0]["state"] == "0A"
                    for r in (start[-1], rows[-2]))
            and start[-1]["rows"][0]["inode"] == rows[-2]["rows"][0]["inode"]
            and rows[-1]["role"] == "production" and rows[-1]["exit"] in (0, -15),
            "wrong loopback listener or termination")
    for row, case in zip(rows[3 + len(start):-2], cases, strict=True):
        require(row["case"] == case.name and row["matched"] is True and row["close"] == "eof"
                and base64.b64decode(row["requestBase64"], validate=True) == case.wire,
                f"different request or termination for {case.name}")
        body = check_response(case, base64.b64decode(row["responseBase64"], validate=True))
        if not case.head and isinstance(case.body, dict):
            exact_response(body, case.body)
    return dict(result="PASS", runId=run_id, sha256=digest, sessions=1,
                exchanges=len(cases), cases=[case.name for case in cases])


if __name__ == "__main__":
    run, binary, checksum, directory, doc = sys.argv[1:]
    schema = Path(doc).read_bytes()
    check_document(schema)
    artifact = Artifact(Path(binary).absolute(), checksum, "production")
    log = Log(Path(directory), run, "pathorder", 8080, False)
    with log.server(artifact) as server:
        for case in vectors(schema):
            _exchange(server, case)
    print(json.dumps(replay(log.path / "events.jsonl", run, checksum, schema), sort_keys=True))
