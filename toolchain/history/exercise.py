"""Independent requests over both published programs and their enlarged schemas."""
import json
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "tests"))

from general.cases import Vector, coverage, vectors
from general.expect import decoded
from general.run import _exchange
from wire.corpus import Case, inventory, journey, post, request
from wire.local import Artifact, Log
from wire.response import require


def documents(name, earlier, current):
    expected = {
        "inventory": {
            ("/health", "get"): "health", ("/inventory/{id}", "get"): "get_inventory",
            ("/reservations", "post"): "reserve", ("/unit-card", "get"): "alpha",
        },
        "echo": {
            ("/echo", "post"): "echo", ("/card", "get"): "alpha", ("/card", "post"): "zulu",
        },
    }[name]
    operations = lambda doc: {
        (path, method): row["operationId"]
        for path, methods in doc["paths"].items() for method, row in methods.items()
    }
    old, new = decoded(earlier), decoded(current)
    require(new["openapi"] == "3.1.0", "version")
    require(operations(new) == expected, "different route projection")
    require(operations(old) == {k: v for k, v in expected.items() if v not in {"alpha", "zulu"}},
            "unexpected predecessor operation")
    for path, data in old["paths"].items():
        require(new["paths"][path] == data, f"unexpected change to {path}")
    for key, schema in old["components"]["schemas"].items():
        require(new["components"]["schemas"][key] == schema, f"changed schema {key}")


def flat(log, artifact, oas):
    old = list(journey(oas))
    with log.server(artifact) as server:
        server.exchange(Case("new", request("GET", "/unit-card"), "alpha", 200, {"flag": True}))
        server.exchange(Case("wrong-method", request("DELETE", "/unit-card"), None, 405,
                             {"error": "method_not_allowed"}, allow="GET"))
        for case in old[:-1]:
            server.exchange(case)
            if case.name == "03":
                server.exchange(Case("new-after-change", request("GET", "/unit-card"),
                                     "alpha", 200, {"flag": True}, (7, 4)))
                server.exchange(inventory("existing-after-new", (7, 4), 1))
    with log.server(artifact) as server:
        server.exchange(old[-1])
    return len(old) + 4


def general(log, artifact, oas):
    old = vectors()
    coverage(old)
    added = [
        Vector("same-path-get", request("GET", "/card"), 200, {"label": "alpha"}, operation="alpha"),
        Vector("same-path-post", post(b"{}", target=b"/card"), 200, {"label": "zulu"}, operation="zulu"),
        Vector("not-empty", post(b'{"other":1}', target=b"/card"), 422, {"error": "invalid_input"},
               operation="zulu"),
        Vector("wrong-method", request("DELETE", "/card"), 405, {"error": "method_not_allowed"},
               operation=None, allow="GET, POST"),
        Vector("schema", request("GET", "/openapi.json"), 200, oas, operation="openapi"),
    ]
    with log.server(artifact) as server:
        for case in [*added, *old, *added]:
            _exchange(server, case)
    return len(old) + 2 * len(added)


def main():
    name, run_id, executable, checksum, directory, first, last = sys.argv[1:]
    artifact = Artifact(Path(executable).absolute(), checksum, "production")
    earlier = Path(first).read_bytes()
    oas = Path(last).read_bytes()
    documents(name, earlier, oas)
    log = Log(Path(directory), run_id, "U04", 8080, False)
    count = {"inventory": flat, "echo": general}[name](log, artifact, oas)
    artifact.verify()
    events = [json.loads(row) for row in (log.path / "events.jsonl").read_text().splitlines()]
    probes = [row for row in events if row["event"] == "exchange"]
    require(len(probes) == count and all(row["matched"] is True for row in probes), "unmatched observations")
    print(json.dumps({"name": name, "runId": run_id, "sha256": checksum, "exchanges": count,
                      "sessions": log.sessions, "result": "PASS"}, sort_keys=True))


if __name__ == "__main__":
    main()
