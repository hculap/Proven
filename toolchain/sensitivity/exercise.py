"""Loopback observations on the production ELF of each unchanged control."""

import json
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "tests"))

from general.cases import coverage, vectors
from general.run import _exchange
from wire.corpus import inventory, journey, schema
from wire.local import Artifact, Log
from wire.response import require


def flat(log, artifact, oas):
    steps = list(journey(oas))
    with log.server(artifact) as server:
        for case in steps[:-1]:
            server.exchange(case)
    count = len(steps)
    with log.server(artifact) as server:
        server.exchange(steps[-1])
        stock = (10, 4)
        # Reachability witnesses at the initial state, then deplete
        # product 1 exactly, observe both stocks, and deplete product 2.
        for n, (item, q) in enumerate([(1, 11), (2, 5), (3, 1), (1, 10), (1, None),
                                        (2, None), (2, 4), (1, 1), (1, None), (2, None)]):
            case = inventory(f"boundary-{n}", stock, item, q)
            server.exchange(case)
            stock = case.stock
            count += 1
        require(stock == (0, 0), "expected exact depletion on both products")
    return count


def general(log, artifact, oas):
    probes = vectors()
    coverage(probes)
    with log.server(artifact) as server:
        server.exchange(schema("schema", oas))
        for probe in probes:
            _exchange(server, probe)
    return 1 + len(probes)


def main():
    name, run_id, executable, checksum, directory, doc = sys.argv[1:]
    artifact = Artifact(Path(executable).absolute(), checksum, "production")
    log = Log(Path(directory), run_id, "sensitivity", 8080, False)
    count = {"inventory": flat, "echo": general}[name](log, artifact, Path(doc).read_bytes())
    artifact.verify()
    events = [json.loads(row) for row in (log.path / "events.jsonl").read_text().splitlines()]
    probes = [row for row in events if row["event"] == "exchange"]
    require(len(probes) == count and all(row["matched"] is True for row in probes), "unmatched observations")
    print(json.dumps({"name": name, "runId": run_id, "sha256": checksum, "exchanges": count,
                      "sessions": log.sessions, "result": "PASS"}, sort_keys=True))


if __name__ == "__main__":
    main()
