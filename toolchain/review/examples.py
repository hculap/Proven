"""Independent, typed boundary inputs for owner and technical review.

Regenerate the Inventory expectations only in an isolated trusted checkout.
The comparison programs read the pinned answers. They never import a
project, generator, validator, runtime, compiled program or candidate code.
"""

from __future__ import annotations

import argparse
import sys
from dataclasses import asdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve(strict=True).parent))
from authority import REPO, digest, read, require, save

ORACLE_SHA = "53f804a5b7cef7de662925e4ccb38f059db3eae141c7aabd09d1f2a2cbb0fd0e"


def samples():
    initial = (10, 4)
    for n in (None, -1, 0, 1, 2, 3, 65534, 65535, 65536):
        yield initial, "get_inventory", n, None
        yield initial, "reserve", n, 1
    for stock in (initial, (0, 0), (1, 1), (999999, 1000000), (1000000, 4), (0, 1000000), (1000000, 1000000)):
        for i, available in enumerate(stock, 1):
            yield stock, "get_inventory", i, None
            yield stock, "get_inventory", 3, None
            for q in (
                None,
                -1,
                0,
                1,
                2,
                3,
                available - 1,
                available,
                available + 1,
                999999,
                1000000,
                1000001,
            ):
                yield stock, "reserve", i, q
        yield stock, "reserve", 3, 0
        yield stock, "reserve", 3, 1


def answers():
    # The source and its imports are independent of the assessed CLI.
    path = REPO / "tests/wire/oracle.py"
    require(digest(read(path)) == ORACLE_SHA, "wire oracle changed after review")
    sys.path.insert(0, str(path.parent))
    import oracle

    require(Path(oracle.__file__) == path, "unexpected wire oracle")
    rows = []
    for stock, op, item, quantity in dict.fromkeys(samples()):
        answer = oracle.decide(stock, op, item, quantity)
        point = {
            "operationId": op,
            "stock": stock,
            "id": item,
            "quantity": quantity,
            "decision": asdict(answer),
        }
        if (
            op == "reserve"
            and stock == oracle.INITIAL
            and item in (1, 2, 3)
            and quantity in (1, 3, 4, 5, 9, 10, 11)
        ):
            point["reads"] = {
                tag: [asdict(oracle.decide(state, "get_inventory", identity)) for identity in (1, 2)]
                for tag, state in (("before", stock), ("after", answer.stock))
            }
        rows.append(point)
    for witness in oracle.witnesses():
        require(
            any(
                row["operationId"] == witness["operationId"]
                and row["stock"] == witness["before"]
                and row["id"] == witness["id"]
                and row["quantity"] == witness.get("quantity")
                and row["decision"] == witness["expected"]
                for row in rows
            ),
            "missing independent reference example",
        )
    require(digest(read(path)) == ORACLE_SHA, "wire oracle changed during evaluation")
    return {"source": "tests/wire/oracle.py", "sourceSha256": ORACLE_SHA, "examples": rows}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("output", type=Path)
    target = parser.parse_args().output.absolute()
    value = answers()
    save(target, value)
    print(len(value["examples"]), digest(read(target)))
