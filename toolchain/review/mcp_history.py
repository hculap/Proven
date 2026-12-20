"""Reproduce the original MCP observer contradiction with no product process.

This is an isolated rejection-unit fixture. It supplies no CLI, MCP,
proof, report or rollout evidence. Pass a copy of tests/mcp from the
recorded revision after a newer client has been adopted.
"""

from __future__ import annotations

import argparse
import hashlib
import itertools
import json
import sys
from pathlib import Path

REVISION = "b7680b591a0aef181a4cf6ca439da5eda43c0357"
PINS = {
    "modern.py": "c29f4b9565b520d20e96dedb870ec30f4cadfa38906157ba757feef71e2d19d6",
    "legacy.mjs": "cd154de8ae9e828c4b4e33d270593e19b7420df14e320899eb53cb0c818e1093",
    "test_offline.py": "1356146fde1e21ef23f5bbeabcc0b788041c7734affb53c65d90b9debd512b59",
}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def reproduce(folder):
    for name, pin in PINS.items():
        path = folder / name
        require(
            path.resolve(strict=True) == path and hashlib.sha256(path.read_bytes()).hexdigest() == pin,
            f"expected {name} at {REVISION}",
        )
    sys.path.insert(0, str(folder))
    import modern
    import test_offline

    require(
        Path(modern.__file__) == folder / "modern.py"
        and Path(test_offline.__file__) == folder / "test_offline.py",
        "different client fixture",
    )
    # Use only the independently authored failure fixture. The original CLI
    # and MCP client both require current exit 0 on these two successful reads.
    doc = test_offline.refusal()
    modern.check_result(doc, 4)
    issue = doc["diagnostics"][0]
    issue.update(
        phase="proof",
        code="OPEN_GOAL",
        propertyId="P",
        operationId="op",
        goal="recorded-obligation",
        expectedClause="original statement",
        permittedEdits=["bodies/op.rt"],
        protectedDependencies=["specs/Contract.antt"],
    )
    for name in ("goals", "explain"):
        observed = doc | {"command": name, "result": "READ", "exit": 0}
        # Frozen tests/mcp/legacy.mjs:146-149,161-162 and
        # tests/mcp/modern.py:545-569 require these fields simultaneously.
        require(
            observed["exit"] == 0
            and observed["invocationId"]
            and observed["projectId"] == "a"
            and observed["snapshot"] == "c" * 64
            and observed["runId"] == "r"
            and observed["freshness"] in ("CURRENT", "INCOMPLETE"),
            "invalid read fixture",
        )
        require(
            issue["code"] == "OPEN_GOAL"
            and issue["goal"] == "recorded-obligation"
            and issue["exit"] == 4
            and issue["operationId"] == "op"
            and issue["propertyId"] == "P"
            and issue["logRef"]
            and issue["expectedClause"]
            and issue["permittedEdits"]
            and issue["protectedDependencies"],
            "missing original identified failure",
        )
        for extra in itertools.chain.from_iterable(
            itertools.combinations((0, 2, 3, 5, 6), n) for n in range(6)
        ):
            observed["diagnostics"] = [issue, *(issue | {"exit": code} for code in extra)]
            try:
                modern.check_result(observed, 0)
            except ValueError as exc:
                require(str(exc) == "wrong exit precedence", "unrelated rejection")
            else:
                raise ValueError("the frozen client accepted a recorded obligation with current exit 0")
        # Removing the historical exit or changing the current exit breaks
        # one of the explicit original requirements, even without extra errors.
        observed["diagnostics"] = [issue]
        modern.check_result(observed | {"exit": 4}, 4)
        modern.check_result(observed | {"diagnostics": [issue | {"exit": 0}]}, 0)
    return {
        "scope": "frozen client predicates only",
        "revision": REVISION,
        "inputs": PINS,
        "requests": ["goals", "explain"],
        "historicalExit": 4,
        "currentExit": 0,
        "rejectedClassSetsPerRequest": 32,
        "reason": "wrong exit precedence",
        "status": "REPRODUCED",
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--clients", type=Path, default=Path(__file__).absolute().parents[2] / "tests/mcp")
    print(json.dumps(reproduce(parser.parse_args().clients.absolute()), sort_keys=True))
