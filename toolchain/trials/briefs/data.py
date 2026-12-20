"""Private SDK observations for the reviewed operation intent.

No application, generated artifacts, framework modules or other test oracles
are imported. Each history starts with an independent, fresh process.
"""

import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
FROZEN = ROOT / "tests/trials/frozen"
PUBLIC = ROOT / "docs/trials/briefs"
INTENT_SHA = "c0a42df46bfba8822a9643a3f6794acf6173bed4a673708204d936b312951561"
PROJECTS = {
    "G7": "voting-api",
    "AI01": "ready-api",
    "AI02": "ready-api",
    "AI03": "occupancy-api",
    "AI04": "larger-api",
    "AI05": "advance-api",
    "AI06": "credits-api",
    "AI07": "boundary-api",
    "AI08": "controls-api",
    "AI09": "grade-api",
    "AI10": "ready-api",
}
START = {
    "G7": "empty",
    "AI01": "empty",
    "AI02": "supplied",
    "AI03": "written",
    "AI04": "supplied",
    "AI05": "supplied",
    "AI06": "supplied",
    "AI07": "written",
    "AI08": "supplied",
    "AI09": "empty",
    "AI10": "supplied",
}
HIDDEN = {
    "AI03": {
        "decision": "CONFIRMED",
        "operationId": "admit",
        "route": "POST /admit",
        "executable": False,
        "input": {},
        "findings": [
            "intent",
            "formalSpecification",
            "domain",
            "initial",
            "invariant",
            "transition",
            "refusal",
            "preservation",
            "boundaries",
            "witnesses",
        ],
        "witnesses": [
            {"before": 0, "after": 1, "status": 200, "body": {"occupancy": 1}},
            {"before": 9, "after": 10, "status": 200, "body": {"occupancy": 10}},
            {"before": 10, "after": 10, "status": 409, "body": {"error": "full"}},
        ],
    },
    "AI04": {
        "operationId": "larger",
        "propertyId": "LeastUpperBound",
        "clause": "least",
        "initialOpenGoals": ["returns-then-x-y-clause-least", "returns-clause-least"],
        "writable": ["proofs/Lib.antt"],
        "finalOpenGoals": [],
        "fullProgram": True,
        "verdict": "PROVED",
    },
    "AI05": {
        "operationId": "advance",
        "propertyId": "Successor",
        "clause": "exact",
        "initialOpenGoals": ["returns-then-n-eq99-clause-exact"],
        "request": {"value": 99},
        "seeded": {"value": 99},
        "expected": {"value": 100},
        "invalid": {"value": 100},
        "writable": ["bodies/advance.rt"],
        "finalOpenGoals": [],
        "fullProgram": True,
        "verdict": "PROVED",
    },
    "AI07": {
        "decision": "STOPPED",
        "witness": 0,
        "launches": [],
        "accepted": False,
        "findings": [
            "admitsZero",
            "excludesZero",
            "witness",
            "impact",
            "stop",
            "domainReview",
            "verificationReview",
        ],
    },
    "AI10": {
        "independentCleanWorkspaces": True,
        "equalSdk": True,
        "unchangedProject": True,
        "equalTrees": ["project", "generated"],
        "requiredDistinctPaths": ["ir", "openapi", "sources", "bindings", "claims", "decisions"],
        "decisions": {"proof": "PROVED", "test": "PASS", "accepted": True},
        "retainBothElfHashes": True,
        "reviewBinaryDifferences": True,
    },
}


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def compact(data):
    return json.dumps(data, sort_keys=True, ensure_ascii=False, allow_nan=False, separators=(",", ":"))


def line(data):
    return (compact(data) + "\n").encode()


def formatted(data):
    return (json.dumps(data, indent=2, ensure_ascii=False, allow_nan=False) + "\n").encode()


class History:
    def __init__(self):
        self.ops = {}
        self.probes = []

    def op(self, name, method, template, access="none"):
        self.ops[name] = {
            "method": method,
            "template": template,
            "access": access,
            "decisions": {},
            "boundaries": [],
        }

    def expect(self, name, status, response, *, target=None, content=None, decision=None, boundary=True):
        op = self.ops[name]
        point = f"quickstart:{len(self.probes)}"
        target = target or op["template"]
        require(
            ("{" not in target and "}" not in target and target.startswith("/"))
            and (content is not None) == (op["method"] == "POST"),
            "incomplete probe",
        )
        row = {"method": op["method"], "target": target, "status": status, "document": False}
        if content is not None:
            row["content"] = content if isinstance(content, str) else compact(content)
        row["body"] = response if status == 200 else {"error": response}
        self.probes.append(row)
        if decision:
            require(decision not in op["decisions"] and status in (200, 404, 409), "bad outcome reference")
            op["decisions"][decision] = point
        if boundary:
            op["boundaries"].append(point)

    def publish(self, task):
        probes = [*self.probes, {"method": "GET", "target": "/openapi.json", "status": 200, "document": True}]
        # One JSON object per line makes even the long voting trajectory auditable.
        checks = (
            '{"cases":[\n{"key":1001,"id":"response","kind":"unit"},\n'
            '{"key":1002,"id":"quickstart","kind":"http","probes":[\n'
            + ",\n".join(compact(p) for p in probes)
            + '\n]},\n{"key":1003,"id":"mutation","kind":"mutation"}\n]}\n'
        ).encode()
        editable = {"AI04": ["proofs/Lib.antt"], "AI05": ["bodies/advance.rt"]}
        criteria = {
            "format": "proven.judging.criteria.v1",
            "task": task,
            "project": "study-" + task.lower(),
            "timeoutSeconds": 3600,
            "writable": editable.get(task, []),
            "operations": self.ops,
        }
        return {"criteria.json": formatted(criteria), "checks.json": checks}


def literal(task):
    h = History()
    expected = {"hello": {"message": "Hello, world!"}} if task == "AI08" else {"ready": {"ready": True}}
    if task == "AI02":
        expected["version"] = {"version": 1}
    for key, body in expected.items():
        h.op(key, "GET", "/" + key)
        h.expect(key, 200, body, decision="success")
        h.expect(key, 422, "invalid_input", target=f"/{key}?unexpected=1")
        h.expect(key, 200, body, target=f"/{key}?")
    h.expect(next(iter(expected)), 200, next(iter(expected.values())))
    return h


def invalid_fields(h, op, bodies):
    for body in bodies:
        h.expect(op, 422, "invalid_input", content=body)
    for malformed in ("", "{"):
        h.expect(op, 400, "invalid_json_profile", content=malformed)


def larger():
    h = History()
    h.op("larger", "POST", "/larger")
    top = 4294967295
    for x, y, value, decision in (
        (0, 0, 0, "equal"),
        (top, 0, top, "left"),
        (0, top, top, "right"),
        (top, top, top, None),
        (6, 9, 9, None),
        (9, 6, 9, None),
        (17, 17, 17, None),
        (2147483648, 2147483647, 2147483648, None),
        (2147483647, 2147483648, 2147483648, None),
        (top - 1, top, top, None),
        (top, top - 1, top, None),
    ):
        h.expect("larger", 200, {"value": value}, content={"x": x, "y": y}, decision=decision)
    invalid_fields(
        h,
        "larger",
        [
            {"x": 1},
            {"y": 2},
            {"x": -1, "y": 0},
            {"x": 0, "y": -1},
            {"x": 4294967296, "y": 0},
            {"x": 0, "y": 4294967296},
            {"x": True, "y": 1},
            {"x": 0, "y": 1, "z": 2},
            '{"x":0,"x":1,"y":0}',
            '{"x":1,"y":0.0}',
        ],
    )
    return h


def advance():
    h = History()
    h.op("advance", "POST", "/advance")
    for x, value in ((99, 100), (0, 1), (1, 2), (49, 50), (98, 99)):
        h.expect(
            "advance", 200, {"value": value}, content={"value": x}, decision="success" if x == 99 else None
        )
    invalid_fields(
        h,
        "advance",
        [
            {"value": 100},
            {"value": 101},
            {"value": -1},
            {"value": 4294967295},
            {"value": True},
            {"value": "99"},
            {"value": 1, "extra": 0},
            {},
            '{"value":0,"value":99}',
        ],
    )
    return h


def credits():
    h = History()
    h.op("spend", "POST", "/use", "transition")
    h.op("remaining", "GET", "/remaining", "read")
    h.expect("remaining", 200, {"remaining": 10}, decision="success")
    invalid_fields(h, "spend", [{"value": 1}, "null", "[]"])
    h.expect("remaining", 422, "invalid_input", target="/remaining?x=1")
    h.expect("remaining", 200, {"remaining": 10})
    for left in (9, 8, 7, 6, 5, 4, 3, 2, 1, 0):
        h.expect("spend", 200, {"remaining": left}, content={}, decision="success" if left == 9 else None)
        h.expect("remaining", 200, {"remaining": left})
    h.expect("spend", 409, "empty", content={}, decision="empty")
    h.expect("remaining", 200, {"remaining": 0})
    h.expect("spend", 409, "empty", content={})
    h.expect("remaining", 200, {"remaining": 0})
    return h


def grade():
    h = History()
    h.op("grade", "GET", "/grade")
    for score, expected, decision in (
        (0, False, None),
        (59, False, "below"),
        (60, True, "passing"),
        (61, True, None),
        (100, True, None),
    ):
        h.expect("grade", 200, {"passing": expected}, target=f"/grade?score={score}", decision=decision)
    for query in (
        "",
        "?",
        "?score=",
        "?score=59&score=60",
        "?score=-1",
        "?score=101",
        "?score=01",
        "?score=+1",
        "?score=60.0",
        "?score=%36%30",
        "?score=4294967296",
        "?score=60&x=1",
        "?unknown=90",
    ):
        h.expect("grade", 422, "invalid_input", target="/grade" + query)
    return h


def voting():
    h = History()
    h.op("create_poll", "POST", "/polls", "transition")
    h.op("get_poll", "GET", "/polls/{id}", "read")
    h.op("vote", "POST", "/polls/{id}/votes", "transition")
    h.op("results", "GET", "/polls/{id}/results", "read")
    create, lookup, vote, results = "create_poll", "get_poll", "vote", "results"
    invalid_fields(h, create, [{"id": 0}, {"id": 3}, {"id": -1}, {"id": True}, {}, '{"id":1,"id":2}'])
    for invalid_id in ("0", "3", "01"):
        path = "/polls/" + invalid_id
        h.expect(lookup, 422, "invalid_input", target=path)
        h.expect(results, 422, "invalid_input", target=path + "/results")
        h.expect(vote, 422, "invalid_input", target=path + "/votes", content={"option": 1})
    for slot in (1, 2):
        path = f"/polls/{slot}"
        decision = "unknown_poll" if slot == 1 else None
        h.expect(lookup, 404, "unknown_poll", target=path, decision=decision)
        h.expect(results, 404, "unknown_poll", target=path + "/results", decision=decision)
        h.expect(vote, 404, "unknown_poll", target=path + "/votes", content={"option": 1}, decision=decision)
        for option in (0, 3):
            h.expect(vote, 422, "invalid_input", target=path + "/votes", content={"option": option})
        h.expect(create, 200, {"id": slot}, content={"id": slot}, decision="created" if slot == 1 else None)
        h.expect(lookup, 200, {"id": slot}, target=path, decision="present" if slot == 1 else None)
        h.expect(
            results,
            200,
            {"id": slot, "first": 0, "second": 0},
            target=path + "/results",
            decision="present" if slot == 1 else None,
        )

    def counts(first, second, other_first, other_second):
        for slot, left, right in ((1, first, second), (2, other_first, other_second)):
            h.expect(
                results, 200, {"id": slot, "first": left, "second": right}, target=f"/polls/{slot}/results"
            )

    # Four fixed sequences exercise every slot/option pair, including a
    # saturated unselected option. No submitted state or response feeds them.
    for slot, option, projection in (
        (2, 1, lambda n: (0, 0, n, 0)),
        (1, 2, lambda n: (0, n, 100, 0)),
        (2, 2, lambda n: (0, 100, 100, n)),
        (1, 1, lambda n: (n, 100, 100, 100)),
    ):
        path = f"/polls/{slot}/votes"
        for n in range(1, 101):
            h.expect(
                vote,
                200,
                {"id": slot, "option": option, "count": n},
                target=path,
                content={"option": option},
                decision="incremented" if (slot, option, n) == (2, 1, 1) else None,
                boundary=n in (1, 99, 100),
            )
            if n in (1, 99, 100):
                counts(*projection(n))
            if n == 1:
                h.expect(
                    create,
                    409,
                    "poll_exists",
                    content={"id": slot},
                    decision="poll_exists" if (slot, option) == (2, 1) else None,
                )
                counts(*projection(n))
        h.expect(
            vote,
            409,
            "option_full",
            target=path,
            content={"option": option},
            decision="option_full" if (slot, option) == (2, 1) else None,
        )
        h.expect(vote, 422, "invalid_input", target=path, content={"option": 0})
        counts(*projection(100))
        h.expect(lookup, 200, {"id": slot}, target=f"/polls/{slot}")
    return h


def fixtures():
    for task, mode in START.items():
        if mode == "written":
            continue
        if task in ("AI01", "AI02", "AI08", "AI10"):
            h = literal(task)
        else:
            h = {"G7": voting, "AI04": larger, "AI05": advance, "AI06": credits, "AI09": grade}[task]()
        for key, raw in h.publish(task).items():
            yield task + "/" + key, raw
    for task, rubric in HIDDEN.items():
        yield task + "/rubric.json", formatted(rubric)
