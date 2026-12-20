"""Exact renderer expectations for the linked SI02 and G7 sensitivity controls."""

import re
from hashlib import sha256

from toolchain.actions import require
from toolchain.invoke import sha
from toolchain.sensitivity.cases import MAIN, PROOF, SPEC

SHARED_REJECTION = (
    "computed as far as they go, the two types first differ where one has `G.Instance` "
    "(expected) and the other has `◌≤◌` (found): expected type `G7Instance init`, "
    "but this has type `ValidStock init`"
)
# The pinned compiler normalizes Coverage in the hole header. The hash is
# over the complete raw UTF-8 type, including every concrete trace. See README.
COVERAGE = "e33ff5f9b9e9271ed949d970a0eb66a6b6f8ba8b9a3dd514d623a3ff6127fada"
TEST_SOURCE = "app/src/witnesses.rt"
REQUIREMENTS = {
    "contradiction": "⟦specs.ValidRequest r × (r.quantity ≤ 0)⟧",
    "equality": "⟦specs.ValidRequest r × (r.id ≡ 1 → r.quantity ≢ s.a) × (r.id ≡ 2 → r.quantity ≢ s.b)⟧",
}
# Independent calls in the test module, in source order. The equality edit
# rejects only first, second and high. The contradiction rejects all seven.
CALLS = (
    ("partial", 25, 1, 3),
    ("first", 28, 1, 10),
    ("second", 30, 2, 4),
    ("excess", 33, 2, 5),
    ("unknown", 39, 3, 1),
    ("high", 49, 2, 1000000),
    ("empty", 51, 1, 1),
)


def span(path, line, col, end):
    return {"path": path, "line": line, "column": col, "endLine": line, "endColumn": end}


def premise(case, dispatch, witness):
    """Match the dispatcher's actual argument and each concrete failing call."""
    rule = REQUIREMENTS[case.name]
    eq = case.name == "equality"
    context = "s = args.s, " if eq else ""
    target = rule + " where " + context + "r = in-Accept_reserve.field-0"
    require(
        dispatch["generatedSpan"] == span(MAIN, 172, 1, 2)
        and dispatch["goals"]
        == [{"id": "reserve-o-requires-clause-arg_r", "line": 188, "statement": target}],
        "wrong dispatch precondition",
    )
    if witness is None:
        return
    wanted = []
    for local, line, item, count in CALLS:
        context = ""
        if eq:
            if local not in {"first", "second", "high"}:
                continue
            stock = "{ a = 0; b = 1000000; }" if local == "high" else "initial-s.result"
            context = "s = " + stock + ", "
        actual = f"r = {{ id = {item}; quantity = {count}; }}"
        wanted.append(
            {
                "id": f"reserve-{local}-requires-clause-arg_r",
                "line": line,
                "statement": rule + " where " + context + actual,
            }
        )
    require(
        witness["kind"] == "openGoal"
        and witness["function"] == "witnesses-domain_checks"
        and witness["generatedSpan"] == span(TEST_SOURCE, 23, 1, 2)
        and witness["goals"] == wanted,
        "wrong validation witness obligations",
    )


def check_diagnostic(case, entries, sites, validation=False):
    paired = validation and case.name in REQUIREMENTS
    require(len(entries) == (2 if paired else 1), f"ambiguous failure {case.name}")
    for entry in entries:
        require(entry["phase"] == "proof" and entry["logRef"] == "program/launch.log", "wrong phase")
    item = entries[0]
    where = item["generatedSpan"]
    if case.goal is None:
        require(
            case.name == "shared"
            and item["kind"] == "rejectedProof"
            and not item["goals"]
            and item["function"] is None
            and item["message"] == SHARED_REJECTION
            and where == span(SPEC, sites[SPEC], 3, 5),
            "shared theorem application was not required at the edited site",
        )
        return
    function, clause, statement = case.goal
    require(
        item["kind"] == "openGoal" and item["function"] == function and len(item["goals"]) == 1,
        f"wrong failed function {item['function']}",
    )
    goal = item["goals"][0]
    if case.name == "witness-link":
        obligation = goal["statement"]
        require(
            where == span(PROOF, sites[PROOF], 41, 42)
            and goal["line"] == sites[PROOF]
            and goal["id"] == "initial-returns-clause-examples"
            and obligation.startswith(statement)
            and sha256(obligation.encode()).hexdigest() == COVERAGE
            and item["message"] == f"this hole needs `{obligation}`"
            and item["details"].endswith(
                "    this_target : ThisTarget\n    known : needs.initial-known-0 {𝓁}\n"
            ),
            "unbound or incomplete Coverage hole",
        )
    else:
        require(where["path"] == MAIN and goal["line"] is not None, "missing goal source")
        if clause:
            require(goal["id"].endswith("-clause-" + clause), f"wrong clause {goal['id']}")
        else:
            require(goal["id"] == "returns", "wrong scan obligation")
        if case.name in REQUIREMENTS:
            premise(case, item, entries[1] if paired else None)
    require(statement in goal["statement"], "wrong obligation for " + case.name)


def confirm_transcripts(folder, case, failure, entries):
    """Check both producers separately, including the rendered error counts."""
    blocks = []
    for entry in entries:
        where = entry["generatedSpan"]
        name, line = where["path"], where["line"]
        require(name in (MAIN, TEST_SOURCE, PROOF, SPEC), "unexpected diagnostic source")
        source = folder / "input" / name
        require(sha(source) == failure["sites"][name], "unconsumed diagnostic source")
        detail = entry["details"]
        lines = detail.splitlines()
        require(
            lines[0] == "error: " + entry["message"]
            and lines[1].strip() == f"--> {name}:{line}:{where['column']}"
            and lines[3] == f"{line} | {source.read_text().splitlines()[line - 1]}"
            and detail.endswith("\n")
            and "\nerror: " not in detail
            and "\nfound " not in detail,
            "unexpected source excerpt",
        )
        if case.name in REQUIREMENTS:
            require(
                [s for s in lines if s.startswith("    goal ")]
                == [f"    goal {g['id']}, line {g['line']} : {g['statement']}" for g in entry["goals"]],
                "rendered witness mismatch",
            )
        blocks.append(detail)
    body = blocks[0] + "\nfound 1 error\n"
    require(failure["transcript"] == body, "wrong main renderer transcript")
    target = "//app:" + case.project
    expected = {target: body}
    if len(blocks) == 2:
        tests = "\n".join(blocks) + "\nfound 2 errors\n"
        require(
            failure["validationFailed"] and failure.get("validationTranscript") == tests,
            "wrong supplemental transcript",
        )
        expected[target + ".tests"] = tests
    else:
        require("validationTranscript" not in failure, "unexpected supplemental transcript")
        if failure["validationFailed"]:
            expected[target + ".tests"] = body
    raw = (folder / "link/program/launch.log").read_bytes().decode()
    # Bazel may emit the next failure immediately after the previous
    # summary. Keep its final newline in the producer's renderer block.
    sections = re.split(r"(?=^ERROR: )", raw, flags=re.MULTILINE)
    require(
        raw.count("\nerror: ") == sum(text.count("error: ") for text in expected.values()),
        "unexpected compiler diagnostics",
    )
    for label, text in expected.items():
        matches = [
            s for s in sections if f"Checking the theorem of {label} failed: (Exit 1):" in s.split("\n", 1)[0]
        ]
        require(
            len(matches) == 1 and matches[0].count("\n" + text) == 1,
            f"missing or conflicting renderer output for {label}",
        )
