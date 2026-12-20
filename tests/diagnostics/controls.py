"""Independent expectations for CLI replies, semantic mutation and conflicting clauses."""

import tomllib

from evidence import PARENT, SOURCE_EXE, SUBJECT, Q, decode, lines, need, sha, under
from expect import (
    BALANCE,
    DEADLINE,
    RESTORE,
    compiler,
    error,
    process,
    rejection,
    run_files,
    span,
)

RUN = "p-99087497dd67b2dd9893a42c71d597c8"
EDITS = ["bodies/get_inventory.rt", "bodies/reserve.rt", "proofs/Lib.antt"]
CASES = {
    "check.invalid": (["check"], 2),
    "report.mixed": (["report", "--strict", "--run-id", RUN], 3),
    "prove.open": (["prove"], 4),
    "check.unknown": (["check"], 6),
    "prove.timeout": (["prove", "--strict"], 6),
}


def cli(flow):
    parent = decode(flow["parent.json"])
    need(
        parent["runId"] == PARENT
        and parent["revision"] == SUBJECT
        and parent["cliSha256"] == SOURCE_EXE,
        "unexpected parent or executable",
    )
    transcript = lines(flow["cli/captures.jsonl"])
    results = {}
    for case, (argv, status) in CASES.items():
        name = case + ".json"
        (row,) = [r for r in transcript if r["case"] == name]
        data = under(flow, "cli/commands/" + name + "/")
        request = decode(data["request.json"])
        observed = decode(data["observed.json"])
        root = row["cwd"] + "/out/build/"
        full = [
            root + "rust-build/debug/proven",
            *argv,
            "--app",
            root + "qualify/inventory-ci/" + PARENT + "/slot/project",
            "--json",
        ]
        need(
            row["argv"] == request["argv"] == full
            and row["envRunId"] is request["envRunId"] is None
            and request["grantSha256"]
            and request["cwd"] == row["cwd"]
            and row["status"] == status
            and row["startNs"] < row["finishNs"]
            and all(
                row[k] == observed[k]
                for k in (
                    "argv",
                    "cwd",
                    "envRunId",
                    "status",
                    "startNs",
                    "finishNs",
                    "stdout",
                    "stderr",
                )
            )
            and row["stdout"].encode() == data["stdout"]
            and row["stderr"].encode() == data["stderr"],
            "CLI request, status or capture mismatch",
        )
        if case == "report.mixed":
            need(
                all(
                    row[k].encode() == data[f]
                    for k, f in [
                        ("diagnostics", "diagnostics.jsonl"),
                        ("reportJson", "report.json"),
                        ("reportMd", "report.md"),
                    ]
                ),
                "report artifacts disagree",
            )
        if argv[0] == "prove":
            need(
                observed["exit"] == status
                and observed["stage"] == "trial"
                and observed["codeRuns"] > 0,
                "missing real command observation",
            )
        msg = decode(data["stdout"])
        need(
            msg["runId"] == (None if case == "check.invalid" else RUN)
            and msg["exit"] == status,
            "wrong fixture or status",
        )
        results[case] = msg
    need(
        len({x["invocationId"] for x in results.values()}) == len(CASES),
        "ambiguous invocation",
    )
    return results


def invalid(base, msg):
    rejection(msg, "check", 2)
    # Derive the declared T12 edit separately. The rejected malformed file was ephemeral.
    tomllib.loads(base.decode())
    broken = base.decode() + "\n[unterminated\n"
    try:
        tomllib.loads(broken)
    except tomllib.TOMLDecodeError:
        pass
    else:
        need(False, "malformed TOML control is valid")
    need(
        len(broken.splitlines()) == 40
        and msg["diagnostics"]
        == [
            error(
                "DECL_TOML",
                "declaration",
                2,
                "unclosed table, expected `]`",
                "Use unique TOML keys and literal data only.",
                sourceSpan=span("api.toml", 40, 14, 14),
            )
        ],
        "malformed declaration attribution",
    )
    return {
        "code": "DECL_TOML",
        "runId": None,
        "logRef": None,
        "reconstructedInputSha256": sha(broken.encode()),
    }


def mixed(flow, policy, msg):
    rejection(msg, "report", 3, run=True, stale=True)
    name = "out/" + RUN + "/"
    before, after = (
        decode(policy[side + "/" + name + "state.json"]) for side in ("before", "after")
    )
    need(
        before["runId"] == before["tests"]["T04"]["runId"] == after["runId"] == RUN
        and after["tests"]["T04"]["runId"] == "p-55e960b4fa344b61af3614103a264d4a",
        "missing substituted T04 run",
    )
    after["tests"]["T04"]["runId"] = RUN
    need(before == after, "unexpected second alteration")
    raw = error(
        "RECEIPT_MISMATCH",
        "policy",
        3,
        f"Run {RUN} has a missing, stale or substituted file: state.json",
        RESTORE,
    )
    trial = decode(policy["capture.json"])
    pre, final = trial["commands"]
    need(
        trial["case"] == "mixed"
        and [r["stage"] for r in (pre, final)] == ["preflight", "report"]
        and all(
            r["exit"] == r["status"] == 3 and r["codeRuns"] == 0 for r in (pre, final)
        )
        and decode(pre["stdout"])["diagnostics"] == [raw]
        and lines(policy[name + "refusal.jsonl"]) == [raw],
        "policy layer or raw refusal mismatch",
    )
    expected = [dict(raw, logRef="refusal.jsonl", facts=[f'Requested run "{RUN}"'])]
    artifacts = {a["path"]: a["sha256"] for a in msg["artifacts"]}
    report = under(flow, "cli/commands/report.mixed.json/")
    views = [decode(v) for v in (report["report.json"], policy[name + "report.json"])]
    need(
        msg["decision"] == "REJECTED"
        and all(
            view["run"]["runId"] == RUN
            and view["run"]["status"] == "REJECTED"
            and view["diagnostics"] == expected
            for view in views
        )
        and artifacts["refusal.jsonl"] == sha(policy[name + "refusal.jsonl"])
        and msg["diagnostics"] == lines(report["diagnostics.jsonl"]) == expected
        and decode(final["stdout"])["diagnostics"]
        == lines(policy[name + "diagnostics.jsonl"])
        == expected
        and all(
            sha(report[k]) == artifacts[k]
            for k in ("diagnostics.jsonl", "report.json", "report.md")
        ),
        "stale report credited or inconsistent",
    )
    return {
        "code": raw["code"],
        "runId": RUN,
        "invocationId": msg["invocationId"],
        "refusalSha256": artifacts["refusal.jsonl"],
    }


def timeout(data, msg):
    rejection(msg, "prove", 6, run=True)
    run_files(data, msg, SUBJECT)
    need(
        msg["diagnostics"]
        == [
            error(
                "TIMEOUT",
                "interface",
                6,
                "The request exceeded its deadline.",
                DEADLINE,
            )
        ]
        and decode(data["build/link/engine.error.json"])
        == {
            "stage": "programGraph",
            "exitCode": 124,
            "timeout": True,
            "log": "program-graph.log",
            "message": "Bazel process exited with status 124",
        },
        "timeout provenance",
    )
    process(data, "build/link/program-graph", 124, "deps(//app:inventory)")
    return {
        "code": "TIMEOUT",
        "runId": RUN,
        "invocationId": msg["invocationId"],
        "logRef": None,
        "programGraphLogSha256": sha(data["build/link/program-graph.log"]),
    }


def witness(primary, dg):
    report = decode(primary["report.json"])
    run = report["run"]
    mutations = report["checks"]["mutations"]
    (mutant,) = [m for m in mutations if m["id"] == "M-EXACT"]
    (control,) = [m for m in mutations if m["id"] == "M-UNCHANGED"]
    diff = "mutations/M-EXACT/change.diff"
    path = "mutations/M-EXACT/link/program/launch.log"
    need(
        run["runId"] == PARENT
        and run["commit"] == SUBJECT
        and control["status"] == "PASSED"
        and control["kind"] == "UNCHANGED"
        and mutant["kind"] == "SEMANTIC"
        and mutant["status"] == "KILLED"
        and mutant["goal"] == BALANCE
        and mutant["propertyId"] == "V03"
        and mutant["diff"] == diff
        and {diff, path} <= set(mutant["evidence"]),
        "semantic control identity",
    )
    need(
        primary[diff].decode().splitlines()
        == [
            "--- a/app/src/main.rt",
            "+++ b/app/src/main.rt",
            "@@ -138,1 +138,1 @@",
            "-        let left = available - quantity;",
            "+        let left = available;",
        ],
        "wrong semantic edit",
    )
    block, statement = dg["facts"]
    need(
        "args.r.id ≡ 1" in block
        and "args.r.quantity ≤ args.s.a" in block
        and "next = { a = args.s.a; b = args.s.b; }" in statement
        and f"goal {BALANCE}, line 139 : {statement}\n" in primary[path].decode(),
        "mutation and proof failure disagree",
    )
    # PRD §15.1. Evaluate the observed edit and the approved post-state independently.
    a, b, q = 10, 4, 3
    expected = {
        "before": [a, b],
        "expected": {
            "body": {"id": 1, "reserved": q, "available": a - q},
            "entered": True,
            "status": 200,
            "stock": [a - q, b],
        },
        "mutantStock": [a, b],
        "propertyId": "V03",
        "request": {"id": 1, "quantity": q},
        "source": "Proven-PRD.md §15.1",
        "violatedEquality": {"left": a + q, "right": a},
    }
    need(
        0 < q <= a and a + q != a and decode(mutant["witness"]) == expected,
        "unconfirmed balance witness",
    )
    return {
        "runId": PARENT,
        "goal": BALANCE,
        "witness": expected,
        "logSha256": sha(primary[path]),
    }


def contradiction(data):
    case = decode(data["result.json"])
    app = data["input/app/src/main.rt"].decode().splitlines()
    spec = data["input/app/specs/Lib.antt"].decode().splitlines()
    term = "specs.ValidRequest r × (r.quantity ≤ 0)"
    need(
        case["case"] == "contradiction"
        and case["project"] == "inventory"
        and case["runId"] == "gh-" + Q + "-1"
        and case["status"] == "PASS"
        and "ValidRequest r = ValidId r.id × ValidQuantity r.quantity" in spec
        and "ValidQuantity v = (1 ≤ v) × (v ≤ 1000000)" in spec
        and app[123] == "    requires arg_r { " + term + " }"
        and ("+" + app[123]) in data["change.diff"].decode().splitlines(),
        "missing real incompatible bounds",
    )

    def goal(label, line, arg):
        return {
            "id": "reserve-" + label + "-requires-clause-arg_r",
            "line": line,
            "statement": f"⟦{term}⟧ where r = {arg}",
        }

    main = [goal("o", 188, "in-Accept_reserve.field-0")]
    witnesses = [
        goal(kind, line, f"{{ id = {product}; quantity = {amount}; }}")
        for kind, line, product, amount in (
            ("partial", 25, 1, 3),
            ("first", 28, 1, 10),
            ("second", 30, 2, 4),
            ("excess", 33, 2, 5),
            ("unknown", 39, 3, 1),
            ("high", 49, 2, 1000000),
            ("empty", 51, 1, 1),
        )
    ]
    raw = data["link/program/launch.log"]
    diags = decode(data["link/program/diagnostics.json"])["diagnostics"]
    need(case["goals"] == main and len(diags) == 2, "missing paired conflict")
    for d, fn, goals in zip(
        diags, ("dispatch", "witnesses-domain_checks"), (main, witnesses), strict=True
    ):
        need(
            d["function"] == fn
            and d["phase"] == "proof"
            and d["kind"] == "openGoal"
            and d["logRef"] == "program/launch.log"
            and d["goals"] == goals
            and d["details"].encode() in raw
            and all(
                "goal {id}, line {line} : {statement}\n".format(**g) in d["details"]
                for g in goals
            ),
            "unsupported contradiction attribution",
        )
    return {
        "runId": case["runId"],
        "dispatch": 1,
        "witnessCalls": len(witnesses),
        "rawLogSha256": sha(raw),
    }


def verify(flow, policy, primary, contra):
    messages = cli(flow)
    results = {
        "check.invalid": invalid(
            flow["pilots/json/final/project/api.toml"], messages["check.invalid"]
        ),
        "report.mixed": mixed(flow, policy, messages["report.mixed"]),
    }
    for key in ("prove.open", "check.unknown", "prove.timeout"):
        branch = key.split(".")[1]
        data = under(
            flow["frozen/json-" + branch + ".tar.zst"], "final/project/out/" + RUN + "/"
        )
        msg = messages[key]
        if branch == "timeout":
            results[key] = timeout(data, msg)
        else:
            results[key] = compiler(
                data, msg, SUBJECT, "reserve" if branch == "open" else "missing", EDITS
            )
            ref = msg["diagnostics"][0]["logRef"]
            need(
                data[ref] == flow["cli/observations/" + key + "/" + ref],
                "detached T12 observation",
            )
    return {
        "commands": results,
        "mutation": witness(primary, messages["prove.open"]["diagnostics"][0]),
        "contradiction": contradiction(contra),
    }
