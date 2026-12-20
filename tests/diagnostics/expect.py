"""Independent expectations for observed R6 failures and their source mappings."""

import re

from evidence import decode, lines, need, sha, under

FIELDS = {
    "phase",
    "code",
    "severity",
    "operationId",
    "propertyId",
    "goal",
    "sourceSpan",
    "generatedSpan",
    "facts",
    "message",
    "logRef",
    "suggestedAction",
    "expectedClause",
    "permittedEdits",
    "protectedDependencies",
    "exit",
}
# Source and generated line numbers were inspected independently in the sealed sources.
BALANCE = "returns-then-id-eq1-clause-balance"
OPEN = {
    "reserve": (
        "V03",
        "518593784f271378c8ed320bdcf61cbe4173d897c922b77f399e786c8b1d2e26",
        [(BALANCE, 10, 139, "specs.Balance s r result")],
    ),
    "larger": (
        "LeastUpperBound",
        "2ae1a8645f0c61aeb7291b7da43048e29dd2092767f6a9c64bbb45cebc502fc0",
        [
            (
                "returns-then-x-y-clause-least",
                5,
                55,
                "specs.LeastUpperBound a.now result",
            ),
            ("returns-clause-least", 7, 57, "specs.LeastUpperBound a.now result"),
        ],
    ),
    "advance": (
        "Successor",
        "12192800df62fdf879a3b64f2314448902eb820cdaa750f48654c9863769977c",
        [("returns-then-n-eq99-clause-exact", 4, 52, "specs.Successor a.now result")],
    ),
}
# Authored site, source line, generated line, half-open columns and raw error fragment.
UNKNOWN = {
    "missing": [
        (
            "bodies/reserve.rt",
            9,
            138,
            20,
            32,
            "nothing named `missing_name` is in scope",
        )
    ],
    "AI01": [
        ("specs/Witnesses.antt", 7, 86, 8, 22, "`g7-fixed-ready` is not in scope")
    ],
    "AI02": [
        (
            "specs/Witnesses.antt",
            23,
            118,
            5,
            91,
            "this tuple has 8 components but its type has 6",
        )
    ],
    "AI04": [
        ("proofs/Lib.antt", 12, 12, 48, 49, "`unfolding specs.LeastUpperBound`"),
        ("proofs/Lib.antt", 15, 15, 39, 40, "`unfolding specs.LeastUpperBound`"),
    ],
    "AI09": [
        ("specs/Contract.antt", 10, 124, 48, 51, "`leb` is not in scope"),
        ("specs/Models.antt", 2, 178, 43, 46, "`leb` is not in scope"),
    ],
}
READ_ONLY = "Inspect the unrecognized compiler block and the pinned renderer."
REPAIR = "Inspect the facts and the expected clause. Repair the permitted body or proof without changing the domain."
RESTORE = "Restore the reviewed inputs. Request separate domain-owner and verification reviews for a change in meaning."
DEADLINE = "Check the host logs and resource limits before starting a fresh run."


def error(code, phase, status, message, suggestion, **kwargs):
    value = {
        "code": code,
        "phase": phase,
        "exit": status,
        "message": message,
        "severity": "error",
        "suggestedAction": suggestion,
        "operationId": None,
        "propertyId": None,
        "goal": None,
        "expectedClause": None,
        "sourceSpan": None,
        "generatedSpan": None,
        "logRef": None,
        "facts": [],
        "protectedDependencies": [],
        "permittedEdits": [],
    }
    value.update(kwargs)
    need(set(value) == FIELDS, "independent Appendix C field inventory")
    return value


def span(path, line, col=1, end=1):
    return {
        "path": path,
        "line": line,
        "column": col,
        "endLine": line + int(col == end == 1),
        "endColumn": end,
    }


def rejection(msg, command, exitcode, *, run=False, stale=False):
    need(
        msg["schemaVersion"] == 1
        and msg["command"] == command
        and msg["result"] == "REJECTED"
        and msg["exit"] == exitcode
        and msg["decision"] in (None, "REJECTED")
        and msg["proof"] is None
        and msg["elf"] is None
        and msg["sha256"] is None
        and msg["complete"] in (False, None),
        "rejection misrepresented as acceptance",
    )
    need(
        msg["freshness"] == ("STALE" if stale else "CURRENT" if run else "UNKNOWN"),
        "incorrect freshness",
    )
    for field in ("runId", "invocationId"):
        need(
            bool(re.fullmatch(r"p-[a-f0-9]{32}", msg[field]))
            if run
            else msg[field] is None,
            "missing or invented run/invocation",
        )
    need(
        msg["diagnostics"]
        and all(set(d) == FIELDS and d["exit"] == exitcode for d in msg["diagnostics"]),
        "missing Appendix C diagnostic or incorrect exit",
    )


def run_files(data, msg, revision):
    state = decode(data["state.json"])
    need(
        state["revision"] == revision
        and state["runId"] == msg["runId"]
        and state["sourceId"] == msg["snapshot"]
        and state["project"] == msg["projectId"]
        and state["inputs"] == state["after"]
        and state["proof"] is None,
        "run or snapshot mismatch",
    )
    need(
        state["diagnostics"] == lines(data["diagnostics.jsonl"]) == msg["diagnostics"],
        "diagnostic file mismatch",
    )
    artifacts = [a for a in msg["artifacts"] if a["path"] == "diagnostics.jsonl"]
    need(
        artifacts
        == [{"path": "diagnostics.jsonl", "sha256": sha(data["diagnostics.jsonl"])}],
        "unlinked diagnostics artifact",
    )
    need(
        sha(data["sources.json"]) == state["generated"]["sources.json"],
        "source map pin",
    )
    return state


def source_link(data, state, source, generated):
    name = source["path"]
    target = generated["path"]
    body = data["source/" + name]
    assembled = data["generated/" + target]
    need(
        sha(body) == state["inputs"]["project/" + name]
        and sha(assembled) == state["generated"][target],
        "source or generated file identity",
    )
    rows = [
        row
        for row in decode(data["sources.json"])["assembly"]
        if row["source"]["path"] == name and row["generated"]["path"] == target
    ]
    (row,) = rows
    offset = row["generated"]["line"] - row["source"]["line"]
    need(
        row["sha256"] == sha(body)
        and source["line"] + offset == generated["line"]
        and row["generated"]["line"] <= generated["line"] < row["generated"]["endLine"]
        and body.splitlines()[source["line"] - 1]
        == assembled.splitlines()[generated["line"] - 1],
        "source mapping drift",
    )


def process(data, stem, expected_exit, target):
    metrics = decode(data[stem + ".metrics.json"])
    args = decode(data[stem + ".command.json"])["argv"]
    log = data[stem + ".log"]
    need(
        metrics["exitCode"] == expected_exit
        and metrics["timeout"] is (expected_exit == 124)
        and metrics["logSha256"] == sha(log)
        and target in args,
        "wrong tool, exit or raw log",
    )
    return log.decode()


def compiler(data, msg, revision, case, permitted):
    """Match complete diagnostic objects, including direct compiler excerpts as inert facts."""
    known = case in OPEN
    command = "prove" if case == "reserve" else "check"
    rejection(msg, command, 4 if known else 6, run=True)
    state = run_files(data, msg, revision)
    name = msg["projectId"]
    keys = set(under(state["inputs"], "project/"))
    need(
        set(permitted) < keys and "specs/Contract.antt" in keys and "api.toml" in keys,
        "invalid grant",
    )
    protected = sorted(keys - set(permitted))
    if known:
        protected = [f"examples/{name}/" + key for key in protected] + [
            f"claims/{name}.json",
            "framework/specs/Generality.antt",
        ]
        need(
            all("authority/" + s in state["inputs"] for s in protected),
            "unbound protected dependency",
        )
    stem = (
        "build/link/program/launch" if command == "prove" else "check/link/dev/0/launch"
    )
    fn = (
        "inventory"
        if case in ("reserve", "missing")
        else {
            "AI01": "readiness",
            "AI02": "readiness",
            "AI04": "larger",
            "AI09": "grading",
        }.get(case, case)
    )
    target = "//app:" + fn + (".dev" if command == "check" else "")
    log = process(data, stem, 1, target)
    if command == "check":
        dev = msg["data"]["development"]
        (attempt,) = dev["attempts"]
        need(
            dev["status"] == ("OPEN" if known else "ERROR")
            and dev["phase"] == ("proof" if known else "tool")
            and attempt == decode(data["check/link/dev/0/attempt.json"])
            and not attempt["timeout"]
            and not attempt["truncated"]
            and attempt["exitCode"] == 1
            and attempt["logRef"] == "dev/0/launch.log"
            and "--invocation_id=" + attempt["invocationId"]
            in decode(data[stem + ".command.json"])["argv"],
            "bad development provenance",
        )
        need(
            [d["kind"] for d in dev["diagnostics"]]
            == (["openGoal"] if known else ["unrecognized"] * len(UNKNOWN[case])),
            "incorrect compiler classification",
        )
    else:
        need(
            decode(data["build/link/engine.error.json"])["stage"] == "program",
            "wrong proof stage",
        )
    if known:
        prop, formula, sites = OPEN[case]
    else:
        sites = UNKNOWN[case]
    need(
        len(msg["diagnostics"]) == len(sites),
        "incomplete or duplicated diagnostic list",
    )
    for n, (dg, site) in enumerate(zip(msg["diagnostics"], sites, strict=True)):
        block = dg["facts"][0]
        need(
            block.startswith("error: " + dg["message"] + "\n") and block in log,
            "facts absent from raw log",
        )
        if command == "check":
            raw = dev["diagnostics"][0 if known else n]
            need(
                raw["details"] == block
                and raw["message"] == dg["message"]
                and raw["logRef"] == attempt["logRef"],
                "raw and projected details disagree",
            )
        if known:
            goal, line, gen, term = site
            source = span("bodies/" + case + ".rt", line)
            generated = span("app/src/main.rt", gen)
            clause = dg["expectedClause"]
            statement = dg["facts"][1]
            need(
                sha(clause.encode()) == formula
                and clause in data["source/specs/Contract.antt"].decode(),
                "clause differs from inspected independent specification",
            )
            need(
                statement.startswith("⟦" + term + "⟧ where ")
                and f"goal {goal}, line {gen} : {statement}\n" in block,
                "wrong goal, clause or statement",
            )
            expected = error(
                "OPEN_GOAL",
                "proof",
                4,
                f"`{case}` has goals that its tactic doesn't prove",
                REPAIR,
                operationId=case,
                propertyId=prop,
                goal=goal,
                expectedClause=clause,
                facts=[block, statement],
            )
        else:
            origin, line, gen, col, end, fragment = site
            source = span(origin, line, col, end)
            gfile = (
                "app/src/main.rt"
                if origin.endswith(".rt")
                else (
                    "app/proofs/Lib.antt"
                    if origin.startswith("proofs/")
                    else "app/specs/Lib.antt"
                )
            )
            generated = span(gfile, gen, col, end)
            need(
                fragment in dg["message"]
                and f"--> {gfile}:{gen}:{col}" in block
                and not raw["goals"],
                "unrecognized error lost context or invented goal",
            )
            expected = error(
                "UNKNOWN_DIAGNOSTIC", "tool", 6, dg["message"], READ_ONLY, facts=[block]
            )
        source_link(data, state, source, generated)
        expected.update(
            permittedEdits=permitted,
            protectedDependencies=protected,
            sourceSpan=source,
            generatedSpan=generated,
            logRef=stem + ".log",
        )
        need(
            dg == expected,
            "incorrect Appendix C fields, protection or repair instructions",
        )
    return {
        "code": msg["diagnostics"][0]["code"],
        "runId": msg["runId"],
        "invocationId": msg["invocationId"],
        "records": len(sites),
        "rawLogSha256": sha(data[stem + ".log"]),
        "snapshot": msg["snapshot"],
    }
