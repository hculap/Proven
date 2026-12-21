"""Preserve only the named, consumed checker decision before a T12 pilot expires."""

import re

from capture import REPO, compact, copy, digest, direct, read, require, sha, snapshot

TRACE = {"invocation.json", "identities.json", "session.json", "process.json", "stdin", "stdout", "stderr"}
RECORD = TRACE | {"final.json", "receipt.json"}
STAGES = {"authorize": 1, "display": 2, "prove": 3, "strict": 4}
REPORT_STAGES = {
    "report.ok.json": "strict",
    "report.ok.text": "strict",
    "report.working.json": "display",
    "report.subset.json": "prove",
}
REFUSALS = {"report.escape.json", "report.mixed.json", "report.mixed.text"}
LOCK = REPO / "toolchain/cycle/acceptance.lock.json"


def decision(folder, files, request, stage, scope, caller):
    receipt = read(folder / "receipt.json")
    challenge = receipt["challenge"]
    nonce = challenge["nonce"]
    require(
        all(type(n) is int and 0 < n < 2**64 for n in (nonce, challenge["request"]))
        and nonce != request == challenge["request"]
        and receipt["stage"] == stage
        and receipt["record"] == files["final.json"]
        and receipt["invocation"] == files["invocation.json"],
        "unrelated CLI checker receipt",
    )
    final = read(folder / "final.json")
    session = read(folder / "session.json")
    pin = read(LOCK)
    invocation = read(folder / "invocation.json")
    authority, proposal = invocation["authority"], invocation["proposal"]
    require(
        final["status"] == "consumed"
        and final["failure"] is None
        and final["files"] == {k: files[k] for k in TRACE}
        and compact(final["challenge"]) == compact(challenge) == compact(session["challenge"])
        and session["checker"]["binding"] == receipt["checker"] == pin["bindingSha256"]
        and session["checker"]["elf"] == pin["programSha256"]
        and session["checker"]["compiler"] == pin["compilerSha256"]
        and session["stage"] == authority["stage"] == proposal["stage"] == stage
        and authority["live"] == authority["reviewed"] == proposal["scope"] == scope
        and authority["action"] == proposal["action"]
        and (caller is None or proposal["action"]["caller"] == caller),
        "different CLI checker session, input scope or consumed record",
    )
    process = read(folder / "process.json")
    sent = direct(folder / "stdin").read_bytes()
    prefix = f"1 {STAGES[stage]} {nonce} {request}".encode()
    require(
        type(process["exit"]) is int and process["exit"] == 0
        and process["failure"] is process["signal"] is None
        and type(process["sent"]) is int and process["sent"] == len(sent)
        and sent.startswith(prefix + b" ")
        and direct(folder / "stdout").read_bytes() == prefix + b" 0\n"
        and direct(folder / "stderr").read_bytes() == b"",
        "different CLI checker process or response",
    )


def retain(pilot, origin, raw, event):
    """Use report-relative paths so the copied link works after extraction."""
    case = event["case"]
    require(direct(raw, True).name == case, "different CLI attachment directory")
    report = read(raw / "report.json")
    run = report["run"]
    ref = report["checks"]["checkerReceipt"]
    pins = {"report.json": digest(event["reportJson"].encode())}
    require(
        sha(raw / "report.json") == sha(origin / "report.json") == pins["report.json"]
        and run["runId"] == pilot.run_id and run["commit"] == pilot.plan["revision"],
        "different CLI report subject",
    )
    if case in REFUSALS:
        require(ref is None and origin != pilot.selected and run["status"] == "REJECTED",
                "unexpected CLI refusal decision")
        return pins
    match = re.fullmatch(r"acceptance/([1-9][0-9]{0,19})/receipt\.json", ref) if isinstance(ref, str) else None
    require(match and int(match[1]) < 2**64 and origin == pilot.selected,
            "missing or unsafe CLI checker receipt")
    prefix = "acceptance/" + match[1]
    source = direct(origin / prefix, True)
    files = snapshot(source)
    require(files.keys() == RECORD, "incomplete CLI checker decision")
    pins.update({prefix + "/" + key: value for key, value in files.items()})
    anchor = read(pilot.private / "records" / (pilot.run_id + ".json"))
    state = read(origin / "state.json")
    inputs = report["inputs"]["files"]
    require(
        state["runId"] == anchor["runId"] == pilot.run_id
        and state["revision"] == run["commit"]
        and state["sourceId"] == anchor["sourceId"]
        and state["profile"] == run["profile"]
        and state["project"] == anchor["project"]
        and state["inputs"] == inputs and inputs["toolchain/acceptance.lock.json"] == sha(LOCK)
        and inputs["toolchain/cli"] == pilot.plan["cliSha256"]
        and digest(compact(inputs)) == anchor["inputsSha256"] == report["inputs"]["sha256"]
        and state["checkerReceipts"] and state["checkerReceipts"][-1] == ref
        and anchor["files"]["state.json"] == sha(origin / "state.json")
        and pins.items() <= anchor["files"].items()
        and snapshot(pilot.private / "checker/requests" / match[1])
        == {k: files[k] for k in RECORD - {"receipt.json"}},
        "unbound CLI report, checker decision or private record",
    )
    # A working report reads the source-only scope. A subset report verifies
    # the existing program before rejecting incomplete tests. Priority and
    # truncation carry the preceding authorization, not a new strict verdict.
    stage = REPORT_STAGES.get(case, "authorize")
    if stage == "display":
        inputs = {k: v for k, v in inputs.items() if not k.startswith("generated/")}
        inputs["scope/generated-absent"] = digest(b"source only")
    scope = {
        "project": state["project"], "profile": state["profile"], "run": pilot.run_id,
        "revision": run["commit"], "inputs": digest(compact(inputs)),
    }
    caller = None
    if case in REPORT_STAGES:
        caller = digest(compact(["local-cli", pilot.plan["cliSha256"], run["invocationId"]]))
    decision(source, files, int(match[1]), stage, scope, caller)
    target = raw / "acceptance"
    target.mkdir(mode=0o700)
    for name in sorted(files):
        copy(source / name, raw / prefix / name)
    require(snapshot(raw / prefix) == files == snapshot(source), "changed CLI checker attachment")
    return pins
