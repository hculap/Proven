"""Trusted-side, read-only recheck. No shipping modules or candidate code are loaded."""

import argparse
import sys
from pathlib import Path

HERE = Path(__file__).absolute().parent
sys.path[:0] = [
    str(HERE),
    str(HERE.parent),
    str(HERE.parents[2] / "toolchain/install-checks"),
]

import ledger
import proofs
from capture import Tape
from cases import Exercise
from probes import require, sha
from subjects import (
    APP,
    GOAL,
    SUITES,
    Subjects,
    checksum,
    digest,
    direct,
    encode,
    files,
    identity,
    local,
    read,
    token,
)


def once(seen, value):
    require(value and value not in seen, "absent or replayed identity")
    seen.add(value)


def authorization(run, rel, scope, seen):
    """Check original preflight receipt, process, caller and complete input map."""
    path = direct(run, rel)
    gate = path.parent
    receipt = read(path)
    final = read(direct(gate, "final.json"), receipt["record"])
    request = read(direct(gate, "invocation.json"), receipt["invocation"])
    session = read(direct(gate, "session.json"))
    process = read(direct(gate, "process.json"))
    challenge = receipt["challenge"]
    nonce, number = challenge["nonce"], challenge["request"]
    for v in (nonce, number):
        require(type(v) is int and 0 < v < 2**64, "invalid authorization challenge")
        once(seen, v)
    control = ledger.CHECKER
    require(
        rel == f"acceptance/{number}/receipt.json"
        and final["challenge"] == session["challenge"] == challenge
        and receipt["stage"] == session["stage"] == "authorize"
        and receipt["checker"]
        == session["checker"]["binding"]
        == control["bindingSha256"]
        and session["checker"]["compiler"] == control["compilerSha256"]
        and session["checker"]["elf"] == control["programSha256"]
        and final["status"] == "consumed"
        and final["failure"] is None
        and set(final["files"])
        == {
            "session.json",
            "invocation.json",
            "identities.json",
            "process.json",
            "stdin",
            "stdout",
            "stderr",
        }
        and files(gate)
        == {
            **final["files"],
            "receipt.json": sha(path),
            "final.json": receipt["record"],
        },
        "unbound or incomplete authorization receipt",
    )
    auth, proposal = request["authority"], request["proposal"]
    prefix = f"1 1 {nonce} {number} ".encode()
    sent = (gate / "stdin").read_bytes()
    require(
        sent.startswith(prefix)
        and sent.endswith(b"\n")
        and sent.count(b"\n") == 1
        and process["sent"] == len(sent)
        and process["exit"] == 0
        and process["signal"] is None
        and process["failure"] is None
        and not (gate / "stderr").read_bytes()
        and (gate / "stdout").read_bytes() == prefix + b"0\n"
        and auth["stage"] == proposal["stage"] == "authorize"
        and auth["active"] is True
        and auth["isolated"] is True
        and auth["live"] == auth["reviewed"] == proposal["scope"] == scope
        and auth["action"] == proposal["action"]
        and auth["grant"]["checker"] == receipt["checker"]
        and request["trusted"]["shape"] == request["observed"]["shape"] == "preflight",
        "different authorization, checker status or scope",
    )


def initial_scope(scope, state):
    original = {
        k: v for k, v in state["inputs"].items() if not k.startswith("generated/")
    }
    original["scope/generated-absent"] = digest(b"source only")
    return {**scope, "inputs": identity(original)}


def command(run, observed, scope, seen):
    job = observed["background"]
    inv = token(job["workerInvocationId"] if job else observed["invocation"])
    once(seen, inv)
    path = direct(run, "commands/" + inv + ".json")
    row = read(path)
    require(
        row["runId"] == scope["run"]
        and row["command"] == observed["command"]
        and row["source"] == observed["snapshot"]
        and row["inputs"] == scope["inputs"]
        and row["exit"] == observed["exit"]
        and row["invocation"] == inv
        and type(row["elapsedMs"]) is int
        and row["elapsedMs"] >= 0,
        "missing actual command or different source",
    )
    if job:
        require(
            row["argv"] == ["prove", "--worker", scope["run"], "--json"]
            and row["workerPid"] == job["workerPid"]
            and row["submittedAtMs"] == job["submittedAtMs"]
            and row["startedAtMs"]
            == job["startedAtMs"]
            <= row["finishedAtMs"]
            <= job["finishedAtMs"],
            "unrelated background command",
        )
    return {"record": row, "sha256": sha(path)}


def verified(run, scope, state, subjects, observed, seen):
    reject = observed["view"] == "broken"
    report, artifacts, detail = ledger.verify_run(
        run,
        APP / "out" / run.name,
        scope,
        state,
        subjects.bundle,
        observed["elfSha256"],
        GOAL if reject else None,
        seen,
    )
    once(seen, report["invocation"]["id"])
    once(seen, read(direct(run, "build/request.json"))["root"])
    return {
        "actions": report,
        "outcome": detail,
        "pins": {
            file.relative_to(run).as_posix(): sha(file) for file in artifacts.values()
        },
    }


def trial_order(visible, jobs, app, subjects):
    """Include a stopped job only if another trial actually consumed its sealed cache.

    Cancellation can arrive during fresh strict verification, after an
    already complete diagnostic trial. It still cannot publish a proof.
    """
    if not jobs:
        return visible
    ordered = {}
    needed = set()
    for key, job in reversed(jobs.items()):
        if key in visible:
            ordered[key] = visible[key]
        elif key in needed:
            run = local(app, "out/" + key)
            source = subjects.sources[job["view"]]
            require(
                files(local(run, "source")) == source
                and job["final"]["verdict"] is None,
                "unknown stopped job inputs",
            )
            observed = {
                "snapshot": job["queued"]["snapshot"],
                "name": job["name"],
                "command": "prove",
                "stopped": True,
                "background": job["final"],
                "only": False,
                "exit": 0,
                "receivedUtcNs": (job["final"]["finishedAtMs"] + 1) * 1_000_000,
            }
            ordered[key] = (run, observed, files(local(run, "generated")))
        else:
            continue
        receipt = read(direct(ordered[key][0], "check/incremental.json"))
        for unit in receipt["units"]:
            if unit["originRunId"]:
                needed.add(token(unit["originRunId"]))
    require(needed <= ordered.keys(), "missing cache supplying invocation")
    return dict(reversed(ordered.items()))


def audit_runs(measured, app, raw, subjects, seen):
    from incremental import trials

    links = {}
    trial_runs = {}
    for key, observed in measured["runs"].items():
        once(seen, token(key))
        run = local(app, "out/" + key)
        state = read(direct(run, "state.json"), observed["stateSha256"])
        generated = files(local(run, "generated"))
        for path in (
            "ir.json",
            "openapi.json",
            "bindings.json",
            "sources.json",
            "instance.json",
        ):
            require(
                generated[path] == sha(direct(run, path)), "different generated " + path
            )
        ref = "hello" if observed["view"] == "starter" else "hello-edited"
        require(
            generated["openapi.json"] == subjects.bundle["references/" + ref + ".json"],
            "different generated API",
        )
        source = subjects.sources[observed["view"]]
        scope = ledger.compare_world(
            state, key, subjects.release, subjects.bundle, source, generated
        )
        require(
            scope["project"] == "hello"
            and scope["profile"] == "general-v1"
            and state["sourceId"] == observed["snapshot"],
            "foreign starter or source",
        )
        initial = initial_scope(scope, state)
        preflight = set()
        for rel in state["checkerReceipts"]:
            receipt = read(direct(run, rel))
            if receipt["stage"] != "authorize":
                continue
            proposal = read(direct(run, str(Path(rel).parent / "invocation.json")))[
                "proposal"
            ]
            actual = proposal["scope"]
            require(actual in (initial, scope), "different action inputs")
            authorization(run, rel, actual, seen)
            preflight.add(actual["inputs"])
        require(
            preflight == {scope["inputs"], initial["inputs"]},
            "missing source or generated authorization",
        )
        link = links[key] = {
            "scope": scope,
            "command": command(run, observed, scope, seen),
        }
        if observed["background"]:
            require(
                observed["background"]["inputsSha256"] == initial["inputs"],
                "wrong original job inputs",
            )
        if observed["command"] == "check" or observed["background"]:
            trial_runs[key] = (run, observed, generated)
        if observed["command"] in ("build", "dev") or (
            observed["background"] and observed["exit"] == 0
        ):
            link["verification"] = verified(run, scope, state, subjects, observed, seen)
    for key, job in measured["jobs"].items():
        if key in links:
            continue
        once(seen, token(key))
        run = local(app, "out/" + key)
        submission = read(
            direct(run, "background/submission.json"), job["queued"]["submissionSha256"]
        )
        scope = {
            "project": "hello",
            "profile": "general-v1",
            "run": key,
            "revision": subjects.revision,
            "inputs": submission["inputs"],
        }
        authorization(run, submission["authorization"], scope, seen)
        require(
            job["final"]["verdict"] is None
            and not (run / "bin").exists()
            and not (run / "build/link/products/hello").exists(),
            "a cancelled or superseded job published an executable",
        )
        links[key] = {
            "scope": scope,
            "outcome": job["final"]["phase"],
            "job": job["name"],
        }
    sequence = trial_order(trial_runs, measured["jobs"], app, subjects)
    for key, info in trials(sequence, raw, subjects, seen, app.parents[1]).items():
        links[key]["incremental"] = info
    return links


def audit_one(ns, suite, suffix, release, seen):
    raw = ns.out / suffix
    state = ns.state / suffix
    require(
        raw.resolve(strict=True) == raw and state.resolve(strict=True) == state,
        "indirect guest tree",
    )
    app = local(state, "guest/my-api")
    subjects = Subjects(
        ns.controls, ns.plan_sha256, ns.sdk_lock, local(raw, "documents")
    )
    require(
        all(value == release[key] for key, value in subjects.release.items())
        and subjects.compiler == proofs.PIN["compilerSha256"]
        and subjects.plan["cacheSha256"] == proofs.PIN["cacheSha256"]
        and subjects.bundle
        == ledger.share(read(ns.sdk_lock, release["sdkLockSha256"])),
        "different release, compiler, checker or cache provenance",
    )
    session_file = direct(raw, "session.json")
    session = read(session_file)
    host = session["host"]
    modules = {
        k + ".py": sha(HERE / (k + ".py"))
        for k in ("capture", "cases", "jobs", "run", "subjects")
    }
    modules["probes.py"] = sha(HERE.parent / "probes.py")
    require(
        session["format"] == "proven.developer.capture.v1"
        and session["suite"] == suite
        and session["status"] in ("OBSERVED", "OVER_BUDGET")
        and session["planSha256"] == ns.plan_sha256
        and session["session"] == subjects.plan["session"]
        and session["grants"] == subjects.grants
        and session["release"] == subjects.release
        and session["operatorFiles"] == modules
        and session["compilerSha256"] == subjects.compiler
        and session["cacheSha256"] == subjects.plan["cacheSha256"]
        and session["upstreamCacheFilesSha256"]
        == identity(subjects.plan["cacheContents"])
        and session["initial"] == {"guest": {}, "private": {}}
        and session["finishedUtcNs"] > session["startedUtcNs"]
        and host["tracerPid"] == 0
        and host["machine"][0] == "Linux"
        and host["machine"][4] == "x86_64"
        and host["interfaces"] == [[1, "lo"]]
        and "avx2" in host["flags"].split(),
        "foreign or incomplete measurement context",
    )
    tape = Tape(raw, subjects)
    measured = Exercise(tape, app).exercise(suite)
    require(
        encode(measured)
        == encode(read(direct(raw, "measured.json"), session["measuredSha256"]))
        and measured["eventsSha256"] == session["eventsSha256"]
        and bool(measured["overBudget"]) == (session["status"] == "OVER_BUDGET"),
        "unreconciled live and replay observations",
    )
    links = audit_runs(measured, app, raw, subjects, seen)
    return {
        "sessionSha256": sha(session_file),
        "measuredSha256": session["measuredSha256"],
        "eventsSha256": session["eventsSha256"],
        "status": session["status"],
        "intervalsNs": measured["intervalsNs"],
        "overBudget": measured["overBudget"],
        "runs": links,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("state", "out", "controls", "manifest", "sdk-lock"):
        parser.add_argument("--" + name, type=Path, required=True)
    for name in ("plan-sha256", "manifest-sha256"):
        parser.add_argument("--" + name, type=checksum, required=True)
    parser.add_argument("--suite", choices=(*SUITES, "all"), required=True)
    ns = parser.parse_args()
    for path in (ns.state, ns.out, ns.controls, ns.manifest, ns.sdk_lock):
        require(
            path.is_absolute() and path.resolve(strict=True) == path,
            "indirect input path",
        )
    release = read(ns.manifest, ns.manifest_sha256)
    seen = set()
    suites = SUITES if ns.suite == "all" else (ns.suite,)
    data = {
        s: audit_one(ns, s, s if ns.suite == "all" else "", release, seen)
        for s in suites
    }
    summary = {
        "format": "proven.developer.replay.v1",
        "manifestSha256": ns.manifest_sha256,
        "planSha256": ns.plan_sha256,
        "release": release["source"],
        "sdkLockSha256": release["sdkLockSha256"],
        "cliSha256": release["cliSha256"],
        "suites": data,
    }
    print(encode(summary).decode())
    return 5 if any(x["overBudget"] for x in data.values()) else 0


if __name__ == "__main__":
    sys.exit(main())
