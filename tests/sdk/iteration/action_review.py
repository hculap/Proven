"""Rebind emitted proof roles to raw compiler actions. Offline, independent of timing."""

from datetime import datetime

import ledger
import proofs
from authorizations import once
from policies import Installed, approvals, struct
from probes import require, sha
from subjects import (
    APP,
    GOAL,
    PROOF,
    direct,
    encode,
    files,
    local,
    read,
    token,
)


def generated_sources(run, fixture, view):
    generated = files(local(run, "generated"))
    for name in (
        "ir.json",
        "openapi.json",
        "bindings.json",
        "sources.json",
        "instance.json",
    ):
        require(generated[name] == sha(direct(run, name)), "different staged " + name)
    require(
        generated["openapi.json"] == fixture.bundle[fixture.rules[view]["reference"]]
        and generated["app/src/openapi.json"] == generated["openapi.json"]
        and direct(run, "generated/app/" + PROOF)
        .read_bytes()
        .startswith(direct(run, "source/" + PROOF).read_bytes()),
        "application input not bound to generated proof or approved OpenAPI",
    )
    return generated


def engine(run, fixture, state, report):
    detail = report["actions"]
    header = report["invocation"]
    record = read(direct(run, "build/link/engine.json"))
    program = record["program"]
    target = "//app:" + fixture.publication
    require(
        record["kind"] == "BUILT"
        and program["target"] == target
        and program["invocation"]["invocationId"] == header["id"]
        and program["compilerSha256"] == fixture.compiler
        and program["libraryLockSha256"]
        == state["inputs"]["toolchain/library.lock.json"]
        and program["cacheArchiveSha256"] == proofs.PIN["cacheSha256"]
        and program["archivedSha256"] == header["elfSha256"]
        and program["logs"]
        and all(
            sha(direct(run, "build/link/" + path)) == pin
            for path, pin in program["logs"].items()
        ),
        "different proof engine, compiler, sources, invocation or logs",
    )
    inputs = read(direct(run, "build/link/inputs.json"))
    sources = {
        prefix + "/" + k: v
        for prefix, data in inputs.items()
        for k, v in data.items()
        if k != "BUILD.bazel"
    }
    require(program["sources"] == sources, "different source dependency map")
    binding = read(direct(run, "binding-audit.json"))
    require(
        binding["variant"] == "production"
        and binding["target"] == target
        and binding["declarationSha256"] == state["inputs"]["project/api.toml"]
        and binding["files"] == state["generated"]
        and binding["instanceSha256"] == state["generated"]["instance.json"]
        and binding["appSources"]
        == {k: v for k, v in sources.items() if k.startswith("app/")},
        "substituted binding, instance or declaration",
    )
    # ledger.verify_run has already proved each edge, command, digest and source
    # against both the plan and the execution records. Check the checker's projection too.
    rows = {a["output"]: a for a in program["actions"]}
    require(
        len(rows) == len(program["actions"]) and rows.keys() == detail.keys(),
        "missing recorded action",
    )
    remaining = set(rows)
    for spawn in proofs.logs(direct(run, "build/link/program/spawns.json")):
        (primary,) = set(spawn["listedOutputs"]) & remaining
        remaining.remove(primary)
        projected = rows[primary]
        record = detail[primary]
        require(
            projected["inputCount"] == len(spawn["inputs"])
            and projected["metrics"] == spawn["metrics"]
            and projected["runner"] == "processwrapper-sandbox"
            and all(
                projected[k] == record[k]
                for k in (
                    "mnemonic",
                    "target",
                    "actionKey",
                    "exitCode",
                    "inputsSha256",
                    "runner",
                )
            )
            and projected["outputs"]
            == {r["path"]: r["digest"]["hash"] for r in spawn["actualOutputs"]},
            "recorded action differs from actual action",
        )
    require(not remaining, "omitted actual action")
    selected = {}
    for name in ("RattleTheorem", "RattleBodies", "RattleVerdict", "RattlePublish"):
        (selected[name],) = [
            a
            for a in program["actions"]
            if a["mnemonic"] == name and a["target"] == target
        ]
    return program, binding, selected


def prove_logs(run, scope, state, subject, report):
    review = read(direct(run, state["proof"]["receipt"]))
    invocation = read(
        direct(
            run,
            state["proof"]["receipt"].removesuffix("receipt.json") + "invocation.json",
        ),
        review["invocation"],
    )
    program, binding, actions = engine(run, subject, state, report)
    elf = state["proof"]["identity"]
    seal = {
        "verdict": struct(actions["RattleVerdict"]),
        "publication": struct(actions["RattlePublish"]),
        "verdictBytes": elf,
        "publishedBytes": elf,
        "elf": elf,
    }
    require(
        len(set(seal.values())) == 3, "missing distinct proof and publication events"
    )
    bound = {"scope": scope, "seal": seal}
    protected = invocation["authority"]["baseline"]["protected"]
    entries = []
    logs = {}
    for node in protected:
        kind = node["role"]
        require(kind in ("proof", "structural"), "unsupported proof role")
        action = actions["RattleTheorem" if kind == "proof" else "RattleBodies"]
        pin = struct(
            [
                kind,
                bound,
                node,
                program["sources"],
                program["logs"],
                binding,
                action,
                actions["RattleVerdict"],
                actions["RattlePublish"],
            ]
        )
        logs[node["key"]] = pin
        entries.append(
            {
                "node": node,
                "bound": bound,
                "full": True,
                "executed": True,
                "production": True,
                "status": "proved" if kind == "proof" else "structural",
                "log": pin,
            }
        )
    require(
        len(set(logs.values())) == len(protected)
        and encode(invocation["trusted"])
        == encode({"shape": "artifact", "proof": {"seal": seal, "logs": logs}})
        and encode(invocation["observed"])
        == encode(
            {
                "shape": "artifact",
                "build": {
                    "before": scope,
                    "after": scope,
                    "transport": "native",
                    "verdict": bound,
                    "published": bound,
                    "obligations": entries,
                },
            }
        ),
        "incomplete or unlinked production obligation",
    )
    return logs


def verified(run, fixture, scope, state, obs, seen):
    rejected = obs["view"] == "broken"
    report, artifacts, detail = ledger.verify_run(
        run,
        APP / "out" / run.name,
        scope,
        state,
        fixture.bundle,
        obs["elfSha256"],
        GOAL if rejected else None,
        seen,
        name=fixture.publication,
    )
    once(seen, report["invocation"]["id"])
    once(seen, read(direct(run, "build/request.json"))["root"])
    proof_logs = {} if rejected else prove_logs(run, scope, state, fixture, report)
    return {
        "actions": report,
        "outcome": detail,
        "obligations": proof_logs,
        "artifacts": {k: ledger.reference(run, path) for k, path in artifacts.items()},
    }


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
            "different worker command",
        )
    return {"record": row, "sha256": sha(path)}


def stage(run, fixture, scope, state, obs, seen, elapsed, earliest):
    review = Installed(fixture, obs["view"])
    receipts = approvals(run, review, scope, state, obs, seen)
    actual = command(run, obs, scope, seen)
    require(
        earliest // 1_000_000 <= state["started"]
        and state["started"] * 1000
        <= receipts[0]["timeMicros"]
        <= receipts[-1]["timeMicros"]
        <= obs["receivedUtcNs"] // 1000
        and actual["record"]["elapsedMs"] * 1_000_000 <= elapsed,
        "early, late or overly long action",
    )
    link = {"gates": receipts, "command": actual, "scope": scope}
    if obs["background"] and obs["exit"]:
        require(
            not (run / "build").exists() and not (run / "bin").exists(),
            "unexpected publication following failed worker trial",
        )
    else:
        verified_program = link["verification"] = verified(
            run, fixture, scope, state, obs, seen
        )
        invocation = verified_program["actions"]["invocation"]
        start = datetime.fromisoformat(invocation["start"]).timestamp()
        finish = datetime.fromisoformat(invocation["finish"]).timestamp()
        require(
            state["started"] / 1e3 <= start <= finish <= obs["receivedUtcNs"] / 1e9,
            "proof execution outside current action",
        )
    return link
