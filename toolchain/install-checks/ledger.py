"""Reconstruct the SDK action ledger from launches, inputs, receipts and archived bytes."""

from pathlib import Path

import proofs
from common import (
    REPO,
    canonical,
    checksum,
    digest,
    direct,
    local,
    parse,
    read,
    require,
    sha,
    token,
    tree,
)

PROOF_COMMANDS = ("dev", "build", "repeat", "prove", "edited", "repaired")
EXERCISE = Path("/work/guest/my-api")
CHECKER = read(REPO / "toolchain/cycle/acceptance.lock.json")


def reference(root, path):
    return {"file": path.relative_to(root).as_posix(), "sha256": sha(path)}


def sub(values, prefix):
    return {k[len(prefix) :]: v for k, v in values.items() if k.startswith(prefix)}


def share(manifest):
    rows = sub(manifest["entries"], "share/")
    require(rows and all(v["kind"] in {"file", "directory"} for v in rows.values()), "invalid policy tree")
    result = {k: v["sha256"] for k, v in rows.items() if v["kind"] == "file"}
    require(
        result["checker/program"] == CHECKER["programSha256"]
        and result["checker/binding.json"] == CHECKER["bindingSha256"],
        "unrelated checker in policy",
    )
    return result


def compare_world(state, run_id, release, bundle, source, generated):
    project, profile = state["project"], state["profile"]
    revision = release["source"]["revision"]
    identity = canonical([project, profile, source, bundle, revision, release["cliSha256"]])
    inputs = state["inputs"]
    require(
        state["schemaVersion"] == 1
        and state["runId"] == run_id
        and state["revision"] == revision
        and state["sourceId"] == identity
        and inputs == state["after"]
        and state["generated"] == generated,
        "foreign or stale state",
    )
    expected = {
        "toolchain/cli": release["cliSha256"],
        "toolchain/sdk.lock.json": release["sdkLockSha256"],
        "toolchain/library.lock.json": sha(REPO / "toolchain/library.lock.json"),
        "toolchain/acceptance.lock.json": sha(REPO / "toolchain/cycle/acceptance.lock.json"),
        "toolchain/settings": checksum(inputs["toolchain/settings"]),
    }
    for base, values in (("authority", bundle), ("project", source), ("generated", generated)):
        expected.update({base + "/" + key: value for key, value in values.items()})
    require(expected == inputs, "wrong or incomplete source, SDK or authority bindings")
    return {
        "project": project,
        "profile": profile,
        "inputs": canonical(inputs),
        "revision": revision,
        "run": run_id,
    }


def receipt(root, rel, scope, elf, seen, phase):
    path = local(root, rel)
    directory = path.parent
    accepted = read(path)
    challenge = accepted["challenge"]
    nonce, request = challenge["nonce"], challenge["request"]
    require(
        all(type(i) is int and 0 < i < 2**64 and i not in seen for i in [nonce, request])
        and nonce != request
        and rel == f"acceptance/{request}/receipt.json",
        "replayed receipt",
    )
    seen.update([nonce, request])
    final = read(directory / "final.json", accepted["record"])
    measured = tree(directory)
    require(
        final["challenge"] == challenge
        and final["status"] == "consumed"
        and final["failure"] is None
        and set(final["files"])
        == {"session.json", "invocation.json", "identities.json", "process.json", "stdin", "stdout", "stderr"}
        and measured == {**final["files"], "receipt.json": sha(path), "final.json": accepted["record"]},
        "receipt transcript differs",
    )
    session = read(directory / "session.json")
    process = read(directory / "process.json")
    message = read(directory / "invocation.json", accepted["invocation"])
    pin = session["checker"]
    require(
        accepted["stage"] == session["stage"] == phase
        and session["challenge"] == challenge
        and pin["binding"] == accepted["checker"] == CHECKER["bindingSha256"]
        and pin["compiler"] == CHECKER["compilerSha256"]
        and pin["elf"] == CHECKER["programSha256"],
        "checker, request or stage changed",
    )
    line = (directory / "stdin").read_bytes()
    prefix = f"1 {3 if phase == 'prove' else 4} {nonce} {request}".encode()
    require(
        line.startswith(prefix + b" ")
        and line.endswith(b"\n")
        and line.count(b"\n") == 1
        and len(line) == process["sent"]
        and process["exit"] == 0
        and process["signal"] is None
        and process["failure"] is None
        and (directory / "stderr").read_bytes() == b""
        and (directory / "stdout").read_bytes() == prefix + b" 0\n",
        "invalid checker process response",
    )
    authority, proposal = message["authority"], message["proposal"]
    wanted, actual = message["trusted"], message["observed"]
    kind = "artifact" if phase == "prove" else "suite"
    require(
        wanted["shape"] == actual["shape"] == kind
        and authority["active"] is True
        and authority["isolated"] is True
        and authority["stage"] == proposal["stage"] == phase
        and authority["baseline"] == proposal["measured"]
        and authority["grant"] == authority["baseline"]["trust"]
        and authority["grant"]["checker"] == accepted["checker"]
        and authority["live"] == authority["reviewed"] == proposal["scope"] == scope
        and authority["action"] == proposal["action"],
        "foreign operator or proposal",
    )
    seal = wanted["proof"]["seal"]
    bound = {"scope": scope, "seal": seal}
    build = actual["build"]
    require(
        seal["verdictBytes"] == seal["publishedBytes"] == seal["elf"] == elf
        and build["before"] == build["after"] == scope
        and build["transport"] == "native"
        and build["verdict"] == build["published"] == bound
        and [r["node"] for r in build["obligations"]] == authority["baseline"]["protected"]
        and build["obligations"]
        and all(
            r["bound"] == bound
            and r["full"] is True
            and r["executed"] is True
            and r["production"] is True
            and r["status"] in {"proved", "structural"}
            and r["log"] == wanted["proof"]["logs"][r["node"]["key"]]
            for r in build["obligations"]
        ),
        "publication proof not bound to checker evidence",
    )
    if phase == "strict":
        report = actual["report"]
        require(
            report["live"] == bound
            and report["tested"] == elf
            and report["finalScope"] == scope
            and report["transcript"] == wanted["links"]["transcript"]
            and report["checks"]
            and all(row["passed"] and row["full"] and row["executed"] for row in report["checks"]),
            "incomplete strict report",
        )
    return message


def locate(step, capture):
    if step["name"] == "broken":
        result = read(capture / "broken/stdout", step["stdoutSha256"])
        require(
            step["status"] == 4
            and result["diagnostics"]
            and all(d["code"] == "OPEN_GOAL" and d["goal"] == step["goal"] for d in result["diagnostics"]),
            "wrong failure attribution",
        )
        return token(result["runId"]), None
    if "live" in step:
        path, elf = step["live"]["path"], step["live"]["sha256"]
    else:
        path, elf = step["elf"], step["elfSha256"]
    parts = Path(path).relative_to(EXERCISE).parts
    require(len(parts) == 4 and parts[0] == "out" and parts[2:] == ("bin", "hello"), "wrong publication path")
    run_id = token(parts[1])
    require(step.get("runId", run_id) == run_id, "mixed step and publication")
    return run_id, checksum(elf)


def request(directory, remote_run, scope, generated, bundle, name):
    build = directory / "build"
    req = read(build / "request.json")
    link = remote_run / "build/link"
    workspace = Path(req["root"])
    require(
        workspace.name == "module"
        and workspace.is_relative_to("/work")
        and ".." not in workspace.parts
        and not workspace.is_relative_to(EXERCISE),
        "unexpected staging directory",
    )
    sources = {"app": sub(generated, "app/"), "runtime": sub(bundle, "runtime/")}
    require(
        req
        == {
            "runId": scope["run"],
            "revision": scope["revision"],
            "project": scope["project"],
            "profile": scope["profile"],
            "name": name,
            "before": scope["inputs"],
            "source": canonical(sources),
            "generated": canonical(generated),
            "root": str(workspace),
            "link": str(link),
            "compiler": proofs.PIN["compilerSha256"],
            "cache": proofs.PIN["cacheSha256"],
        }
        and read(build / "after.json")
        == {"runId": scope["run"], "inputs": scope["inputs"], "source": canonical(sources)},
        "stale command inputs",
    )
    rc = (REPO / ".bazelrc").read_text() + (
        "common --repo_env=CC=/sdk/bin/cc\ncommon --repository_cache=/sdk/lib/repos\n"
        f"common --repo_contents_cache={workspace.parent}/home/repos\ncommon --repository_disable_download\n"
    )
    require(
        direct(build / ".bazelrc").read_text() == rc
        and sha(build / ".bazelversion") == sha(REPO / ".bazelversion")
        and sha(build / "MODULE.bazel.lock") == sha(REPO / "MODULE.bazel.lock")
        and direct(build / "MODULE.bazel").read_text()
        == (REPO / "MODULE.bazel").read_text().replace("upstream/rattle", "/sdk/lib/upstream/rattle"),
        "mutable or unauthenticated build rules",
    )
    return workspace, link, sources


def verify_run(directory, remote_run, scope, state, bundle, elf, goal, seen, *, name="hello"):
    token(name)
    build = directory / "build"
    link = build / "link"
    generated = state["generated"]
    workspace, remote, inputs = request(directory, remote_run, scope, generated, bundle, name)
    audit = proofs.join(link, name, workspace, remote, inputs, goal)
    require(audit["invocation"]["elfSha256"] == elf, "different live and verified executables")
    files = {
        "graph": link / "program.json",
        "execution": link / "program/spawns.json",
        "validation": link / "program/events.jsonl",
        "command": link / "program/launch.command.json",
        "log": link / "program/launch.log",
        "metrics": link / "program/launch.metrics.json",
        "state": directory / "state.json",
        "request": build / "request.json",
    }
    if goal is not None:
        diagnostics = [parse(row) for row in direct(directory / "diagnostics.jsonl").read_text().splitlines()]
        require(
            state["proof"] is None
            and not (directory / "bin").exists()
            and diagnostics
            and diagnostics == state["diagnostics"]
            and all(
                d["phase"] == "proof"
                and d["code"] == "OPEN_GOAL"
                and d["goal"] == goal
                and d["logRef"] == "build/link/program/launch.log"
                for d in diagnostics
            ),
            "foreign rejection or published rejected candidate",
        )
        files.update(diagnostic=directory / "diagnostics.jsonl")
        return audit, files, {"goal": goal, "proofRejected": True, "publicationCount": 0}
    proof = read(directory / "bin/publication.json")
    executable = directory / "bin" / name
    require(
        proof == state["proof"]
        and proof["status"] == "PROVED"
        and proof["identity"] == elf
        and proof["name"] == name
        and proof["inputSha256"] == scope["inputs"]
        and proof["directory"] == "build"
        and proof["executable"] == "bin/" + name
        and sha(executable) == elf
        and proof["receipt"] in state["checkerReceipts"],
        "foreign proof receipt",
    )
    receipt(directory, proof["receipt"], scope, elf, seen, "prove")
    files.update(
        verdict=link / "products" / (name + ".verdict"),
        published=executable,
        checker=directory / proof["receipt"],
        publication=directory / "bin/publication.json",
    )
    return (
        audit,
        files,
        {
            "fullProgram": True,
            "verdictExecuted": True,
            "publishExecuted": True,
            "publishVerdictSha256": elf,
            "verifiedElfSha256": elf,
            "publishedElfSha256": elf,
        },
    )


def actions(out):
    capture = out / "exercise/result/capture"
    app = out / "exercise-state/guest/my-api"
    session = read(capture / "session.json")
    plan = read(out / "plan.json", session["planSha256"])
    release = read(out / "manifest.json")
    sdk = read(out / "sdk.lock.json", release["sdkLockSha256"])
    bundle = share(sdk)
    base = sub(bundle, "examples/hello/")
    edited = dict(base)
    edited.update({k: digest(change["text"].encode()) for k, change in plan["edit"].items()})
    broken = dict(edited)
    broken.update({k: digest(change["text"].encode()) for k, change in plan["broken"].items()})
    require(
        base == tree(capture / "starter") and edited == sub(bundle, "examples/hello-edited/"),
        "starter or edited project differs from SDK",
    )
    table = {step["name"]: step for step in session["steps"]}
    require(len(table) == len(session["steps"]), "duplicate observed command")
    links = {}
    seen = set()
    seen_runs = set()
    seen_launches = set()
    for label in (*PROOF_COMMANDS, "broken"):
        step = table[label]
        run_id, elf = locate(step, capture)
        require(run_id not in seen_runs, "proof run reused")
        seen_runs.add(run_id)
        directory = local(app, "out/" + run_id)
        source = tree(directory / "source")
        expected = broken if label == "broken" else edited if label in ("edited", "repaired") else base
        require(
            source == step["inputs"] == expected
            and canonical(source) == step["inputsSha256"] == step["afterInputsSha256"],
            "observed sources differ from the build",
        )
        generated = tree(directory / "generated")
        for key in ("ir.json", "openapi.json", "bindings.json", "sources.json", "instance.json"):
            require(generated[key] == sha(directory / key), f"substituted {key}")
        state = read(directory / "state.json")
        scope = compare_world(state, run_id, release, bundle, source, generated)
        require(scope["project"] == "hello" and scope["profile"] == "general-v1", "foreign starter profile")
        goal = plan["goal"] if label == "broken" else None
        audit, files, status = verify_run(
            directory, EXERCISE / "out" / run_id, scope, state, bundle, elf, goal, seen
        )
        launch = audit["invocation"]["id"]
        require(launch not in seen_launches, "reused launch")
        seen_launches.add(launch)
        if label == "prove":
            proofs_found = [
                rel for rel in state["checkerReceipts"] if read(local(directory, rel))["stage"] == "strict"
            ]
            require(
                proofs_found
                and state["verifiedTests"]
                and state["verifiedMutations"]
                and not state["subset"],
                "missing strict verdict",
            )
            receipt(directory, proofs_found[-1], scope, elf, seen, "strict")
            files["strict"] = directory / proofs_found[-1]
        links[label] = {
            "runId": run_id,
            "inputsSha256": step["inputsSha256"],
            "compilerSha256": proofs.PIN["compilerSha256"],
            "events": audit,
            **status,
            "files": {key: reference(out, path) for key, path in files.items()},
        }
    return links
