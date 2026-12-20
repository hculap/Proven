"""Reconcile signed installed SDK observations as data. Never launch retained code."""

import collections
import re
from pathlib import Path

import hosted
import probe

from tests.decision import loss
from tests.decision import mcp_call as mcp
from toolchain.cli.prepare import checksums, require, sha, snapshot
from toolchain.cycle.measurement import tracked
from toolchain.trials.channel import identity

client = probe.client
release = hosted.release


def read(path):
    return mcp.parse(path.read_bytes())


def same(actual, expected, reason):
    require(mcp.encode(actual) == mcp.encode(expected), reason)


def installation(evidence, doc, custody):
    sdk = doc["sdk"]
    signed = sdk["release"]
    control = custody["control"]
    number = custody["run"]
    require(
        (evidence / "archive-identity.txt").read_text() == f"{control} installed {number} 1\n"
        and sha(evidence / "request.json") == custody["ticketSha256"],
        "different installed assignment",
    )
    same(read(evidence / "request.json"), doc, "foreign SDK")
    sources = checksums(evidence / "inputs.sha256")
    require(sources == tracked(control), "unrelated checked-out inputs")
    records = evidence / "signed-release"
    transfer = release.review.audit.sample(evidence / "public-download")
    require(transfer["exit"] == 0, "public download failed")
    same(
        read(evidence / "source.json"),
        {
            "artifact": sdk["artifact"],
            "run": sdk["identity"]["run"],
            "builder": signed["jobs"]["build"],
            "sdk": sdk,
            "assignment": doc,
            "controller": control,
            "job": f"gh-{number}-1",
            "transfer": transfer,
            "recordsSha256": identity(snapshot(records)),
        },
        "wrong release source, transfer or evidence",
    )
    checked = records / "signature-check/verified.json"
    require(
        sha(checked) == signed["verifiedSha256"]
        and sha(records / "anchor/anchor.json") == signed["anchorSha256"]
        and sha(records / "review/build.json") == sdk["receiptSha256"]
        and sha(evidence / "installed-manifest.json") == signed["manifestSha256"]
        and sha(evidence / "installed-sigstore.json") == signed["bundleSha256"]
        and sha(evidence / "sdk.lock.json") == sdk["sdkLockSha256"],
        "different installed or authenticated release",
    )
    release.review.signature(
        read(evidence / "installed-verification.json"),
        read(checked)["subject"],
        signed["authority"]["policy"],
    )
    before = read(evidence / "before.json")
    same(read(evidence / "after.json"), before, "installation changed")
    require(
        before["sourceRevision"] == sdk["identity"]["revision"]
        and all(before[k] == sdk[k] for k in ("cliSha256", "compilerSha256", "sdkLockSha256")),
        "wrong installed inventory",
    )
    cat = read(evidence / "catalogue.json")
    share = {
        k.removeprefix("share/"): v["sha256"]
        for k, v in read(evidence / "sdk.lock.json")["entries"].items()
        if k.startswith("share/") and v["kind"] == "file"
    }
    original = {k.removeprefix("checker/"): v for k, v in share.items() if k.startswith("checker/")}
    program = original.pop("program")
    require(
        cat["share"] == share
        and cat["cli"] == sdk["cliSha256"]
        and cat["lock"] == sdk["sdkLockSha256"]
        and program == loss.PIN["elf"] != cat["substitute"]
        and original["binding.json"] == loss.PIN["binding"]
        and re.fullmatch("[0-9a-f]{64}", cat["substitute"]),
        "incorrect checker or SDK",
    )
    same(
        read(evidence / "roster.json"),
        {
            "views": {"missing": original, "swapped": {**original, "program": cat["substitute"]}},
            "trusted": {
                **{k: sources[k] for k in hosted.CURATED},
                "catalogue.json": sha(evidence / "catalogue.json"),
            },
            "substitute": "/usr/bin/true",
        },
        "wrong control inputs or view",
    )
    starter = release.starter(before["sourceRevision"])
    require(identity(starter) == signed["starterSha256"], "wrong original starter")
    for alias in ("examples/hello/", "templates/hello/"):
        require(
            {k[len(alias) :]: v for k, v in share.items() if k.startswith(alias)} == starter,
            "changed starter alias",
        )
    source = probe.key(
        ["hello", "general-v1", starter, share, before["sourceRevision"], cat["cli"]]
    )
    return cat, starter, source


def frames(sent, received, tool, args, reply):
    """Reconstruct the one modern use of the default read-only MCP session."""
    require(len(sent) == len(received) == 3, "missing or additional installed MCP frame")
    meta = {
        mcp.MCP + "protocolVersion": mcp.MODERN,
        mcp.MCP + "clientInfo": mcp.CLIENT,
        mcp.MCP + "clientCapabilities": {},
    }
    for i, method in enumerate(("server/discover", "tools/list", "tools/call"), 1):
        params = {"_meta": meta}
        if i == 3:
            params.update(name="proven_" + tool, arguments=args)
        same(
            sent[i - 1],
            {"id": i, "method": method, "params": params, "jsonrpc": "2.0"},
            "unexpected installed MCP request",
        )
        row = received[i - 1]
        body = row["result"]
        require(
            set(row) == {"id", "result", "jsonrpc"}
            and type(row["id"]) is int
            and row["id"] == i
            and row["jsonrpc"] == "2.0"
            and body["resultType"] == "complete"
            and body["_meta"][mcp.MCP + "serverInfo"]["name"] == "proven"
            and body["_meta"]["dev.proven/schemaVersion"] == 1,
            "unexpected installed MCP response",
        )
    require(
        mcp.MODERN in received[0]["result"]["supportedVersions"]
        and "tools" in received[0]["result"]["capabilities"]
        and sorted(t["name"] for t in received[1]["result"]["tools"])
        == sorted("proven_" + name for name in mcp.SUCCESSES)
        and body["isError"] is (reply["exit"] != 0),
        "incomplete discovery or conflicting MCP status",
    )
    (text,) = body["content"]
    require(text["type"] == "text", "lost MCP text")
    same(body["structuredContent"], reply, "different MCP body")
    same(mcp.parse(text["text"].encode()), reply, "different MCP text")


def wire(folder, op, app, run, source, cli):
    remote = Path("/work/guest") / app.name
    argv, cwd = client.invocation(op, remote, run)
    command = {
        "argv": argv,
        "cwd": str(cwd),
        "environment": client.ENV,
        "cliSha256": cli,
        "priorRun": run,
        "operation": op,
    }
    proc = read(folder / "process.json")
    reply = read(folder / "response.json")
    require(
        type(reply["exit"]) is int
        and type(proc["processExit"]) is int
        and proc["pid"] > 0
        and 0 < proc["startNs"] < proc["stopNs"],
        "missing process or status",
    )
    sent, received, err = [(folder / k).read_bytes() for k in ("stdin", "stdout", "stderr")]
    if op in client.READ:
        tool = client.READ[op]
        args = mcp.arguments(tool, run, "hello", source)
        command.update(
            version="modern",
            protocolVersion=mcp.MODERN,
            tool=tool,
            arguments=args,
            timeoutSeconds=300,
        )
        require(
            proc["processExit"] == 0
            and sent.endswith(b"\n")
            and received.endswith(b"\n")
            and proc["startNs"] <= proc["discoveredNs"] <= proc["callNs"] <= proc["stopNs"],
            "failed MCP process or incomplete frame",
        )
        frames(
            [mcp.parse(line) for line in sent.splitlines()],
            [mcp.parse(line) for line in received.splitlines()],
            tool,
            args,
            reply,
        )
    else:
        require(
            not sent
            and proc["processExit"] == reply["exit"]
            and received.endswith(b"\n")
            and received.count(b"\n") == 1,
            "wrong native CLI exit or streams",
        )
        same(mcp.parse(received), reply, "different recorded CLI response")
    same(read(folder / "command.json"), command, "wrong invocation or environment")
    require(err == client.expected_stderr(app, op, reply), "unexplained stderr")
    return proc, reply


def refused(checker, row, folder, before, proc, reply, index):
    """A positive response existed, then disappeared before final consumption."""
    key = row["lost"]
    path = checker / "requests" / key
    log = loss.session(path)
    final = read(path / "final.json")
    call = read(path / "process.json")
    event = read(folder / "lost.json")
    previous = {k: v for k, v in before["controller"].items() if k != "format.json"}
    require(
        log["stage"] == row["fault"]
        and row["fault"] not in row["requests"].values()
        and event["previousCount"] == len(before["requests"])
        and event["previousSha256"] == probe.key(previous)
        and event["stage"] == row["fault"]
        and event["request"] == key
        and event["checkerSha256"] == loss.PIN["elf"]
        and event["ordinal"] == 1
        and event["event"] == "archive-result-loss"
        and event["version"] == 1
        and event["retained"] == f"requests/{key}/lost-stdout"
        and row["startNs"]
        <= event["startNs"]
        <= proc["startNs"]
        <= event["lostNs"]
        <= proc["stopNs"]
        <= event["stopNs"]
        <= row["stopNs"]
        and event["finalSha256"] == sha(path / "final.json")
        and reply["diagnostics"][0]["facts"][0] == "request " + key
        and not any("/acceptance/" + key + "/" in name for name in index),
        "lost request missing, consumed, foreign or retried",
    )
    failure = {
        "kind": {"cause": "storage"},
        "message": "missing checker trace file",
        "request": int(key),
    }
    same(event["failure"], failure, "different observed storage error")
    same(final["failure"], failure, "different recorded storage error")
    actual = snapshot(path)
    del actual["final.json"]
    require("stdout" not in actual, "lost output still present")
    actual["stdout"] = actual.pop("lost-stdout")
    require(
        set(actual) == loss.FILES
        and actual == final["files"]
        and final["challenge"] == log["challenge"]
        and final["status"] == "refused"
        and event["stdoutSha256"] == actual["stdout"]
        and (path / "lost-stdout").read_bytes() == loss.header(log) + b"0\n"
        and (path / "stdin").read_bytes().startswith(loss.header(log))
        and call["sent"] == (path / "stdin").stat().st_size
        and call["exit"] == 0
        and call["signal"] is call["failure"] is None
        and not (path / "stderr").read_bytes(),
        "incomplete original affirmative exchange",
    )


def transaction(path, revision, run, missing):
    """Validate all trace names before allowing the shared call verifier to hash them."""
    final = read(path / "final.json")
    files = loss.FILES | {"final.json"}
    if missing:
        files = files - {"stdout"} | {"lost-stdout"}
    require(
        set(final["files"]) == loss.FILES and {f.name for f in path.iterdir()} == files,
        "unrecognized checker trace files",
    )
    info = loss.session(path)
    record = read(path / "invocation.json")
    authority, proposal = record["authority"], record["proposal"]
    grant, scope = authority["grant"], proposal["scope"]
    require(
        authority["active"] is authority["isolated"] is True
        and authority["stage"] == proposal["stage"] == info["stage"]
        and authority["baseline"]["trust"] == grant
        and authority["baseline"] == proposal["measured"]
        and authority["live"] == authority["reviewed"] == scope
        and authority["rights"] == proposal["effects"]
        and authority["action"] == proposal["action"]
        and grant["project"] == scope["project"] == "hello"
        and grant["profile"] == scope["profile"] == "general-v1"
        and grant["checker"] == loss.PIN["binding"]
        and grant["transport"] == "native"
        and grant["scheme"] == "standalone"
        and grant["overlay"] == "frozen"
        and scope["revision"] == revision
        and mcp.ID.fullmatch(scope["run"])
        and (scope["run"] == run or (missing and run is None)),
        "checker invocation does not match the reviewed installed application",
    )
    return info["challenge"]


def gate(path, app, checker, row, proc, reply, prior, index, revision):
    op, fault = row["operation"], row["fault"]
    before, after = [read(path / (k + ".json")) for k in ("before", "after")]
    same(before, prior, "intervening checker activity or effects")
    for field in ("controller", "requests"):
        require(before[field].items() <= after[field].items(), "older checker records changed")
    if fault:
        probe.unchanged(before["effects"], after["effects"], fault, 1)
        same(before["strict"], after["strict"], "unapproved strict receipt")
    if fault in probe.DAMAGED:
        same(before, after, "effect or checker request on a damaged installation")
        if op == "strict":
            require(mcp.ID.fullmatch(reply["invocationId"]), "foreign refusal")
            root = f"out/{reply['invocationId']}/out/{row['previous']}"
            require(reply["data"]["refusalRoot"] == root, "misplaced strict refusal")
            same(reply["data"]["report"], read(app / root / "report.json"), "unstored refusal")
        return after
    requests = checker / "requests"
    fresh = after["requests"].keys() - before["requests"].keys()
    require(
        fresh and all(re.fullmatch("[1-9][0-9]{0,19}", k) for k in fresh), "invalid checker IDs"
    )
    for k in fresh:
        # A refusal at new or display can omit both identifiers in the
        # public response. Its exact request is still in the raw diagnostic.
        change = transaction(
            requests / k, revision, row["run"] or reply["invocationId"], k == row["lost"]
        )
        for number in change.values():
            same(read(checker / "ids" / str(number)), change, "incorrect challenge reservation")
        require(sha(requests / k / "final.json") == after["requests"][k], "different disposition")
    lost = read(path / "lost.json") if fault else None
    actual = probe.consumed(requests, fresh, lost)
    same(actual, row["requests"], "unrelated checker phases")
    if fault:
        refused(checker, row, path, before, proc, reply, index)
    else:
        expected = {"display"} if op in client.READ else set(client.CLI_ROLES[op][1].split())
        require(expected == set(actual.values()), "missing or extra checker stage")
        if op in client.READ or op == "new":
            require(set(actual) == {reply["data"]["request"]}, "missing current grant")
        if op == "new":
            require(reply["data"]["projectPath"] == "/work/guest/" + app.name, "wrong new project")
    if op in ("check", "prove", "test", "mutate", "strict"):
        run = row["run"]
        require(mcp.ID.fullmatch(run), "unbound published run")
        root = app / "out" / run
        probe.link(root, checker, actual)
        if op == "check":
            same(
                reply["data"]["development"],
                read(root / "check/link/development.json"),
                "different development record",
            )
        elif not fault or op == "strict":
            seal = mcp.published(app, run)
            require(
                (reply["proof"], reply["elf"], reply["sha256"])
                == ("PROVED", seal["elf"], seal["sha256"]),
                "different publication",
            )
        if op == "strict" and fault:
            same(reply["data"]["report"], read(root / "report.json"), "wrong failed report")
    return after


def development(root):
    summary = read(root / "development.json")
    require(
        summary["status"] == "PASSED"
        and summary["phase"] == "trial"
        and summary["only"] is None
        and summary["diagnostics"] == [],
        "failed or filtered installed check",
    )
    ids = set()
    for i, stage in enumerate(("attempts", "validationAttempts")):
        (item,) = summary[stage]
        prefix = f"dev/{i}/"
        link = root / prefix
        metrics = read(link / "launch.metrics.json")
        argv = read(link / "launch.command.json")["argv"]
        invocation = item["invocationId"]
        same(item, read(link / "attempt.json"), "different installed check attempt")
        require(
            invocation
            and invocation not in ids
            and "--invocation_id=" + invocation in argv
            and argv[-1] == ("//app:hello.dev", "//app:hello.tests.dev")[i]
            and item["only"] is None
            and item["diagnostics"] == []
            and item["timeout"] is item["truncated"] is metrics["timeout"] is False
            and item["reported"] == item["emitted"] == item["exitCode"] == metrics["exitCode"] == 0
            and (link / "launch.exit").read_bytes() == b"0\n"
            and item["logRef"] == prefix + "launch.log"
            and item["stdoutRef"] == prefix + "stdout"
            and metrics["stdoutSha256"] == sha(link / "stdout")
            and metrics["logSha256"] == sha(link / "launch.log"),
            "incomplete installed development call",
        )
        ids.add(invocation)


def guest(evidence, phase):
    folder = evidence / ("guest-" + phase)
    sample = release.review.audit.sample(folder)
    invocation = read(folder / "invocation.json")
    root = Path(invocation["cwd"])
    work = root / "out/installed-controls"
    package = read(evidence / "installed-manifest.json")["package"]
    expected = [
        root / "toolchain/install-checks/decision/guest.sh",
        work / "prefix/releases" / package / "sdk",
        work / "trusted",
        work / "state",
        work / "evidence" / phase,
        phase,
    ]
    require(
        sample["exit"] == 0
        and root.is_absolute()
        and invocation["argv"] == list(map(str, expected))
        and invocation["environment"]["RUNNER_ENVIRONMENT"] == "github-hosted"
        and invocation["environment"]["RUNNER_ARCH"] == "X64",
        "wrong installed guest call",
    )
    return sample


def replay(root, index, request, custody):
    e, state = root / "evidence", root / "state"
    cat, starter, source = installation(e, request, custody)
    summary = read(e / "summary.json")
    seen, results, steps = set(), [], {}
    stages = collections.Counter()
    apps, checkers, history, runs = {}, {}, {}, {}
    for name in ("sample", "recovery"):
        apps[name] = state / "guest" / name
        same(probe.inputs(apps[name]), starter, "different installed starter content")
        key = probe.key(["/work/guest/" + name, cat["lock"]])
        checkers[name] = state / "cache/proven" / key / "checker"
        history[name] = {
            "requests": {},
            "controller": {},
            "strict": {},
            "effects": {"created": False, "published": {}, "activated": {}, "generated": {}},
        }
    allowed = tuple(
        p.relative_to(root).as_posix() + "/"
        for p in [*apps.values(), *(c.parent for c in checkers.values())]
    )
    require(
        all(
            p == "state/primary.json" or p.startswith(allowed)
            for p in index
            if p.startswith("state/")
        ),
        "unrelated installed project or private state",
    )
    last = parser_count = 0
    for phase in probe.PHASES:
        folder = e / phase
        sample = guest(e, phase)
        require(last <= sample["startNs"], "overlapping installed phases")
        last = sample["startNs"]
        steps[phase] = hosted.check_phase(phase, folder, cat, seen)
        names = {"phase.json", "view.json"}
        if phase in probe.DAMAGED:
            for op in client.PARSER:
                names.add(op)
                proc, reply = wire(folder / op, op, apps["sample"], None, source, cat["cli"])
                client.parser_response(reply, op)
                same(
                    read(folder / op / "unchanged.json"),
                    history["sample"],
                    "foreign parser snapshot",
                )
                require(last <= proc["startNs"], "out-of-order parser control")
                last = proc["stopNs"]
                parser_count += 1
        for i, (name, op, fault) in enumerate(probe.ROUTE[phase], 1):
            part = f"{i:02d}-{name}-{op}"
            names.add(part)
            path = folder / part
            app, checker = apps[name], checkers[name]
            prior = runs[name] if op in ("test", "mutate", "strict", "read-report") else None
            proc, reply = wire(path, op, app, prior, source, cat["cli"])
            row = read(path / "record.json")
            require(
                last <= row["startNs"] <= proc["startNs"] <= proc["stopNs"] <= row["stopNs"]
                and row["previous"] == prior
                and row["project"] == "hello"
                and row["source"] == source
                and row["checker"] == "/work/" + checker.relative_to(state).as_posix()
                and (row["run"] is None or mcp.ID.fullmatch(row["run"])),
                "wrong command order, run, project or decision source",
            )
            client.response(reply, op, prior, app, "hello", source, fault)
            history[name] = gate(
                path,
                app,
                checker,
                row,
                proc,
                reply,
                history[name],
                index,
                request["sdk"]["identity"]["revision"],
            )
            if not fault and op == "check":
                development(app / "out" / row["run"] / "check/link")
            if not fault and op == "prove":
                require(row["run"] not in runs.values(), "reused run")
                runs[name] = row["run"]
            last = row["stopNs"]
            stages.update(row["requests"].values())
            keys = (
                "fault",
                "application",
                "operation",
                "result",
                "exit",
                "diagnostic",
                "decision",
                "run",
                "responseSha256",
                "lost",
            )
            results.append({k: row[k] for k in keys} | {"phase": phase})
        require({p.name for p in folder.iterdir()} == names, "unexpected installed activity")
        require(last <= sample["endNs"], "phase timing inconsistent")
        last = sample["endNs"]
    for name, app in apps.items():
        checker = checkers[name]
        same(
            history[name],
            {
                "requests": probe.state(checker / "requests"),
                "controller": snapshot(checker),
                "strict": probe.files(app, "out/*/strict/*.json"),
                "effects": probe.effect(app, checker.parent),
            },
            "final guest state changed",
        )
    require(read(state / "primary.json") == {"run": runs["sample"]}, "wrong prior strict control")
    same(
        summary,
        {
            "format": "proven.installed-observations.v1",
            "status": "OBSERVED",
            "scope": "installed starter and default read-only MCP policy",
            "worker": summary["worker"],
            "source": custody["source"],
            "sdkSha256": custody["sdkSha256"],
            "requestSha256": custody["ticketSha256"],
            "phases": steps,
            "distinctRequests": len(seen),
            "checker": loss.PIN,
        },
        "wrong installed observation summary",
    )
    archived = [
        p.split("/")[-2] for p in index if "/checker/requests/" in p and p.endswith("/final.json")
    ]
    require(len(archived) == len(seen) and set(archived) == seen, "orphan or missing checker call")
    counts = collections.Counter(r["diagnostic"] or "positive" for r in results)
    require(
        counts == {"positive": 16, "SDK_PIN": 12, "CHECKER_REJECTED": 4} and parser_count == 4,
        "incomplete installed observations",
    )
    return {
        "observed": len(results),
        "identity": source,
        "parserChecks": parser_count,
        "dispositions": counts,
        "requests": len(seen),
        "consumed": stages,
        "summarySha256": sha(e / "summary.json"),
        "roster": results,
    }
