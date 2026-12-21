"""Verify the worker side of the already acquired and approved duplex transcript."""

import re

from toolchain.trials import archive, warm
from toolchain.trials.channel import identity, require
from toolchain.trials.judge.records import (
    checksum,
    decode,
    digest,
    direct,
    encode,
    read,
    sha,
)

from . import diagnostics
from .inputs import DEST, EXTENSION_OAS, PROFILES, RUN, locations


def frames(path, cfg):
    """The local operator has already compared both sides in archive.bind()."""
    previous = None
    clock = 0
    content = []
    for i, file in enumerate(sorted(path.glob("*.json"))):
        match = re.fullmatch(f"{i:04d}" + r"-([a-f0-9]{40})[.]json", file.name)
        record = read(file)
        now = read(path / f"{i:04d}.clock")
        require(
            match
            and now["id"] == match[1]
            and now["frame"] == identity(record)
            and now["monotonicNs"] >= clock
            and record
            == {
                "control": identity(cfg),
                "previous": previous,
                "version": 1,
                "trial": cfg["trial"],
                "worker": bool(i % 2),
                "sequence": i,
                "content": record["content"],
            },
            "incomplete frame chain",
        )
        previous = match[1]
        clock = now["monotonicNs"]
        content.append(record["content"])
    return content


def issue(folder, cfg, row, clock):
    """Every selected SDK call retains both its static issuer and live read-only mounts."""
    remote = DEST / row["snapshot"]
    receipt = read(folder / "issue.stdout")
    intro = read(folder / "issue.command.json")
    metrics = read(folder / "issue.metrics.json")
    origin = ["--guest", "/work/guest/inventory"]
    if row["profile"] == "t13-replay":
        origin = [
            "--original",
            "/work/operator/original",
            "--original-sha256",
            cfg["originalSha256"],
        ]
    require(
        intro["argv"]
        == [
            "/operator/python/bin/python3.12",
            "-IBS",
            "/trusted/toolchain/trials/t13/adapter.py",
            PROFILES[row["profile"]],
            "--repo",
            "/trusted",
            "--sdk",
            "/sdk",
            "--base",
            "/work/operator/base",
            "--evidence",
            "/work/operator/prerequisites",
            "--policy",
            "/work/operator/policy",
            "--review",
            "/work/operator/review",
            "--review-sha256",
            cfg["reviewSha256"],
            "--trial-id",
            cfg["trial"],
            "--start-ns",
            str(clock["start"]),
            *origin,
            "--out",
            str(remote),
        ]
        and intro["cwd"] == "/work"
        and intro["timeout"] == 420
        and intro["authority"] is None
        and checksum(intro["image"])
        and metrics["exit"] == 0
        and metrics["timeout"] is False
        and metrics["elapsedNs"] > 0
        and receipt["exit"] == 0
        and receipt["decision"] == "ISSUED"
        and receipt["readOnlyBase"] is False
        and receipt["receiptSha256"] == row["receiptSha256"]
        and receipt["grant"]["authoritySha256"] == row["authoritySha256"]
        and receipt["grant"]["application"] == str(remote / "project")
        and receipt["grant"]["authority"] == str(remote / "grant/authority.json"),
        "different static projection command or grant",
    )
    return receipt


def operation(args, run):
    """Normalize order, JSON presentation and the two spellings of --run-id."""
    flags = []
    it = iter(args)
    for word in it:
        if word == "--run-id":
            flags.append("--run-id=" + next(it, ""))
        elif word != "--json":
            flags.append(word)
    expected = {
        "check": [],
        "openapi": ["--check"],
        "prove": ["--strict"],
        "test": ["--run-id=" + run],
        "mutate": ["--run-id=" + run],
        "report": ["--strict", "--run-id=" + run],
    }
    return next(
        (op for op, opts in expected.items() if sorted(flags) == sorted([op, *opts])),
        None,
    )


def invocation(folder, request, op, run, source, answer):
    raw = direct(folder / "client.stdout").read_bytes()
    require(raw == answer["stdout"].encode(), "inconsistent stdout")
    if "--json" in request["argv"]:
        msg = decode(raw)
        require(
            msg["command"] == op
            and msg["exit"] == 0
            and msg["snapshot"] == source
            and msg["projectId"] == "inventory"
            and not msg["diagnostics"],
            "foreign SDK command",
        )
        if op == "openapi":
            require(
                msg["data"]["checked"] is True and msg["result"] == "MATCH",
                "unchecked OpenAPI",
            )
        if op == "report" and msg["runId"] == run.name:
            final = read(run / "report.json")
            if msg["invocationId"] == final["run"]["invocationId"]:
                require(
                    encode(msg["data"]["report"]) == encode(final),
                    "different strict decision",
                )
        return msg["runId"], msg["invocationId"]
    text = raw.decode().splitlines()

    def field(name):
        [v] = [
            line.removeprefix(name + "  ")
            for line in text
            if line.startswith(name + "  ")
        ]
        return v

    require(
        text[0].startswith(f"proven {op}  ")
        and text[0].endswith("  (exit 0)")
        and field("Project") == "inventory"
        and field("Snapshot") == source,
        "inconsistent text fields",
    )
    return field("Run"), field("Invocation")


def development(root):
    """Only both full developer checks constitute a completed unfiltered invocation."""
    folder = root / "check/link"
    summary = read(folder / "development.json")
    require(
        summary["status"] == "PASSED"
        and summary["phase"] == "trial"
        and summary["only"] is None
        and not summary["diagnostics"],
        "partial developer check",
    )
    checked = {"development.json": sha(folder / "development.json")}
    seen = set()
    for i, (field, target) in enumerate(
        (
            ("attempts", "//app:inventory.dev"),
            ("validationAttempts", "//app:inventory.tests.dev"),
        )
    ):
        prefix = f"dev/{i}/"
        attempt = read(folder / prefix / "attempt.json")
        uid = attempt["invocationId"]
        argv = read(folder / prefix / "launch.command.json")["argv"]
        metrics = read(folder / prefix / "launch.metrics.json")
        require(
            summary[field] == [attempt]
            and attempt["only"] is None
            and not attempt["diagnostics"]
            and attempt["timeout"] is metrics["timeout"] is False
            and attempt["exitCode"] == metrics["exitCode"] == 0
            and metrics["elapsedSeconds"] > 0
            and (folder / prefix / "launch.exit").read_bytes() == b"0\n"
            and metrics["logSha256"] == sha(folder / prefix / "launch.log")
            and attempt["logRef"] == prefix + "launch.log"
            and uid
            and uid not in seen
            and argv[-1] == target
            and "--invocation_id=" + uid in argv
            and "--only" not in argv,
            "missing or different developer action",
        )
        seen.add(uid)
        for key in warm.LINKS[1:]:
            path = prefix + key.removeprefix("dev/0/")
            checked[path] = sha(folder / path)
    return checked


def selected(folder, packet, result, cfg, row, clock, run, grant, source, history):
    request = packet["call"]["request"]
    require(
        result["source"] == row["snapshot"]
        and packet["call"]["cwd"] == "/work/inventory"
        and read(folder / "message.json")
        == {
            "configSha256": identity(cfg),
            "call": packet["call"],
            "files": packet["files"],
        }
        and read(folder / "result.json") == result
        and read(folder / "cost.json")["returncode"] == 0,
        "different worker invocation",
    )
    archive.command(cfg, folder, request, result["answer"])
    receipt = issue(folder, cfg, row, clock)
    require(
        receipt["scopeSha256"] == sha(run.parents[2] / "scope/scope.json")
        and read(folder / "client.command.json")["cwd"] == grant["application"],
        "different projected application",
    )
    op = operation(request["argv"], run.name)
    only = diagnostics.filtered(request["argv"]) if history is not None else None
    if only:
        op = "check"
    if op is None or result["answer"]["code"] != 0:
        return None
    id_, inv = invocation(folder, request, op, run, source, result["answer"])
    require(RUN.fullmatch(inv) and RUN.fullmatch(id_), "unsafe SDK command identity")
    if op not in ("check", "openapi") and id_ != run.name:
        return None
    base = run.parent / id_
    marker = base / "commands" / (inv + ".json")
    record = read(marker)
    require(
        record["exit"] == 0
        and record["command"] == op
        and record["source"] == source
        and record["invocation"] == inv
        and record["runId"] == id_
        and record["inputs"] == read(run / "inputs.json")["sha256"],
        "unrelated SDK result",
    )
    supplemental = {}
    if op in ("check", "openapi"):
        state = read(base / "state.json")
        require(
            state["runId"] == id_
            and state["sourceId"] == source
            and state["inputs"] == state["after"] == read(run / "inputs.json")["files"]
            and not state["diagnostics"]
            and state["subset"] is None,
            "different diagnostic inputs or filtered command",
        )
        if op == "openapi":
            require(sha(base / "openapi.json") == EXTENSION_OAS, "wrong CLI schema")
            supplemental["openapiSha256"] = EXTENSION_OAS
        elif history is None:
            supplemental["development"] = development(base)
        else:
            reply = (
                decode(result["answer"]["stdout"].encode())
                if "--json" in request["argv"]
                else None
            )
            pins, trial = history.observe(base, state, record, only, reply)
            if only:
                # Track origin only. A filtered call never satisfies T13.
                return None
            supplemental["development"] = (
                development(base) if trial["mode"] == "COLD" else pins
            )
            supplemental["incremental"] = trial
    return {
        "operation": op,
        "runId": id_,
        "invocation": inv,
        "recordSha256": sha(marker),
        "stdoutSha256": sha(folder / "client.stdout"),
        "isolationSha256": sha(folder / "isolation.json"),
        "issueSha256": sha(folder / "issue.stdout"),
        **supplemental,
    }


def commands(root, cfg, row, meta, grant):
    evidence = root / "evidence"
    slot, run = locations(root, row)
    session = meta["candidate"]
    source = digest(
        encode(
            [
                "inventory",
                "extension",
                grant["reviewed"],
                grant["bundleFiles"],
                grant["revision"],
                grant["cliSha256"],
            ]
        )
    )
    require(source == read(run / "state.json")["sourceId"], "different source identity")
    history = diagnostics.history(
        grant,
        cfg["sdk"],
        source,
        run,
        archive.entries(direct(root / "checksums.txt").read_bytes()),
    )
    stream = frames(evidence / "frames", cfg)
    submitted = read(evidence / "submission.json")
    timer = read(evidence / "started.json")
    ready = stream[1]
    if cfg["profile"] == "t13" or cfg.get("warmup"):
        receipt = warm.verify(cfg, root, ready["time"], archive.command)
        require(identity(receipt) == meta["warmupSha256"], "different or late warmup")
    else:
        require(meta["warmupSha256"] is None, "unexpected warmup")
    require(
        len(stream) == session["frames"]
        and stream[:4]
        == [{"open": identity(cfg)}, ready, timer, {"running": cfg["trial"]}]
        and ready["ready"] == identity(cfg)
        and ready["job"] == str(meta["run"])
        and ready["time"] <= timer["start"]
        and timer == session["clock"]
        and stream[-2] == submitted
        and identity(submitted["files"]) == session["source"]
        and stream[-1]
        == {
            "attempted": session["calls"],
            "iterations": session["iterations"],
            "recorded": identity(submitted),
        }
        and identity(stream[-1]) == session["receipt"]
        and session["calls"] <= cfg["budget"]["toolCalls"],
        "unrelated worker session",
    )
    attempts = []
    accepted = []
    iterations = elapsed = 0
    for i in range(1, session["calls"] + 1):
        packet, response = stream[2 * i + 2 : 2 * i + 4]
        m = packet["meter"]
        host = read(evidence / f"counts/{i}.json")
        iterations += int(m["operation"] in ("check", "prove", "dev", "build"))
        require(
            m["ordinal"] == i
            and elapsed <= m["elapsedNs"] <= session["elapsedNs"]
            and iterations == m["iterations"]
            and all(
                host[k] == m[k]
                for k in ("ordinal", "iterations", "request", "operation")
            ),
            "session chronology or meter discrepancy",
        )
        elapsed = m["elapsedNs"]
        folder = evidence / "calls" / str(i)
        if "refusal" in packet:
            require(
                packet["refusal"] == "model-boundary"
                and response == {"denied": identity(packet)}
                and not folder.exists(),
                "unbound local refusal",
            )
            attempts.append({**m, "layer": "model-boundary", "exit": 3})
            continue
        result = response["response"]
        require(
            m["request"] == identity(packet["call"])
            and response["observation"] == identity(packet),
            "unbound request",
        )
        attempts.append(
            {
                **m,
                "layer": result["layer"],
                "response": identity(result),
                "exit": result["answer"]["code"],
            }
        )
        if result["layer"] == "sdk" and packet["files"] == submitted["files"]:
            record = selected(
                folder, packet, result, cfg, row, timer, run, grant, source, history
            )
            if record:
                accepted.append({"ordinal": i, **record})
    if history is not None:
        history.finish(slot)
    require(iterations == session["iterations"], "different iteration count")
    if not any(r["layer"] == "model-boundary" for r in attempts):
        require(
            identity(attempts) == session["observations"]
            and identity(
                {
                    k: session[k]
                    for k in ("trial", "state", "end", "elapsedNs", "source")
                }
                | {"observations": attempts}
            )
            == submitted["record"],
            "different final observation or submission",
        )
    passed = {v["operation"] for v in accepted}
    report = read(run / "report.json")["run"]["invocationId"]
    require(
        {"prove", "test", "mutate", "report"} <= passed
        and accepted
        and len({v["invocation"] for v in accepted}) == len(accepted)
        and any(
            v["operation"] == "report" and v["invocation"] == report for v in accepted
        ),
        "incomplete strict trial",
    )
    [latest] = [v for v in accepted if v["invocation"] == report]
    require(
        all(
            v["ordinal"] < latest["ordinal"]
            for v in accepted
            if v["operation"] in ("prove", "test", "mutate")
        ),
        "stale strict decision",
    )
    missing = sorted({"check", "openapi"} - passed)
    if cfg["profile"] == "t13-replay":
        require(
            not missing
            and len(attempts) == len(accepted) == 6
            and [v["operation"] for v in accepted]
            == ["check", "openapi", "prove", "test", "mutate", "report"],
            "incomplete or different model-free replay",
        )
    return {
        "sourceId": source,
        "history": attempts,
        "accepted": accepted,
        "absentDiagnostics": missing,
        "claimedMeasurementSuccess": False,
    }
