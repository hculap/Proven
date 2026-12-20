"""Positive MCP execution observations without changing the A04 launch premises.

Only sample the two long-lived product processes launched directly by the
modern client. No ptrace and no inference about the absence of other launches.
Check the recorded proof decision and the two independent T04 journeys on
the actual publication. Negative controls use exhaustive exec tracing instead.
"""

import hashlib
import json
import os
import re
import signal
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from pathlib import Path

from toolchain.cli.prepare import direct, read, relative, require, sha
from toolchain.mcp.plan import compact


def children(parent):
    try:
        # The guest operator, GNU time and the Python client all start
        # their subprocess from the main thread.
        return (Path("/proc") / str(parent) / "task" / str(parent) / "children").read_text().split()
    except (ProcessLookupError, FileNotFoundError):
        return []


def product(pid, cli, app):
    proc = Path("/proc") / pid
    exe = proc / "exe"
    try:
        if exe.readlink() != cli:
            return None
        with exe.open("rb") as stream:
            image = hashlib.file_digest(stream, "sha256").hexdigest()
        status = dict(line.split(":", 1) for line in (proc / "status").read_text().splitlines())
        argv = (proc / "cmdline").read_bytes().decode().rstrip("\0").split("\0")
        require(
            argv[0] == str(cli)
            and int(status["TracerPid"]) == 0
            and (proc / "cwd").readlink() == app
            and exe.readlink() == cli,
            "unexpected product process",
        )
        return {
            "argv": argv,
            "pid": int(pid),
            "clientPid": int(status["PPid"]),
            "tracerPid": int(status["TracerPid"]),
            "executableSha256": image,
            "timeNs": time.monotonic_ns(),
        }
    except (ProcessLookupError, FileNotFoundError):
        return None


def sample(stop, cli, app, path):
    found = {}
    with path.open("xb") as file:
        while not stop.is_set():
            for timer in children(os.getpid()):
                for client in children(timer):
                    for pid in children(client):
                        if pid in found:
                            continue
                        entry = product(pid, cli, app)
                        if entry is not None:
                            require(entry["clientPid"] == int(client), "operator process ancestry changed")
                            file.write(compact(entry) + b"\n")
                            file.flush()
                            found[pid] = entry
            if len(found) >= 2:
                break
            stop.wait(0.25)


@contextmanager
def observe(cli, app, path):
    stop = threading.Event()
    with ThreadPoolExecutor(max_workers=1) as pool:
        running = pool.submit(sample, stop, cli, app, path)
        try:
            yield
        finally:
            stop.set()
            running.result()


def rows(file):
    with direct(file).open("rb") as stream:
        return [json.loads(line) for line in stream]


def launches(path, session, cli, plan):
    observed = rows(path)
    steps = session["steps"]
    require(
        session["mode"] == "execute"
        and session["status"] == "PASS"
        and len(steps) == len(observed) == 2
        and len({row["clientPid"] for row in observed}) == 1
        and len({row["pid"] for row in observed}) == 2,
        "missing distinct untraced product launches",
    )
    for row, step, cmd in zip(
        observed, steps, [["mcp"], ["check", "--only", plan["only"], "--json"]], strict=True
    ):
        require(
            row["pid"] == step["pid"]
            and row["argv"] == step["argv"] == [str(cli), *cmd]
            and step["startNs"] <= row["timeNs"] <= step["finishNs"]
            and step["status"] == 0
            and not step.get("forced")
            and row["tracerPid"] == 0
            and row["executableSha256"] == session["binarySha256"] == plan["cliSha256"],
            "wrong CLI or unrelated process observation",
        )


def receipt(root, state, grant):
    item = state["proof"]
    path = relative(item["receipt"])
    require(
        re.fullmatch(r"acceptance/[0-9]+/receipt.json", path) and path in state["checkerReceipts"],
        "unrelated proof receipt",
    )
    control = root / path
    payload = control.parent
    receipt = read(control)
    session = read(payload / "session.json")
    final = read(payload / "final.json")
    process = read(payload / "process.json")
    challenge = receipt["challenge"]
    invocation = read(payload / "invocation.json")
    req = challenge["request"]
    require(
        session["stage"] == receipt["stage"] == "prove"
        and str(req) == payload.name
        and session["challenge"] == challenge == final["challenge"]
        and challenge["nonce"] > 0
        and receipt["record"] == sha(payload / "final.json")
        and receipt["checker"]
        == session["checker"]["binding"]
        == grant["bundleFiles"]["checker/binding.json"]
        and session["checker"]["elf"] == grant["bundleFiles"]["checker/program"]
        and receipt["invocation"] == sha(payload / "invocation.json")
        and final["status"] == "consumed"
        and final["failure"] is None,
        "missing proof checker evidence",
    )
    expected = {
        "stdin",
        "stdout",
        "stderr",
        "session.json",
        "invocation.json",
        "process.json",
        "identities.json",
    }
    require(
        final["files"] == {k: sha(payload / k) for k in expected}
        and process["sent"] == (payload / "stdin").stat().st_size > 0
        and process["exit"] == 0
        and process["signal"] is None
        and process["failure"] is None
        and (payload / "stderr").read_bytes() == b""
        and (payload / "stdout").read_bytes() == f"1 3 {challenge['nonce']} {req} 0\n".encode(),
        "failed or stale proof checker execution",
    )
    build = invocation["observed"]["build"]
    seal = build["verdict"]["seal"]
    scope = {
        "inputs": item["inputSha256"],
        "revision": grant["revision"],
        "run": root.name,
        "project": "inventory",
        "profile": "base",
    }
    require(
        build["before"] == build["after"] == build["verdict"]["scope"] == scope
        and item["status"] == "PROVED"
        and item["identity"]
        == seal["verdictBytes"]
        == seal["publishedBytes"]
        == seal["elf"]
        == sha(root / relative(item["executable"])),
        "unrelated publication, checker or run",
    )
    return sha(control)


def journey(events, run, elf):
    require(
        events[0]["event"] == "start"
        and events[-1]["event"] == "finish"
        and all(e["suite"] == "T04" and e["runId"] == run for e in events),
        "different test or run",
    )
    previous = -1
    live = None
    verified = False
    premises = False
    served = False
    count = 0
    sessions = []
    for event in events:
        require(event["monotonicNs"] >= previous, "disordered wire record")
        previous = event["monotonicNs"]
        key = event["event"]
        if key == "launch":
            require(
                live is None
                and event["role"] == "production"
                and event["sha256"] == elf
                and signal.SIGPIPE not in event["blockedAtLaunch"],
                "wrong server launch",
            )
            live = event["pid"]
            verified = premises = served = False
        elif key == "live-identity":
            require(
                live is not None
                and not verified
                and event["pid"] == live
                and event["sha256"] == elf
                and event["role"] == "production",
                "wrong live ELF",
            )
            verified = True
        elif key == "machine-premises":
            proc = event["process"]
            require(
                verified
                and not premises
                and event["pid"] == live
                and int(proc["TracerPid"]) == 0
                and int(proc["Threads"]) == 1,
                "traced server or incomplete A04 observation",
            )
            premises = True
        elif key == "exchange":
            require(
                premises
                and live is not None
                and event["pid"] == live
                and event["matched"] is True
                and event["responseBase64"],
                "unverified wire exchange",
            )
            served = True
            count += 1
        elif key == "stop":
            require(
                live is not None
                and live == event["pid"]
                and served
                and event["role"] == "production"
                and event["exit"] in (0, -signal.SIGTERM),
                "missing live journey",
            )
            sessions.append(live)
            live = None
        elif key == "failure":
            raise ValueError("wire failure")
    finish = events[-1]
    require(
        live is None
        and finish["status"] == "PASS"
        and finish["sessions"] == len(sessions) == 2
        and finish["exchanges"] == count > 0,
        "missing successful restart and second journey",
    )
    return {"servers": sessions, "matchedExchanges": count}


def wire(root, elf, subset):
    directory = root / ("subset" if subset else "tests") / "independent/observations"
    report = read(directory / "wire.json")
    results = report["results"]
    names = ["T04"] if subset else ["T04", "T05", "T06", "T07", "T08", "T09"]
    require(
        report["runId"] == root.name
        and report["profile"] == "base"
        and report["sha256"]["production"] == elf
        and report["selectionOnly"] is subset
        and report["completeWireCoverage"] is (not subset)
        and sorted(results) == names
        and all(r["status"] == "PASS" for r in results.values())
        and report["status"] == "PASS"
        and report["exit"] == 0,
        "missing independent wire suite",
    )
    file = directory / "T04/events.jsonl"
    observed = journey(rows(file), root.name, elf)
    require(observed["matchedExchanges"] == results["T04"]["exchanges"], "wrong exchange count")
    return {**observed, "eventsSha256": sha(file), "wireSha256": sha(directory / "wire.json")}


def validate(path, session, cli, app, plan, grant):
    launches(path, session, cli, plan)
    root = app / "out" / relative(session["runId"])
    state = read(root / "state.json")
    elf = session["elfSha256"]
    require(
        state["runId"] == root.name == session["runId"]
        and state["sourceId"] == plan["snapshot"]
        and state["revision"] == grant["revision"]
        and elf == state["proof"]["identity"]
        and state["verifiedTests"] is True
        and state["verifiedMutations"] is True
        and state["subset"] is None
        and not state["diagnostics"],
        "missing complete MCP execution",
    )
    return {
        "kind": "untraced",
        "runId": root.name,
        "elfSha256": elf,
        "stateSha256": sha(root / "state.json"),
        "launchLogSha256": sha(path),
        "proofReceiptSha256": receipt(root, state, grant),
        "subset": wire(root, elf, True),
        "full": wire(root, elf, False),
    }
