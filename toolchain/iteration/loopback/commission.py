"""Dropped PID 1 observer for one unbuilt Hello and its upstream compiler actions."""

import os
import subprocess
import time
from contextlib import redirect_stdout
from pathlib import Path

import cases
import commission_profile as policy
import handoff
import hostcost
import probe as p
import rust_receipts as rr
import rust_run as live
from probes import edit, native, require, sha
from subjects import APP, BINARY, SDK, files, identity, read, sub, token

CACHE = Path("/work/cache")
ACTIONS = Path("/work/actions")
MODULE = p.MODULE / "MODULE.bazel"
RESULT = p.RESULT / "commission"


def configured():
    text = (p.INPUT / "MODULE.bazel").read_text()
    require(text.count("upstream/rattle") == 1
            and MODULE.read_text() == text.replace("upstream/rattle", "/sdk/lib/upstream/rattle"),
            "unexpected module template")
    return text.replace("upstream/rattle", policy.MIRROR).encode()


def setup(peer, plan, marker):
    components = read(SDK / "share/locks/worker.json", plan["workerCommission"]["componentsSha256"])
    lock = read(SDK / "sdk.lock.json", plan["sdkLockSha256"])
    policy.check(plan, marker, lock, components)
    return generate(peer, plan, lock)


def generate(peer, plan, lock):
    require(peer.native and native(Path(policy.MIRROR) / "build/rattle") == policy.CLIENT
            and native(Path(policy.WORKER)) == policy.ENGINE, "different commissioning images")
    control = read(p.INPUT / "edit.json")
    sources, snapshots, bundle = live.fixture(plan, control, lock)
    live.profiles(bundle, sources["broken"])
    live.empty()
    p.setup(signed_cache=False)
    template = configured()
    MODULE.write_bytes(template)
    physical, new = live.launch("new")
    cases.no_verdict(new)
    require(new["result"] == "CREATED" and new["runId"] is None
            and new["data"]["projectPath"] == str(APP) and new["snapshot"] == snapshots["edited"]
            and files(APP) == sources["edited"] and not (APP / "out").exists(),
            "different fresh Hello")
    edit(APP, control["edit"])
    require(files(APP) == sources["baseline"], "unregistered application edit")
    # Keep launch stdout exclusively for guard, lease, armed and closed.
    with (p.RESULT / "generation.log").open("x") as stream, redirect_stdout(stream):
        p.generate("generate-baseline", sealed=True)
    reply = read(p.RESULT / "generate-baseline/stdout")
    cases.envelope(reply, "openapi", 0)
    cases.no_verdict(reply)
    key = token(reply["runId"])
    run = APP / "out" / key
    inputs = packages()
    require(reply["result"] == "MATCH" and reply["snapshot"] == snapshots["baseline"]
            and reply["invocationId"] != new["invocationId"]
            and {d.name for d in (APP / "out").iterdir()} == {key}
            and inputs["app"] == read(p.RESULT / "generate-baseline/files.json")
            == files(run / "generated/app") and inputs["runtime"] == sub(bundle, "runtime/")
            and files(run / "source") == files(APP, True) == sources["baseline"]
            and not (run / "build").exists() and not (run / "bin").exists()
            and MODULE.read_bytes() == template
            and not list(rr.private(CACHE).iterdir()) and not list(rr.private(rr.REQUESTS).iterdir())
            and {f.name for f in live.WORK.iterdir()} == {"guest", "tmp", "broker", "module", "cache"}
            and {f.name for f in p.MODULE.iterdir()} == {*policy.CONFIG, "app", "runtime"},
            "unexpected preexisting work or generated inputs")
    p.record(p.RESULT / "inputs.json", inputs)
    p.record(p.RESULT / "ready.json", peer.check())
    return inputs, physical["stopNs"]


def packages():
    inputs = {name: files(p.MODULE / name) for name in ("app", "runtime")}
    require(identity(inputs) == policy.INPUTS, "unexpected fresh package pair")
    return inputs


def launch():
    args = policy.COMMAND
    RESULT.mkdir(mode=0o700)
    request = {"argv": args, "cwd": str(p.MODULE), "environment": live.ENV}
    p.record(RESULT / "invocation.json", request)
    with (RESULT / "stdout").open("xb") as out, (RESULT / "stderr").open("xb") as err:
        begin, wall = time.monotonic_ns(), time.time_ns()
        process = subprocess.Popen(args, cwd=p.MODULE, stdin=subprocess.DEVNULL, env=live.ENV,
                                   stdout=out, stderr=err, close_fds=True)
        task = None
        try:
            pid = process.pid
            proc = Path("/proc", str(pid))
            task = handoff.task(pid, os.getuid(), os.getgid(), control=False)
            require(task["ids"] == [pid] and task["parent"] == 1
                    and task["network"] == handoff.network(Path("/proc/1"))
                    and (proc / "cmdline").read_bytes() == "\x00".join([*args, ""]).encode()
                    and os.path.samefile(proc / "exe", BINARY)
                    and os.path.samefile(proc / "cwd", p.MODULE)
                    and os.path.samefile(proc / "fd/0", "/dev/null")
                    and os.path.samefile(proc / "fd/1", RESULT / "stdout")
                    and os.path.samefile(proc / "fd/2", RESULT / "stderr"),
                    "different commissioning process")
            p.record(RESULT / "launch.json", {"task": task, "startNs": begin, "wallStartNs": wall})
            process.wait(timeout=5400)
        except BaseException:
            if process.poll() is None:
                process.kill()
            process.wait()
            raise
        finally:
            end, stop = time.time_ns(), time.monotonic_ns()
            physical = {**request, "task": task, "exit": process.returncode, "startNs": begin,
                        "wallStartNs": wall, "wallStopNs": end, "stopNs": stop, "elapsedNs": stop - begin}
            p.record(RESULT / "command.json", physical)
    require(process.returncode == 0, "library commissioning CLI failed")
    return physical, read(RESULT / "stdout")


def quiescent(inputs):
    require({d.name for d in rr.private(ACTIONS).iterdir()} == {"lanes"}
            and not list(rr.private(ACTIONS / "lanes").iterdir())
            and {d.name for d in live.WORK.iterdir()}
            == {"guest", "tmp", "broker", "module", "cache", "actions"}
            and packages() == inputs
            and not os.path.lexists(hostcost.root_of(p) / hostcost.BIN / "app"),
            "unretired workers, application products or changed package")


def experiment(peer, plan, pin, server, marker):
    inputs, initial = setup(peer, plan, marker)
    command, reply = launch()
    previous, rows = rr.collect([], ["graph", "upstream"], commission=True)
    require(initial < command["startNs"] and all(row["inputsSha256"] == policy.INPUTS for row in rows),
            "different caller or compiler inputs")
    endpoint = live.check_rows(peer, server, rows, command, plan, pin, "commission")
    quiescent(inputs)
    rr.equal(reply, {
        "format": "proven.worker-library-observation.v1", "releaseCredit": False,
        "graph": previous[0][0], "graphSha256": previous[0][1],
        "upstream": previous[1][0], "upstreamSha256": previous[1][1],
        "executionSha256": rows[1]["files"]["dispatch.json"],
    }, "unrelated commissioning observation")
    p.record(RESULT / "observed.json", {
        "server": endpoint, "commands": previous, "observerDoneNs": time.monotonic_ns(),
        "releaseCredit": False, "signed": False, "planSha256": pin,
    })
    drain = peer.finish()
    p.record(p.RESULT / "drain.json", drain)
    rr.shutdown(drain, rows[-1]["server"])
    require(previous == rr.collect([], ["graph", "upstream"], commission=True)[0],
            "commands changed during shutdown")
    quiescent(inputs)
