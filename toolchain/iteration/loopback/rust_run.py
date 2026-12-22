"""One real new and four independent strict prove CLI processes.

Only the reviewed operator writes the registered source edits. The installed
product owns workspace preparation, cache restoration, action execution,
verification and publication. This observer never launches a program output.
"""

import os
import resource
import subprocess
import time
from pathlib import Path

import cases
import handoff
import hostcost
import probe as p
import rust_receipts as rr
from probes import edit, local, native, require, sha
from subjects import (
    APP, BINARY, FIXTURE, GOAL, PROOF, SDK, changed, checksum, direct, encode, files,
    identity, read, sub, token,
)

PROFILE = {"format": "proven.rust-peer.v1", "releaseCredit": False, "project": "hello"}
WORK = Path("/work")
ENV = dict(
    p.ENV, TMPDIR="/work/tmp", XDG_CACHE_HOME="/work/guest/cache", PROVEN_SEALED_SDK="1",
)
NEW = [str(BINARY), "new", "my-api", "--json"]
PROVE = [str(BINARY), "prove", "--strict", "--json"]


def fixture(plan, control, lock):
    require(
        plan["signed"] is False and plan["releaseCredit"] is False
        and plan["sealedSdk"] == {"format": "proven.sealed-sdk.v1", "releaseCredit": False}
        and plan["sealedSdk"]["releaseCredit"] is False
        and encode(plan["rustPeer"]) == encode(PROFILE)
        and "peer.py" not in plan["loopbackProbe"]["tools"],
        "unexpected sealed SDK profile",
    )
    rr.wire_reader(plan)
    return snapshots(plan, control, lock)


def snapshots(plan, control, lock):
    require(
        identity(control) == FIXTURE and control["goal"] == GOAL
        and set(control["broken"]) == {PROOF}
        and lock["origin"]["sourceRevision"] == plan["revision"]
        and lock["origin"]["bazelSha256"] == hostcost.BAZEL
        and lock["origin"]["compilerSha256"] == p.COMPILER,
        "unexpected SDK, engineering plan or Hello fixture",
    )
    bundle = {
        key[6:]: checksum(item["sha256"]) for key, item in lock["entries"].items()
        if key.startswith("share/") and item["kind"] == "file"
    }
    starter = sub(bundle, "templates/hello/")
    baseline = changed(starter, control["edit"])
    broken = changed(baseline, control["broken"])
    require(
        starter and starter == sub(bundle, "examples/hello/")
        and baseline == sub(bundle, "examples/hello-edited/")
        and all(not {".git", "out"}.intersection(Path(k).parts) for k in starter),
        "wrong or already built application",
    )
    sources = {"baseline": baseline, "edited": starter, "broken": broken, "repair": baseline}
    snapshots = {
        name: identity(["hello", "general-v1", values, bundle, plan["revision"], plan["cliSha256"]])
        for name, values in sources.items()
    }
    return sources, snapshots, bundle


def profiles(bundle, broken):
    for name in ("hello", "hello-edited"):
        key = f"reviews/{name}.json"
        rule = read(direct(SDK / "share", key), bundle[key])
        require(
            rule["project"] == rule["publication"] == "hello"
            and rule["profile"] == "general-v1" and rule["baseline"] == "examples/" + name
            and rule["writable"] == [PROOF] and rule["operator"] is None
            and rule["b15"] is False and rule["required"] == [1001, 1002, 1003]
            and not rule.get("parents") and not rule.get("added"),
            "wrong installed project or writable scope",
        )
        if name == "hello-edited":
            require(rule["approvedEdits"] == [{PROOF: broken[PROOF]}], "unapproved proof control")


def empty():
    # The launcher has just created /work/tmp. The native peer alone created
    # the local endpoint and an empty request directory before signalling R.
    require(
        {entry.name for entry in rr.private(WORK).iterdir()} == {"tmp", "broker"}
        and not list(rr.private(WORK / "tmp").iterdir())
        and {entry.name for entry in rr.private(rr.ROOT).iterdir()} == {"control", "requests"}
        and not list(rr.private(rr.REQUESTS).iterdir()), "unexpected prepared working tree",
    )
    p.GUEST.mkdir(mode=0o700)


def launch(label):
    require(label == "new" or label in rr.VIEWS, "invalid SDK step")
    initial = label == "new"
    args, cwd = (NEW, p.GUEST) if initial else (PROVE, APP)
    folder = p.RESULT / label
    folder.mkdir(mode=0o700)
    request = {"argv": args, "cwd": str(cwd), "environment": ENV}
    p.record(folder / "invocation.json", request)
    with (folder / "stdout").open("xb") as out, (folder / "stderr").open("xb") as err:
        usage = resource.getrusage(resource.RUSAGE_CHILDREN)
        begin = time.monotonic_ns()
        wall = time.time_ns()
        process = subprocess.Popen(
            args, cwd=cwd, stdin=subprocess.DEVNULL, env=ENV, stdout=out, stderr=err,
            close_fds=True,
        )
        task = None
        try:
            pid = process.pid
            proc = Path("/proc", str(pid))
            task = handoff.task(pid, os.getuid(), os.getgid(), control=False)
            require(
                task["parent"] == 1 and task["ids"] == [pid]
                and task["network"] == handoff.network(Path("/proc/1"))
                and os.path.samefile(proc / "exe", BINARY)
                and (proc / "cmdline").read_bytes() == "\x00".join([*args, ""]).encode()
                and os.path.samefile(proc / "fd/0", "/dev/null")
                and os.path.samefile(proc / "fd/1", folder / "stdout")
                and os.path.samefile(proc / "fd/2", folder / "stderr"),
                "unexpected installed command process",
            )
            p.record(folder / "launch.json", {"task": task, "startNs": begin, "wallStartNs": wall})
            process.wait(timeout=360 if initial else 5400)
        except BaseException:
            if process.poll() is None:
                process.kill()
            process.wait()
            raise
        finally:
            wall_stop = time.time_ns()
            stop = time.monotonic_ns()
            after = resource.getrusage(resource.RUSAGE_CHILDREN)
            command = {
                **request, "task": task, "exit": process.returncode, "startNs": begin,
                "stopNs": stop, "elapsedNs": stop - begin, "wallStartNs": wall,
                "wallStopNs": wall_stop, "userSeconds": after.ru_utime - usage.ru_utime,
                "systemSeconds": after.ru_stime - usage.ru_stime,
                "minorFaults": after.ru_minflt - usage.ru_minflt,
                "majorFaults": after.ru_majflt - usage.ru_majflt,
            }
            p.record(folder / "command.json", command)
    expected = 4 if label == "broken" else 0
    require(process.returncode == expected, "different CLI status for " + label)
    reply = read(folder / "stdout")
    cases.envelope(reply, "new" if initial else "prove", expected)
    require(reply["projectId"] == "hello", "unexpected application")
    return command, reply


def prove(view, reply, source, snapshot, private, seen, *, watcher=False, project="hello"):
    hostcost.app_path(project)
    require(reply["projectId"] == project, "different current project")
    key, request = token(reply["runId"]), token(reply["invocationId"])
    require(
        key not in seen and request not in seen and key != request
        and reply["snapshot"] == snapshot and files(APP, True) == source,
        "unrelated or reused source, run or invocation",
    )
    seen.update([key, request])
    run = local(APP, "out/" + key)
    state = read(direct(run, "state.json"))
    call = read(direct(run, "commands/" + request + ".json"))
    record = read(direct(private, "records/" + key + ".json"))
    require(
        state["runId"] == record["runId"] == call["runId"] == key
        and state["sourceId"] == record["sourceId"] == call["source"] == snapshot
        and call["invocation"] == request and call["command"] == ("dev" if watcher else "prove")
        and call["inputs"] == identity(state["inputs"]) == record["inputsSha256"]
        and call["exit"] == reply["exit"] and files(run / "source") == source
        and encode(state["diagnostics"]) == encode(reply["diagnostics"])
        and record["files"] == files(run), "unbound private run or source",
    )
    if watcher:
        require(reply["data"]["inputSha256"] == identity(state["inputs"]),
                "dev event refers to a different source tree")
    links = {item["path"]: item["sha256"] for item in reply["artifacts"]}
    require(
        len(links) == len(reply["artifacts"]) and "state.json" in links
        and all(sha(direct(run, k)) == value for k, value in links.items()),
        "unrelated CLI artifact links",
    )
    if view == "broken":
        cases.no_verdict(reply)
        cases.proof_hole(reply, run)
        require(
            reply["result"] == ("RELOAD_FAILED" if watcher else "REJECTED")
            and len(reply["diagnostics"]) == 1
            and state["proof"] is None and not (run / "bin").exists()
            and not (private / "latest" / (snapshot + ".json")).exists(),
            "published or unexpected proof refusal",
        )
    else:
        proof = state["proof"]
        identity_pin = checksum(reply["sha256"])
        target = direct(run, "bin/" + project)
        require(
            reply["result"] == (("STARTING" if view == "baseline" else "RELOADED")
                                if watcher else "PROVED")
            and reply["proof"] == proof["status"] == "PROVED"
            and reply["freshness"] == "CURRENT" and reply["elf"] == f"out/{key}/bin/{project}"
            and proof == read(direct(run, "bin/publication.json"))
            and proof["identity"] == links["bin/" + project] == native(target) == identity_pin
            and proof["receipt"] in links and "bin/publication.json" in links
            and all(sha(direct(run, "build/link/products/" + f)) == identity_pin
                    for f in (project, project + ".verdict")),
            "unrelated verdict, publication or executable",
        )
    return run


def transition(view, control, reverse, original):
    require(view in rr.VIEWS, "unknown edit")
    if view == "edited":
        edit(APP, reverse)
    elif view == "repair":
        edit(APP, {PROOF: {"before": changed(
            {PROOF: control["broken"][PROOF]["before"]}, control["broken"],
        )[PROOF], "text": original}})
    else:
        edit(APP, control["edit"])
        if view == "broken":
            edit(APP, control["broken"])
    return time.monotonic_ns()


def check_rows(peer, server, rows, physical, plan, pin, view, *, watch=None):
    project = plan["rustPeer"]["project"]
    wire = rr.wire_reader(plan) is not None
    before = physical["wallStartNs"]
    endpoint = None
    for row in rows:
        folder = rr.REQUESTS / row["invocation"]
        failed = view == "broken" and row["role"] == "program"
        start = rr.events(folder, row, int(failed), wire=wire, project=project)
        current = server(p.GUEST / "home", start)
        require(endpoint is None or endpoint == current, "different server in one proof")
        if endpoint is None:
            endpoint = current
            live = peer.check(**endpoint, **({"watch": watch} if watch is not None else {}))
            live["serverPgid"] = os.getpgid(live["server"]["pid"])
            p.record(p.RESULT / view / "transport.json", live)
        rr.observed(row, physical, live, plan, pin, before, int(failed), project=project)
        if row["role"] != "upstream" and not failed:
            hostcost.events(
                folder, row["argv"][3], row["invocation"], row, f"//app:{project}",
                view == "baseline", False,
                transport="proto" if rr.output_file(row, wire) == "program.pb" else None,
            )
        before = row["stopNs"]
    require(server(p.GUEST / "home", start) == endpoint, "changed public server metadata")
    return endpoint


def setup(peer, plan):
    control = read(p.INPUT / "edit.json")
    sources, snapshots, bundle = fixture(
        plan, control, read(SDK / "sdk.lock.json", plan["sdkLockSha256"]),
    )
    profiles(bundle, sources["broken"])
    require(peer.native, "missing enrolled native peer")
    empty()
    _, new = launch("new")
    cases.no_verdict(new)
    require(
        new["result"] == "CREATED" and new["runId"] is None
        and new["data"]["projectPath"] == str(APP) and new["snapshot"] == snapshots["edited"]
        and files(APP) == sources["edited"] and not (APP / "out").exists()
        and {e.name for e in WORK.iterdir()} == {"tmp", "broker", "guest"}
        and {e.name for e in p.GUEST.iterdir()} == {"my-api", "cache"}
        and not list(rr.REQUESTS.iterdir()), "starter already built or engine prepared early",
    )
    peer.check()
    seen = {token(new["invocationId"])}
    private = p.GUEST / "cache/proven" / identity([str(APP), plan["sdkLockSha256"]])
    reverse = {
        key: {"before": sources["baseline"][key], "text": direct(APP, key).read_text()}
        for key in control["edit"]
    }
    return control, sources, snapshots, private, seen, reverse


def experiment(peer, plan, pin, server, *, worker=None):
    require(("workerProgram" in plan) == (worker is not None), "unbound worker controller")
    control, sources, snapshots, private, seen, reverse = setup(peer, plan)
    if worker is not None:
        worker.sample("new", [], [])
    reader = rr.wire_reader(plan)
    history, previous, chronicle = {}, [], {}
    runtime = original = None
    for view in rr.VIEWS:
        saved = transition(view, control, reverse, original)
        physical, reply = launch(view)
        roles = ["graph", "upstream", "program"] if view == "baseline" else ["graph", "program"]
        previous, rows = rr.collect(previous, roles, wire=reader is not None, program=worker is not None)
        if worker is not None:
            worker.sample(view, previous, rows)
        endpoint = check_rows(peer, server, rows, physical, plan, pin, view)
        run = prove(view, reply, sources[view], snapshots[view], private, seen)
        runtime, graph = rr.actions(view, rows, runtime, run, reader=reader, origin=previous[0][0],
                                    worker=worker)
        if view == "baseline":
            original = direct(APP, PROOF).read_text()
        key = rows[-1]["invocation"]
        record = direct(rr.CHRONICLE, key + ".json")
        read(record)
        chronicle[record.name] = sha(record)
        require(files(rr.CHRONICLE) == chronicle, "unexpected or changed chronicle")
        history[view] = {
            "savedNs": saved, "completedNs": physical["stopNs"],
            "elapsedNs": physical["stopNs"] - saved, "observerDoneNs": time.monotonic_ns(),
            "runId": reply["runId"], "invocationId": reply["invocationId"],
            "sha256": reply["sha256"], "snapshot": reply["snapshot"],
            "result": reply["result"], "graph": graph, "server": endpoint,
            "commands": [row["invocation"] for row in rows],
            "chronicleSha256": chronicle[record.name],
        }
        p.record(p.RESULT / view / "observed.json", history[view])
    if worker is not None:
        worker.sample("terminal", previous, rows)
    drain = peer.finish()
    p.record(p.RESULT / "drain.json", drain)
    rr.collect(previous, [], wire=reader is not None, program=worker is not None)
    require(files(rr.CHRONICLE) == chronicle, "changed chronicle during shutdown")
    rr.shutdown(drain, rows[-1]["server"], program=worker is not None)
    p.record(p.RESULT / "findings.json", {
        "format": PROFILE["format"], "releaseCredit": False, "signed": False,
        "planSha256": pin, "history": history, "requests": previous, "chronicle": chronicle,
    })
