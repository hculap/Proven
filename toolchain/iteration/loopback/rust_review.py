"""Host-side retention and cross-check of a dropped native peer exercise.

Read the detached state only after the guest command returns. Snapshot solely
the operator contract paths. No program, tool or script from the guest is run.
"""

import os
import re
import shutil
import stat
import sys
from pathlib import Path

from common import canonical, checksum, direct, fresh, parse, read, require, sha, token, tree, write

UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}"
RUN = r"p-[0-9a-f]{32}"
SOURCE = r"[0-9a-f]{64}"
VIEWS = ("baseline", "edited", "broken", "repair")
CLI = "/sdk/bin/proven"
APP = "/work/guest/my-api"
HOME = "/work/guest/home"
ENV = {
    "HOME": HOME, "TMPDIR": "/work/tmp", "XDG_CACHE_HOME": "/work/guest/cache",
    "PATH": "/sdk/bin:/usr/bin:/bin", "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8",
    "TZ": "UTC", "PROVEN_SEALED_SDK": "1",
}


def private(lock):
    return "guest/cache/proven/" + canonical([APP, checksum(lock)])


def wire_reader(plan):
    if "warmGraphProto" not in plan:
        return None
    # Import the controller's reviewed helper only, never the guest capture.
    sdk = Path(__file__).resolve().parents[3] / "tests/sdk"
    if "probes" in sys.modules:
        require(Path(sys.modules["probes"].__file__).resolve() == sdk / "probes.py",
                "different SDK observer module")
    sys.path.insert(0, str(sdk))
    try:
        from toolchain.iteration import graph_wire
    finally:
        sys.path.pop(0)
    graph_wire.enrolled(plan)
    return graph_wire


def permitted(name, base, *, wire=False):
    if name in {
        "broker", "broker/requests", "broker/shutdown", "chronicle",
        "guest", "guest/cache", "guest/cache/proven", base, base + "/records", base + "/latest",
    } or re.fullmatch("broker/requests/" + UUID, name):
        return "directory"
    if (
        re.fullmatch(
            "broker/requests/" + UUID
            + r"/(command\.json|stdout|stderr|events\.jsonl|program\.json|spawns\.json)",
            name,
        )
        or (wire and re.fullmatch("broker/requests/" + UUID + r"/program\.pb", name))
        or re.fullmatch(r"broker/shutdown/(command\.json|stdout|stderr)", name)
        or re.fullmatch("chronicle/" + UUID + r"\.json", name)
        or re.fullmatch(base + "/records/" + RUN + r"\.json", name)
        or re.fullmatch(base + "/latest/" + SOURCE + r"\.json", name)
    ):
        return "file"
    return None


def kind(info):
    return next(
        (label for check, label in [
            (stat.S_ISDIR, "directory"), (stat.S_ISREG, "file"), (stat.S_ISSOCK, "socket"),
            (stat.S_ISLNK, "symlink"), (stat.S_ISFIFO, "fifo"),
        ] if check(info.st_mode)), "other",
    )


def retain(state, out, lock, *, wire=False, commission=False, program=False):
    """Keep regular allowlisted files, including incomplete ones, without reencoding."""
    require(not program or wire and not commission, "conflicting collector mode")
    root = fresh(out / "native")
    base = private(lock)
    records, captured, invalid = [], {}, []
    pending = [direct(state, True)]
    while pending:
        parent = pending.pop()
        try:
            entries = sorted(parent.iterdir())
        except OSError:
            invalid.append(parent.relative_to(state).as_posix())
            continue
        for source in entries:
            name = source.relative_to(state).as_posix()
            try:
                meta = source.lstat()
                category = kind(meta)
                # Record stage names without descending into homes, mutable
                # caches, Bazel work trees, scratch or pending checker state.
                records.append({"path": name, "type": category})
                target = permitted(name, base, wire=wire)
                if program and name == "broker/shutdown/retire.json":
                    target = "file"
                if (commission or program) and re.fullmatch("broker/requests/" + UUID + r"/dispatch\.json", name):
                    target = "file"
                if target is None:
                    if name.startswith(("broker/", "chronicle/", base + "/records/", base + "/latest/")):
                        invalid.append(name)
                    continue
                require(category == target and meta.st_uid == os.getuid(), "wrong item type or owner")
                if category == "directory":
                    pending.append(direct(source, True))
                    continue
                require(meta.st_nlink == 1, "linked native evidence")
                dest = root / name
                dest.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
                with direct(source).open("rb") as src, dest.open("xb") as dst:
                    shutil.copyfileobj(src, dst)
                digest = sha(dest)
                require(sha(source) == digest, "changed native evidence")
                captured[name] = digest
            except (OSError, ValueError):
                invalid.append(name)
    result = {
        "releaseCredit": False, "signed": False, "files": captured,
        "stages": sorted(records, key=lambda row: row["path"]), "unexpected": sorted(invalid),
    }
    write(out / "native-inventory.json", result)
    return result


def same(actual, expected):
    require(canonical(actual) == canonical(expected), "mismatched operator records")


def launch(raw, step, status):
    folder = raw / step
    initial = step == "new"
    expected = {
        "argv": [CLI, "new", "my-api", "--json"] if initial else [CLI, "prove", "--strict", "--json"],
        "environment": ENV, "cwd": "/work/guest" if initial else APP,
    }
    command = read(folder / "command.json")
    same(read(folder / "invocation.json"), expected)
    same({k: command[k] for k in expected}, expected)
    same(read(folder / "launch.json"), {k: command[k] for k in ("task", "startNs", "wallStartNs")})
    reply = read(folder / "stdout")
    require(
        type(command["exit"]) is type(reply["exit"]) is int and command["exit"] == reply["exit"] == status
        and command["elapsedNs"] == command["stopNs"] - command["startNs"] > 0
        and command["wallStopNs"] >= command["wallStartNs"] > 0
        and command["task"]["parent"] == 1 and reply["projectId"] == "hello"
        and reply["command"] == expected["argv"][1] and reply["schemaVersion"] == 1,
        "different installed CLI execution",
    )
    direct(folder / "stderr")
    return command, reply


def lifetime(raw, log, inputs, pin):
    require(len(log) == 4, "incomplete launcher transitions")
    guard, _, armed, closed = map(parse, log)
    admission = read(raw / "admission.json")
    drain = read(raw / "drain.json")
    outer, owner, sibling = armed["tasks"]
    require(
        guard["suite"] == armed["suite"] == closed["suite"] == "endpoint"
        and armed["stage"] == "armed" and closed["stage"] == "closed"
        and armed["planSha256"] == admission["planSha256"] == closed["planSha256"] == pin
        and armed["releaseCredit"] is admission["releaseCredit"] is closed["releaseCredit"] is False
        and outer["ids"] == [1] and owner["ids"][1] == 1 and owner["network"] != sibling["network"]
        and not admission["serviceListeners"] and not admission["buildListeners"]
        and admission["server"] is None and drain["serverObserved"] is drain["onlyObserver"] is True
        and drain["releaseCredit"] is False and not drain["drained"]["buildListeners"]
        and not drain["drained"]["serviceListeners"]
        and armed["atNs"] < admission["atNs"] < drain["atNs"] < closed["atNs"],
        "incorrect lifetime or eligibility",
    )
    for key in ("tools", "rustPeer", "pythonSha256", "handoffSha256"):
        same(armed[key], admission[key])
    same(armed["tools"], inputs["loopbackProbe"]["tools"])
    same(armed["rustPeer"], inputs["rustPeer"])
    for row, name in [(owner, "observer"), (sibling, "peer")]:
        actual = admission[name]
        same(actual["ids"], row["ids"][1:])
        for field in ("process", "groups", "mount", "network", "pidNamespace", "start", "stdin"):
            same(actual[field], row[field])
        same(actual, drain["drained"][name])
    same(closed["reaped"], [[sibling["ids"][0], 0], [owner["ids"][0], 0]])
    require(sha(raw / "peer.stderr") == drain["peerLogSha256"], "peer log changed")
    return admission, drain


def review(out, pin, inputs, retained, log, *, program=False):
    require(("workerProgram" in inputs) is program, "wrong reviewer")
    require(not program or "warmGraphProto" in inputs, "wrong worker evidence")
    raw, folder = out / "result", out / "native"
    same(read(out / "controls/plan.json", pin), inputs)
    reader = wire_reader(inputs)
    cold_graph = None
    if reader is not None:
        same((out / "controls/experiment.txt").read_text(),
             "commission-program-01\n" if program else "rust-peer-03\n")
    same(read(out / "native-inventory.json"), retained)
    require(not retained["unexpected"] and tree(folder) == retained["files"], "unsafe evidence scope")
    admission, drain = lifetime(raw, log, inputs, pin)
    findings = read(raw / "findings.json")
    require(
        findings["planSha256"] == pin and findings["releaseCredit"] is findings["signed"] is False
        and findings["format"] == "proven.rust-peer.v1"
        and findings["history"].keys() == set(VIEWS), "unexpected engineering results",
    )
    _, new = launch(raw, "new", 0)
    require(new["runId"] is None and new["result"] == "CREATED", "unexpected starter")
    seen, requests, programs, runs, latest = {token(new["invocationId"])}, [], {}, {}, {}
    root = folder / private(inputs["sdkLockSha256"])
    app = out.parent / "state/guest/my-api/out"
    previous, live, pgid, elapsed, last = None, None, None, {}, admission["atNs"]
    for view in VIEWS:
        broken = view == "broken"
        command, reply = launch(raw, view, 4 if broken else 0)
        observed = read(raw / view / "observed.json")
        same(observed, findings["history"][view])
        transport = read(raw / view / "transport.json")
        for key in ("peer", "observer", "custody", "planSha256"):
            same(transport[key], admission[key])
        require(
            transport["server"] is not None and not transport["serviceListeners"]
            and transport["buildListeners"] == [transport["server"]["listener"]]
            and last < observed["savedNs"] <= command["startNs"]
            and observed["completedNs"] == command["stopNs"] <= transport["atNs"] <= observed["observerDoneNs"]
            and observed["elapsedNs"] == observed["completedNs"] - observed["savedNs"],
            "overlap, missing server, or incomplete timing",
        )
        if live is None:
            live = transport["server"]
            pgid = transport["serverPgid"]
        same(live, transport["server"])
        same(pgid, transport["serverPgid"])
        require(type(pgid) is int and pgid > 0, "missing JVM group")
        last = observed["observerDoneNs"]
        elapsed[view] = observed["elapsedNs"]
        key, call = token(reply["runId"]), token(reply["invocationId"])
        require(
            re.fullmatch(RUN, key) and re.fullmatch(RUN, call)
            and key not in seen and call not in seen and key != call,
            "reused CLI provenance",
        )
        seen.update((key, call))
        runs[view] = key
        for field in ("runId", "invocationId", "snapshot", "sha256", "result"):
            same(reply[field], observed[field])
        require(reply["result"] == ("REJECTED" if broken else "PROVED"), "wrong verdict")
        anchor = read(root / "records" / (key + ".json"))
        require(
            anchor["runId"] == key and anchor["sourceId"] == reply["snapshot"]
            and anchor["files"] == tree(app / key), "changed run evidence after CLI",
        )
        if not broken:
            latest[checksum(reply["snapshot"]) + ".json"] = key
        roles = ["graph", "upstream", "program"] if view == "baseline" else ["graph", "program"]
        for invocation, role in zip(observed["commands"], roles, strict=True):
            require(re.fullmatch(UUID, invocation), "invalid invocation path")
            target = folder / "broker/requests" / invocation
            meta = target / "command.json"
            row = read(meta)
            require(
                row["invocation"] == invocation and row["sequence"] == len(requests) + 1
                and row["previousSha256"] == previous and row["role"] == role
                and row["inputsSha256"] == canonical(read(raw / (view + ".inputs.json")))
                and row["planSha256"] == pin and row["client"]["pid"] == command["task"]["ids"][0]
                and row["client"]["start"] == command["task"]["start"]
                and row["server"]["pid"] == live["pid"] and row["listener"] == live["listener"]
                and row["code"] == int(broken and role == "program"),
                "unrelated request, chain, client, server or status",
            )
            if requests:
                sample = row["memory"]
                require(
                    sample.keys() == {"serverPgid", "samples", "peakKiB"}
                    and all(type(value) is int and value > 0 for value in sample.values())
                    and sample["serverPgid"] == pgid, "different group or empty memory sample",
                )
            else:
                require(row["memory"] is None, "JVM already running at first graph")
            previous = sha(meta)
            proto = reader is not None and role == "graph" and view != "baseline"
            output = ("program.pb" if proto else "program.json") if role == "graph" else "spawns.json"
            require(
                set(row["files"]) == ({"events.jsonl", "stdout", "stderr", output}
                    | ({"dispatch.json"} if program and role == "program" else set())),
                "unexpected request output list",
            )
            same(tree(target), {"command.json": previous, **row["files"]})
            if reader is not None and role == "graph":
                directory = "/work/broker/requests/" + invocation
                same(row["output"], directory + "/" + output)
                same(row["argv"], [
                    "/sdk/bin/bazel", "--nosystem_rc", "--nohome_rc", "aquery",
                    "--define", "checked=off", "--lockfile_mode=error", "--jobs=4",
                    "--spawn_strategy=sandboxed", "--invocation_id=" + invocation,
                    "--build_event_json_file=" + directory + "/events.jsonl",
                    "--disk_cache=/work/cache", "--include_commandline", "--include_param_files",
                    "--output=proto" if proto else "--output=jsonproto",
                    "--output_file=" + row["output"], "deps(//app:hello)",
                ])
                current = reader.regular(target / output).read_bytes()
                same(sha(reader.regular(app / key / "build/link/graph" / output)), row["files"][output])
                if not proto:
                    cold_graph = reader.current(current)
                graph = reader.current(cold_graph, current) if proto else cold_graph
                _, info = reader.h.plan(graph)
                same(observed["graph"], info)
            requests.append([invocation, previous])
        programs[invocation + ".json"] = observed["chronicleSha256"]
    same(requests, findings["requests"])
    same(programs, findings["chronicle"])
    same(tree(folder / "chronicle"), programs)
    same(drain["drained"]["javaExit"], [live["pid"], 0])
    shutdown = read(folder / "broker/shutdown/command.json")
    require(
        shutdown["server"]["pid"] == live["pid"] and shutdown["code"] == 0
        and shutdown["argv"] == ["/sdk/bin/bazel", "--nosystem_rc", "--nohome_rc", "shutdown"]
        and last < drain["atNs"]
        and {path.name for path in app.iterdir()} == set(runs.values())
        and {path.name for path in (root / "records").iterdir()} == {k + ".json" for k in runs.values()}
        and {path.name for path in (root / "latest").iterdir()} == latest.keys(),
        "incomplete drain or run list",
    )
    for name, value in latest.items():
        same(read(root / "latest" / name), value)
    expected = {"chronicle/" + name for name in programs}
    if program:
        expected.add("broker/shutdown/retire.json")
    expected |= {"broker/shutdown/" + name for name in ("command.json", "stdout", "stderr")}
    expected |= {
        "broker/requests/" + key + "/" + name
        for key, _ in requests for name in tree(folder / "broker/requests" / key)
    }
    prefix = private(inputs["sdkLockSha256"])
    expected |= {prefix + "/records/" + key + ".json" for key in runs.values()}
    expected |= {prefix + "/latest/" + key for key in latest}
    require(expected == retained["files"].keys(), "foreign or missing native evidence")
    return {
        "signed": False, "releaseCredit": False, "planSha256": pin,
        "runs": runs, "elapsedNs": elapsed, "requests": requests,
        "inventorySha256": sha(out / "native-inventory.json"),
    }
