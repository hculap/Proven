"""Read the closed engineering reload exercise as data under the host's pinned plan.

No guest file is imported or executed. The launcher owns the independently
measured lease and the guest observer owns live listener and process sampling.
This reader checks their retained joins. It cannot grant release credit.
"""

import json
import re
import sys
import time
from pathlib import Path

from common import canonical, checksum, digest, direct, parse, read, require, sha, tree, unique
from toolchain.iteration.appliance.review_lease import review as lease
from toolchain.iteration.loopback import rust_review as core

# Only the trusted observer helpers use the flat probes import. Restore the
# host search path even on failure. Never resolve a module from the guest.
HERE = Path(__file__).resolve().parent
SDK_TESTS = HERE.parents[2] / "tests/sdk"
if "probes" in sys.modules:
    require(Path(sys.modules["probes"].__file__).resolve() == SDK_TESTS / "probes.py",
            "different SDK observer module")
sys.path.insert(0, str(SDK_TESTS))
try:
    from toolchain.iteration import hostcost as h
finally:
    sys.path.pop(0)

VIEWS = core.VIEWS
PROFILE = {"format": "proven.reload.v1", "releaseCredit": False, "project": "hello"}
WATCH = {"argv": [core.CLI, "dev", "--json"], "cwd": core.APP, "environment": core.ENV}
REQUEST = b"GET /hello HTTP/1.1\r\nHost: 127.0.0.1:8080\r\nConnection: close\r\n\r\n"
BAZEL = ["/sdk/bin/bazel", "--nosystem_rc", "--nohome_rc"]
BAZEL_ENV = {k: core.ENV[k] for k in ("LANG", "LC_ALL", "PATH", "TZ", "HOME")}
UPSTREAM = ["@rattle//library/std", "@rattle//bazel:checked_linux_logic"]
JDK = "89686531da3a4b84b66ced22d0642c930bc113a8ba70453bdffa452faa14eedf"
COMPILER = "f33002fbf311d44a0c1d4df229dbcbed5bdb06e401a992fb12f615fdc35747e0"
FIXTURE = "fc039d1da6907249e406b8cd2b501dcd36c46ef5f567fe1c1ea4148467da2f0b"
PROOF = "proofs/Lib.antt"
GOAL = "initial-returns-clause-examples"
HOLE = "ac48423d2ba86996d41551f0c29afe480e29509d5018eef02d2be08de4bb7aa6"
OUTCOME = dict(zip(VIEWS, ("STARTING", "RELOADED", "RELOAD_FAILED", "RELOADED"), strict=True))
NO_CLAIM = dict.fromkeys(("proof", "elf", "sha256", "decision", "address", "port"))


def exact(value, expected, why):
    require(canonical(value) == canonical(expected), why)


def fields(item, expected, why):
    exact({k: item[k] for k in expected}, expected, why)


def positive(value):
    require(type(value) is int and value > 0, "missing or invalid count, identifier or time")
    return value


def typed(raw, *, ordered=False):
    return digest(json.dumps(raw, sort_keys=not ordered, ensure_ascii=False,
                             allow_nan=False, separators=(",", ":")).encode())


def subset(items, prefix):
    return {k[len(prefix):]: v for k, v in items.items() if k.startswith(prefix)}


def token(value):
    require(isinstance(value, str) and re.fullmatch(core.RUN, value), "wrong personal run key")
    return value


def members(root, expected):
    direct(root, True)
    require({p.name for p in root.iterdir()} == set(expected), "foreign or missing evidence member")


def raw(path):
    item = direct(path)
    require(item.stat().st_nlink == 1, "linked record")
    return item.read_bytes()


def lines(path, count):
    data = raw(path)
    result = data.splitlines(keepends=True)
    require(len(result) == count and all(line.endswith(b"\n") and b"\r" not in line
                                        for line in result), "wrong JSON frame boundaries")
    return result


def sources(out, pin, plan):
    controls = out / "controls"
    exact(read(controls / "plan.json", pin), plan, "different launch plan")
    expected = {**plan["inputs"], "plan.json": pin}
    exact(tree(controls), expected, "different control scope")
    exact(read(out / "controls.json"), expected, "different retained controls")
    wire = core.wire_reader(plan) is not None
    marker = b"reload-02\n" if wire else b"reload-01\n"
    require(raw(controls / "experiment.txt") == marker, "different experiment selector")
    fields(plan, {
        "signed": False, "releaseCredit": False, "format": "proven.iteration.v1",
        "sealedSdk": {"format": "proven.sealed-sdk.v1", "releaseCredit": False},
        "rustPeer": {**PROFILE, "format": "proven.rust-peer.v1"}, "reload": PROFILE,
    }, "not the unsigned sealed reload profile")
    tools = plan["loopbackProbe"]["tools"]
    require(plan.keys() == {"format", "session", "controller", "revision", "sdkLockSha256",
                            "cliSha256", "inputs", "sealedSdk", "loopbackProbe", "rustPeer",
                            "reload", "signed", "releaseCredit"} | ({"warmGraphProto"} if wire else set())
            and plan["loopbackProbe"]["releaseCredit"] is False
            and tools.keys() == {"probes.py", "probe.py", "hostcost.py", "handoff_observer.py",
                                 "chain.py", "run.py", "rust_run.py", "rust_receipts.py",
                                 "subjects.py", "cases.py", "rust_reload.py"}
                                 | ({"graph_wire.py"} if wire else set())
            and all(checksum(pin) for pin in tools.values()), "unexpected peer enrollment")
    fields(read(out / "worker.json"), {"controller": plan["controller"], "runId": plan["session"],
                                      "suite": "loopback"}, "unrelated controller or worker")
    control = read(controls / "edit.json")
    require(typed(control) == FIXTURE and control["goal"] == GOAL
            and set(control["broken"]) == {PROOF}, "wrong registered edit")
    lock = read(out / "sdk.lock.json", plan["sdkLockSha256"])
    fields(lock["origin"], {"sourceRevision": plan["revision"], "bazelSha256": h.BAZEL,
                            "compilerSha256": COMPILER}, "wrong immutable SDK")
    bundle = {k[6:]: checksum(v["sha256"]) for k, v in lock["entries"].items()
              if k.startswith("share/") and v["kind"] == "file"}
    starter = subset(bundle, "templates/hello/")

    def change(original, edit):
        updated = original.copy()
        for key, entry in edit.items():
            require(original[key] == entry["before"], "wrong edit preimage")
            updated[key] = digest(entry["text"].encode())
        return updated

    baseline = change(starter, control["edit"])
    require(starter and starter == subset(bundle, "examples/hello/")
            and baseline == subset(bundle, "examples/hello-edited/"), "wrong installed sources")
    frames = dict(baseline=baseline, edited=starter, broken=change(baseline, control["broken"]),
                  repair=baseline)
    snapshots = {k: typed(["hello", "general-v1", v, bundle, plan["revision"], plan["cliSha256"]])
                 for k, v in frames.items()}
    return bundle, frames, snapshots


def timebox(row):
    start, stop, elapsed, wall, end = map(positive, (
        row["startNs"], row["stopNs"], row["elapsedNs"], row["wallStartNs"], row["wallStopNs"],
    ))
    require(stop - start == elapsed and end > wall, "reversed or contradictory clock")
    return start, stop


def task(item, owner):
    [pid] = item["ids"]
    require(positive(pid) > 1 and positive(item["start"]) >= positive(owner["start"]),
            "invalid process or start time")
    exact(item, {**owner, "ids": [pid], "start": item["start"], "parent": 1, "stdin": None},
          "different process authority, parent or namespace")
    return pid


def admitted(out, log, plan, pin):
    root = out / "result"
    controls = raw(out / "guest/stdout").splitlines()
    require(list(log) == controls, "different launcher transcript")
    guard, leased, armed, closed = map(parse, controls)
    proof = lease(guard, leased, armed, plan=plan, plan_sha=pin,
                  lease_sha=sha(HERE.parent / "appliance/lease.py"))
    exact(read(out / "lease-review.json"), proof, "different admission review")
    admission, drain = core.lifetime(root, log, plan, pin)
    guest = read(out / "guest/process.json")
    fields(guest, {"exit": 0, "stdoutSha256": sha(out / "guest/stdout"),
                   "stderrSha256": sha(out / "guest/stderr")}, "changed launcher transcript")
    require(positive(guest["endNs"]) - positive(guest["startNs"]) == positive(guest["elapsedNs"])
            and guest["startNs"] <= guard["startedNs"] < closed["atNs"] <= guest["endNs"]
            and guard["releaseCredit"] is False, "invalid guest bounds")
    require(closed["releaseCredit"] is False and admission["javaExit"] is None
            and admission["javaExitObservedNs"] is None, "foreign or already retired peer")
    return admission, drain, leased["measurement"]


def launch(out, log, plan, pin, snapshots):
    root = out / "result"
    admission, drain, measurement = admitted(out, log, plan, pin)
    initial, new = core.launch(root, "new", 0)
    lines(root / "new/stdout", 1)
    require(not raw(root / "new/stderr"), "unexpected new command diagnostics")
    fields(new, {**NO_CLAIM, "result": "CREATED", "complete": None, "diagnostics": [],
                 "artifacts": [], "runId": None, "snapshot": snapshots["edited"]},
           "wrong starter snapshot or claim")
    require(new["data"]["projectPath"] == core.APP, "wrong application")
    folder = root / "watch"
    members(folder, ("invocation.json", "command.json", "launch.json", "stderr", "stdout"))
    watch = read(folder / "command.json")
    exact(read(folder / "invocation.json"), WATCH, "unexpected watcher invocation")
    fields(watch, WATCH, "unexpected watcher request")
    exact(read(folder / "launch.json"),
          {key: watch[key] for key in ("task", "startNs", "wallStartNs")}, "wrong watcher launch")
    launch_keys = set(WATCH) | {"task", "startNs", "stopNs", "elapsedNs",
                                "wallStartNs", "wallStopNs", "exit"}
    require(watch.keys() == launch_keys
            and type(watch["exit"]) is int and watch["exit"] in (0, 130, -2)
            and not raw(folder / "stderr"), "unexpected watcher exit or diagnostics")
    start, end = timebox(initial)
    begin, stop = timebox(watch)
    owner = admission["observer"]
    require(positive(admission["atNs"]) < start < end <= begin < stop < positive(drain["atNs"])
            and initial["wallStopNs"] <= watch["wallStartNs"]
            and len({task(initial["task"], owner), task(watch["task"], owner),
                     positive(admission["peer"]["ids"][0])}) == 3, "overlap or unexpected process")
    return admission, drain, measurement, watch, lines(folder / "stdout", 7), initial, new


def changing(reply, generation):
    exact(reply, {**NO_CLAIM, "command": "dev", "result": "RELOADING", "schemaVersion": 1,
                  "elapsedMs": positive(reply["elapsedMs"]), "exit": 0, "projectId": None,
                  "snapshot": None, "runId": None, "invocationId": None, "freshness": "UNKNOWN",
                  "complete": None, "description": None, "contracts": [], "artifacts": [],
                  "limitations": [], "diagnostics": [], "data": {"generation": generation}},
          "invalid transition or stale publication")


def response(data, view):
    require(0 < len(data) <= 8192, "empty or oversized HTTP response")
    header, body = data.split(b"\r\n\r\n", 1)
    status, *rows = header.split(b"\r\n")
    headers = {}
    for line in rows:
        key, value = line.split(b":", 1)
        key = key.lower()
        require(re.fullmatch(rb"[a-z0-9-]+", key) and key not in headers,
                "invalid or repeated HTTP header")
        headers[key] = value.strip().lower()
    require(status.split(b" ")[:2] == [b"HTTP/1.1", b"200"] and headers[b"connection"] == b"close"
            and headers[b"content-type"] == b"application/json"
            and headers[b"content-length"] == str(len(body)).encode()
            and b"transfer-encoding" not in headers, "unexpected HTTP framing or status")
    exact(parse(body.decode("utf-8")), {"message": "Hello, world!" if view == "edited"
                                       else "Hello, Proven!"}, "wrong greeting")


def service(folder, view, watch, reply, processes, sockets):
    sample = read(folder / "service.json")
    if view == "broken":
        exact(sample, {"before": None, "after": None}, "service survived refusal")
        fields(reply, {**NO_CLAIM, "complete": False}, "refusal named a live product")
        require("servicePid" not in reply["data"], "service PID on refusal")
        return None, []
    pid = positive(reply["data"]["servicePid"])
    listener = sample["before"]["listener"]
    inode = positive(listener["inode"])
    exact(listener, {"address": "127.0.0.1:8080", "family": "tcp", "inode": inode},
          "wrong service listener")
    start = positive(sample["before"]["start"])
    require(pid > 1 and pid not in processes and inode not in sockets
            and start >= watch["task"]["start"], "reused service or stale listener")
    binding = {"pid": pid, "parent": watch["task"]["ids"][0], "start": start,
               "exeSha256": checksum(reply["sha256"]), "listener": listener}
    exact(sample, {"before": binding, "after": binding}, "unrelated or changed HTTP service")
    fields(reply, {"port": 8080, "address": listener["address"], "proof": "PROVED",
                   "decision": None, "elf": "out/" + token(reply["runId"]) + "/bin/hello"},
           "wrong service publication")
    require(raw(folder / "request") == REQUEST, "different HTTP request")
    response(raw(folder / "response"), view)
    processes.add(pid)
    sockets.add(inode)
    return pid, [listener]


def window(folder, view, watch, observed, stream, last, last_ms):
    index = VIEWS.index(view)
    expected = {"commit.json", "command.json", "observed.json", "transport.json", "service.json", "stdout", "stderr"}
    if view != "broken":
        expected |= {"request", "response"}
    if index:
        expected.add("changing.json")
    members(folder, expected)
    row = read(folder / "command.json")
    start, stop = timebox(row)
    received = positive(row["receivedNs"])
    mark = read(folder / "commit.json")
    exact(mark, {"startNs": positive(mark["startNs"]), "atNs": start, "utcNs": row["wallStartNs"]},
          "unrelated edit clock")
    require(last < mark["startNs"] <= start and watch["wallStartNs"] <= mark["utcNs"],
            "overlap or invalid edit interval")
    if not index:
        exact(mark, {"atNs": watch["startNs"], "startNs": watch["startNs"],
                     "utcNs": watch["wallStartNs"]}, "cold time excludes watcher startup")
    require(row.keys() == set(WATCH) | {"task", "startNs", "stopNs", "elapsedNs",
                                        "wallStartNs", "wallStopNs", "receivedNs"},
            "unexpected generation record")
    fields(row, {**WATCH, "task": watch["task"]}, "generation belongs to another watcher")
    fields(observed, {"savedNs": start, "completedNs": stop, "elapsedNs": stop - start},
           "wrong elapsed time")
    require(last < start < received <= stop <= positive(observed["observerDoneNs"])
            and watch["startNs"] < received <= watch["stopNs"]
            and (not index or watch["startNs"] < start)
            and row["wallStopNs"] <= watch["wallStopNs"], "overlap or generation outside watcher")
    if index:
        event = read(folder / "changing.json")
        exact(event, parse(stream[2 * index - 1]), "changed transition")
        changing(event, index + 1)
        require(last_ms <= event["elapsedMs"], "reversed transition")
        last_ms = event["elapsedMs"]
    [frame] = lines(folder / "stdout", 1)
    require(len(frame) <= 8 << 20 and frame == stream[2 * index] and not raw(folder / "stderr"),
            "unexpected watcher frame or diagnostics")
    reply = parse(frame)
    exit_code = 4 if view == "broken" else 0
    fields(reply, {"command": "dev", "projectId": "hello", "result": OUTCOME[view],
                   "freshness": "CURRENT", "schemaVersion": 1, "exit": exit_code},
           "wrong generation outcome")
    keys = {"generation", "inputSha256"}
    if view != "broken":
        keys.add("servicePid")
    require(reply["data"].keys() == keys and reply["description"] is None
            and reply["contracts"] == [] and reply["complete"] is (False if exit_code else None),
            "foreign generation or unsupported claim")
    fields(reply["data"], {"generation": index + 1}, "wrong generation")
    fields(observed, {key: reply[key] for key in
                      ("result", "sha256", "snapshot", "runId", "invocationId")},
           "different public observation")
    require(last_ms <= positive(reply["elapsedMs"]) <= (received - watch["startNs"]) // 1_000_000,
            "reversed or impossible CLI elapsed time")
    return row, reply


def transport(row, admission, observed, listeners, physical):
    server = row["server"]
    pid, pgid = positive(server["pid"]), positive(row["serverPgid"])
    listener = server["listener"]
    network = admission["peer"]["network"]
    require(network != admission["observer"]["network"] and pid == pgid
            and physical["receivedNs"] <= positive(row["atNs"]) <= observed["observerDoneNs"],
            "unrelated JVM or transport interval")
    exact(row, {**admission, "atNs": row["atNs"], "server": server, "serverPgid": pgid,
                "serviceListeners": listeners, "buildListeners": [listener]},
          "peer, custody, process or listener changed")
    exact(observed["server"], {"server_pid": pid, "address": listener["address"],
                               "java_sha256": JDK}, "changed public server metadata")
    exact(server["task"], {**admission["observer"], "network": network, "parent": 1,
                           "start": positive(server["task"]["start"]), "ids": [pid], "stdin": None},
          "wrong JVM authority or namespace")
    require(server["javaSha256"] == JDK and server["exe"].startswith(core.HOME + "/.cache/bazel/")
            and server["exe"].endswith("/embedded_tools/jdk/bin/java"), "wrong server image")
    family = {"tcp": "127.0.0.1", "tcp6": "[::1]"}[listener["family"]]
    address, port = listener["address"].rsplit(":", 1)
    require(address == family and re.fullmatch("[1-9][0-9]{0,4}", port)
            and int(port) <= 65535 and positive(listener["inode"]), "invalid JVM listener")
    return server


def argv(role, key, *, proto=False, project="hello"):
    h.app_path(project)
    require(not proto or project == "hello", "unregistered graph transport")
    folder = "/work/broker/requests/" + key
    graph = role == "graph"
    args = [*BAZEL, "aquery" if graph else "build", "--define", "checked=off",
            "--lockfile_mode=error", "--jobs=4", "--spawn_strategy=sandboxed",
            "--invocation_id=" + key, "--build_event_json_file=" + folder + "/events.jsonl",
            "--disk_cache=/work/cache"]
    if graph:
        return [*args, "--include_commandline", "--include_param_files",
                "--output=proto" if proto else "--output=jsonproto",
                "--output_file=" + folder + ("/program.pb" if proto else "/program.json"),
                f"deps(//app:{project})"]
    return [*args, "--execution_log_json_file=" + folder + "/spawns.json",
            "--noexecution_log_sort", *(UPSTREAM if role == "upstream" else [f"//app:{project}"])]


def utc(ns):
    seconds, fraction = divmod(positive(ns), 1_000_000_000)
    return time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(seconds)) + f".{fraction:09d}Z"


def progress(rows, folder, cold):
    nodes = unique([(r["id"]["progress"].get("opaqueCount", 0), r)
                    for r in rows if "progress" in r["id"]])
    require(nodes and set(nodes) == set(range(len(nodes)))
            and all(type(k) is int for k in nodes), "incomplete BEP progress")
    stderr = []
    for row in rows:
        branches = [x["progress"] for x in row.get("children", []) if "progress" in x]
        if "started" in row:
            exact(branches, [{}], "invalid initial BEP progress")
        elif "progress" in row:
            i = row["id"]["progress"].get("opaqueCount", 0)
            exact(branches, [{"opaqueCount": i + 1}] if i + 1 < len(nodes) else [],
                  "impossible BEP progression")
        else:
            require(not branches, "unrelated BEP progress")
    for i in range(len(nodes)):
        msg = nodes[i]["progress"]
        require(msg.keys() <= {"stderr", "stdout"} and msg.get("stdout", "") == "",
                "unexpected BEP output")
        stderr.append(msg.get("stderr", ""))
    prefix = ("Extracting Bazel installation...\n"
              "Starting local Bazel server (9.3.1) and connecting to it...\n") if cold else ""
    text = prefix + "".join(stderr) + "INFO: Build Event Protocol files produced successfully.\n"
    require(not raw(folder / "stdout") and raw(folder / "stderr") == text.encode(),
            "BEP progress differs from process output")


def events(folder, row, *, proto=False, project="hello"):
    h.app_path(project)
    require(not proto or project == "hello", "unregistered graph transport")
    rows = [parse(data) for data in raw(folder / "events.jsonl").splitlines()]
    [start] = [e["started"] for e in rows if "started" in e]
    [finish] = [e["finished"] for e in rows if "finished" in e]
    [command] = [e["structuredCommandLine"] for e in rows
                 if e.get("structuredCommandLine", {}).get("commandLineLabel") == "canonical"]
    require("started" in rows[0] and rows[-1].get("lastMessage") is True
            and not any(e.get("lastMessage") for e in rows[:-1]), "incomplete BEP stream")
    progress(rows, folder, row["sequence"] == 1)
    graph, code = row["role"] == "graph", row["code"]
    mode = "aquery" if graph else "build"
    fields(start, {"uuid": row["invocation"], "command": mode, "buildToolVersion": "9.3.1",
                   "serverPid": str(row["server"]["pid"]), "workspaceDirectory": row["cwd"],
                   "workingDirectory": row["cwd"]}, "wrong BEP session")
    expected = {"name": "BUILD_FAILURE", "code": 1} if code else {"name": "SUCCESS"}
    exact(finish["exitCode"], expected, "different BEP exit")
    require(finish.get("overallSuccess", False) is (not code)
            and row["startNs"] // 1_000_000 <= int(start["startTimeMillis"])
            <= int(finish["finishTimeMillis"]) <= row["stopNs"] // 1_000_000,
            "BEP result or interval outside broker command")
    sections = unique([(x["sectionLabel"], x) for x in command["sections"]])
    opts = {}
    for pair in sections["command options"]["optionList"]["option"]:
        opts.setdefault(pair["optionName"], []).append(pair.get("optionValue", ""))
    fields(opts, {"define": ["checked=off", "checked=off"], "lockfile_mode": ["error"],
                  "repository_disable_download": ["1"], "sandbox_default_allow_network": ["false"],
                  "incompatible_strict_action_env": ["1"], "spawn_strategy": ["sandboxed"],
                  "disk_cache": ["/work/cache"], "jobs": ["4"], "invocation_id": [row["invocation"]],
                  "build_event_json_file": [row["events"]]}, "changed Bazel options")
    require(not {"remote_cache", "remote_executor", "output_groups", "skyframe_state"} & opts.keys()
            and sections["command"]["chunkList"]["chunk"] == [mode], "unsupported Bazel scope")
    upstream = row["role"] == "upstream"
    targets = [f"deps(//app:{project})"] if graph else UPSTREAM if upstream else [f"//app:{project}"]
    exact(sections["residual"]["chunkList"]["chunk"], targets, "wrong target")
    if graph:
        require(not any("aquery_dump" in k for k in opts), "post-build dump not allowed")
        fields(opts, {"output": ["proto" if proto else "jsonproto"], "output_file": [row["output"]],
                      "include_commandline": ["1"], "include_param_files": ["1"]}, "wrong graph")
    else:
        fields(opts, {"execution_log_json_file": [row["output"]], "execution_log_sort": ["0"]},
               "wrong execution log")
    complete = unique([(r["id"]["targetCompleted"]["label"], r) for r in rows if "completed" in r])
    labels = {"@@rattle+//library/std:std", "@@rattle+//bazel:checked_linux_logic"} if upstream else set(targets)
    require(complete.keys() == (set() if graph else labels), "unrelated target completion")
    for item in complete.values():
        require(item["id"]["targetCompleted"]["configuration"]["id"] == h.CONFIG
                and item["completed"].get("success", False) is (not code),
                "different target configuration or outcome")
    return {"workspace": row["cwd"], "invocationId": row["invocation"], "bazel": "9.3.1",
            "start": start["startTime"], "finish": finish["finishTime"],
            "status": expected["name"]}


def identify(image, task, path, pin, lease_info, device=None):
    observed = positive(image["device"])
    require(device is None or observed == device, "different SDK device")
    [pid] = task["ids"]
    exact(image, {
        "pid": pid, "parent": task["parent"], "start": task["start"], "mount": task["mount"],
        "network": task["network"], "pidNamespace": task["pidNamespace"],
        "userNamespace": lease_info["userNamespace"], "uid": lease_info["uid"],
        "gid": lease_info["gid"], "exe": path, "exeSha256": pin,
        "device": observed, "inode": positive(image["inode"]),
    }, "different image, authority or caller")


def bazel_command(image, peer, seen, original):
    pid = positive(image["pid"])
    require(pid > 1 and pid not in seen and positive(image["start"]) >= peer["start"],
            "unrelated Bazel process")
    seen.add(pid)
    exact(image, {**peer, "pid": pid, "parent": peer["pid"], "start": image["start"],
                  "exe": BAZEL[0], "exeSha256": h.BAZEL, "inode": positive(image["inode"])},
          "wrong Bazel client identity")
    require(image["inode"] == original and original != peer["inode"], "replaced Bazel image")


class Broker:
    def __init__(self, folder, plan, admission, measurement, seen):
        self.folder, self.plan = folder, plan
        self.project = plan["rustPeer"]["project"]
        h.app_path(self.project)
        self.reader = core.wire_reader(plan)
        self.admission, self.measurement = admission, measurement
        self.requests, self.sessions, self.seen = [], set(), seen
        self.server = self.bazel = self.cold = self.library = self.restore = None

    def request(self, key, role, code, physical, peer, inputs, before, logs, *, commission=False):
        require(re.fullmatch(core.UUID, key) and key not in {k for k, _ in self.requests},
                "repeated or invalid command")
        target = self.folder / "broker/requests" / key
        path = target / "command.json"
        [line] = lines(path, 1)
        row = parse(line)
        number = len(self.requests) + 1
        proto = self.reader is not None and role == "graph" and number > 1
        output = ("program.pb" if proto else "program.json") if role == "graph" else "spawns.json"
        base = "/work/broker/requests/" + key + "/"
        hashes = {k: logs[role + "/" + k] for k in ("events.jsonl", "stdout", "stderr", output)}
        if commission:
            require("workerCommission" in self.plan and self.reader is None
                    and (number, role) in ((1, "graph"), (2, "upstream")),
                    "wrong commissioning request")
            if role == "upstream":
                hashes["dispatch.json"] = logs["upstream/dispatch.json"]
        if "workerProgram" in self.plan and role == "program":
            require(self.reader is not None and not commission, "invalid worker Program scope")
            hashes["dispatch.json"] = logs["program/dispatch.json"]
        actual = {"command.json": digest(line), **hashes}
        members(target, actual)
        exact(tree(target), actual, "different raw command bytes")
        require(logs[role + "/command.json"] == digest(line), "changed archived command")
        start, stop, elapsed = map(positive, (row["startNs"], row["stopNs"], row["elapsedNs"]))
        require(before <= start < stop <= physical["wallStopNs"]
                and elapsed <= physical["elapsedNs"], "request outside CLI interval")
        expected = {
            "role": role, "name": self.project, "invocation": key, "sequence": number,
            "previousSha256": self.requests[-1][1] if self.requests else None,
            "planSha256": self.admission["planSha256"], "inputsSha256": typed(inputs),
            "directory": base[:-1], "stdout": base + "stdout", "stderr": base + "stderr",
            "metadata": base + "command.json", "events": base + "events.jsonl",
            "output": base + output, "argv": argv(role, key, proto=proto, project=self.project),
            "cwd": "/work/module",
            "environment": BAZEL_ENV, "code": code, "files": hashes,
            "startNs": start, "stopNs": stop, "elapsedNs": elapsed, "start": utc(start),
            "end": utc(stop), "listener": peer["listener"],
        }
        exact(row, {**expected, **{k: row[k] for k in ("client", "observer", "peer", "server",
                                                      "memory", "command")}},
              "different peer request, outputs, order or status")
        if number == 1:
            require(row["memory"] is None, "preexisting JVM")
            self.bazel = row["command"]["inode"]
            self.server = row["server"]
        else:
            mem = row["memory"]
            exact(mem, {"serverPgid": peer["pid"], "samples": positive(mem["samples"]),
                        "peakKiB": positive(mem["peakKiB"])}, "invalid JVM group sample")
        cli = self.plan["cliSha256"]
        device = self.measurement["sdkDevice"]
        identify(row["observer"], self.admission["observer"], "/operator/python/bin/python3.12",
                 self.measurement["pythonSha256"], self.measurement)
        identify(row["peer"], self.admission["peer"], core.CLI, cli, self.measurement, device)
        identify(row["client"], physical["task"], core.CLI, cli, self.measurement, device)
        identify(row["server"], peer["task"], peer["exe"], JDK, self.measurement)
        require(row["client"]["inode"] == row["peer"]["inode"], "different installed CLI")
        bazel_command(row["command"], row["peer"], self.seen, self.bazel)
        session = typed([row[k] for k in ("planSha256", "peer", "observer", "server", "listener",
                                          "cwd", "name", "environment")] + ["/work/cache"], ordered=True)
        self.sessions.add(session)
        require(len(self.sessions) == 1, "changed native peer, JVM or custody")
        self.requests.append([key, digest(line)])
        return row, events(target, row, proto=proto, project=self.project)

    def capture(self, view, physical, peer, observed, inputs, logs):
        cold = view == "baseline"
        roles = ["graph", "upstream", "program"] if cold else ["graph", "program"]
        before = physical["wallStartNs"]
        occupied = 0
        for key, role in zip(observed["commands"], roles, strict=True):
            failed = view == "broken" and role == "program"
            row, invocation = self.request(key, role, int(failed), physical, peer, inputs, before, logs)
            occupied += row["elapsedNs"]
            before = row["stopNs"]
            if role == "upstream":
                self.library = self.requests[-1][1]
                self.restore = invocation
        require(occupied <= physical["receivedNs"] - physical["startNs"],
                "impossible time for complete broker sequence")
        if cold:
            self.cold = self.requests[-1][1]
        return invocation

    def close(self, watch, drain, last):
        folder = self.folder / "broker/shutdown"
        entries = {"command.json", "stdout", "stderr"}
        if "workerProgram" in self.plan:
            entries.add("retire.json")
        members(folder, entries)
        row = read(folder / "command.json")
        current = drain["drained"]
        exact(current, {**self.admission, "atNs": positive(current["atNs"]),
                        "javaExitObservedNs": positive(current["javaExitObservedNs"]),
                        "javaExit": [self.server["pid"], 0]}, "changed lifetime during drain")
        require(last <= watch["stopNs"] <= current["javaExitObservedNs"]
                <= current["atNs"] <= drain["atNs"]
                and watch["wallStopNs"] <= positive(row["startNs"]) < positive(row["stopNs"])
                and positive(row["elapsedNs"]), "unrelated JVM shutdown")
        exact(row, {"argv": [*BAZEL, "shutdown"], "environment": BAZEL_ENV,
                    "code": 0, "cwd": "/work/module", "server": self.server,
                    **{k: row[k] for k in ("command", "startNs", "stopNs", "elapsedNs")}},
              "wrong shutdown or server")
        first = read(self.folder / "broker/requests" / self.requests[0][0] / "command.json")
        bazel_command(row["command"], first["peer"], self.seen, self.bazel)


def restore(path):
    # Independent upstream roster, as in the pinned chain observer.
    prefix = "@@rattle+//"
    remaining = {("Genrule", prefix + ":bootstrapped")}
    for label in ("compiler_logic", "linux_logic", "logic", "stated_logic"):
        remaining.add(("Action", prefix + "bazel:" + label))
    for label in ("checked_logic", "checked_linux_logic"):
        remaining.add(("RattleLogic", prefix + "bazel:" + label))
    for name in ("core", "os", "access", "heap", "global", "alloc", "std"):
        label = f"{prefix}library/{name}:{name}"
        remaining.add(("RattleTheorem", label + ".tests"))
        for action in ("Bodies", "Contracts", "Interface", "Object", "Typing", "Theorem"):
            remaining.add(("Rattle" + action, label))
    for row in h.spawns(path):
        fields(row, {"cacheHit": True, "runner": "disk cache hit", "exitCode": 0, "status": ""},
               "upstream action was not an exact disk restore")
        key = row["mnemonic"], row["targetLabel"]
        require(key in remaining, "extra upstream action")
        remaining.remove(key)
    require(not remaining, "incomplete upstream restore")


def checker(run, logs, receipts, failed, used):
    stages = ["authorize", "authorize"] + ([] if failed else ["prove"])
    for name, stage in zip(receipts, stages, strict=True):
        require(re.fullmatch(r"acceptance/[1-9][0-9]*/receipt\.json", name), "unsafe checker path")
        record = read(run / name)
        challenge = record["challenge"]
        nonce, request = positive(challenge["nonce"]), positive(challenge["request"])
        require(name == f"acceptance/{request}/receipt.json" and request not in used,
                "reused or unrelated checker challenge")
        used.add(request)
        directory = (run / name).parent
        files = subset(logs, str(directory.relative_to(run)) + "/")
        files.pop("receipt.json")
        final = files.pop("final.json")
        exact(read(directory / "final.json"), {"status": "consumed", "challenge": challenge,
              "failure": None, "files": files}, "changed checker transaction")
        session = read(directory / "session.json")
        exact(record, {"challenge": challenge, "stage": stage, "checker": session["checker"]["binding"],
                       "invocation": files["invocation.json"], "record": final}, "wrong checker receipt")
        fields(session, {"challenge": challenge, "version": 1, "stage": stage}, "wrong checker stage")
        require(session["checker"]["compiler"] == COMPILER, "different checker compiler")
        process = read(directory / "process.json")
        fields(process, {"exit": 0, "signal": None, "failure": None,
                         "sent": (directory / "stdin").stat().st_size}, "incomplete checker execution")
        mode = 3 if stage == "prove" else 1
        require(raw(directory / "stdout") == f"1 {mode} {nonce} {request} 0\n".encode()
                and not raw(directory / "stderr"), "checker challenge or result changed")


def refusal(run, state):
    [issue] = state["diagnostics"]
    span = {"column": 1, "endColumn": 1, "line": 9, "endLine": 10}
    fields(issue, {"code": "OPEN_GOAL", "phase": "proof", "goal": GOAL, "severity": "error",
                   "exit": 4, "permittedEdits": [PROOF], "logRef": "build/link/program/launch.log",
                   "sourceSpan": {**span, "path": PROOF},
                   "generatedSpan": {**span, "path": "app/" + PROOF}}, "wrong rejection attribution")
    text = raw(run / issue["logRef"]).decode()
    line = GOAL + " known = ?"
    require(issue["message"].startswith("this hole needs ") and issue["message"] in text
            and issue["facts"] and issue["suggestedAction"] and "specs/Witnesses.antt"
            in issue["protectedDependencies"] and line in text and "app/proofs/Lib.antt:9:41" in text
            and raw(run / "source" / PROOF).decode().splitlines()[8] == line
            and state["proof"] is None and not (run / "bin").exists()
            and not (run / "build/link/products").exists(), "unexpected failure or publication")
    error = {"stage": "program", "exitCode": 1, "timeout": False,
             "log": "program/launch.log", "message": "Bazel process exited with status 1"}
    for path in ("build/rejection.json", "build/link/engine.error.json"):
        exact(read(run / path), error, "unexpected failed stage")


def run_state(run, anchor, plan, bundle, source, reply, physical, used, *, command="dev"):
    project = plan["rustPeer"]["project"]
    h.app_path(project)
    worker = "workerProgram" in plan
    require((command == "dev" and not worker)
            or (command == "prove" and project == ("hello" if worker else "admission")),
            "unsupported command")
    failed = reply["result"] == ("RELOAD_FAILED" if command == "dev" else "REJECTED")
    binary = "bin/" + project
    product = "build/link/products/" + project
    key, request, snapshot = token(reply["runId"]), token(reply["invocationId"]), checksum(reply["snapshot"])
    logs = tree(run)
    state = read(run / "state.json")
    call = read(run / "commands" / (request + ".json"))
    original = state["inputs"]
    pin = typed(original)
    private_id = typed([core.APP, project, "general-v1", bundle, plan["revision"]])
    exact(anchor, {"runId": key, "project": project, "privateId": private_id, "sourceId": snapshot,
                   "inputsSha256": pin, "files": logs}, "unbound private run or files")
    fields(state, {
        "schemaVersion": 1, "runId": key, "project": project, "profile": "general-v1",
        "revision": plan["revision"], "sourceId": snapshot, "after": original,
        "diagnostics": reply["diagnostics"], "subset": None, "tests": {}, "mutations": {},
        "verifiedTests": False, "verifiedMutations": False,
    }, "wrong state or diagnostics")
    exact(subset(logs, "source/"), source, "different saved source")
    exact(subset(logs, "generated/"), state["generated"], "different generated files")
    expected = {"toolchain/cli": plan["cliSha256"], "toolchain/sdk.lock.json": plan["sdkLockSha256"],
                "toolchain/acceptance.lock.json": bundle["locks/acceptance.lock.json"],
                "toolchain/library.lock.json": bundle["locks/library.lock.json"],
                "toolchain/settings": checksum(original["toolchain/settings"])}
    for prefix, items in [("project", source), ("authority", bundle), ("generated", state["generated"])]:
        expected.update({prefix + "/" + k: v for k, v in items.items()})
    exact(original, expected, "different source, SDK or generation scope")
    members(run / "commands", [request + ".json"])
    exact(call, {"command": command, "invocation": request, "runId": key, "source": snapshot,
                 "inputs": pin, "exit": reply["exit"], "elapsedMs": positive(call["elapsedMs"])},
          "unrelated command")
    require(call["elapsedMs"] * 1_000_000 <= physical["receivedNs"] - physical["startNs"]
            and physical["wallStartNs"] // 1_000_000 <= positive(state["started"])
            <= physical["wallStopNs"] // 1_000_000
            and (reply["data"]["inputSha256"] == pin if command == "dev" else reply["data"] == {}),
            "stale or contradictory generation")
    exact([parse(x) for x in raw(run / "diagnostics.jsonl").splitlines()], state["diagnostics"],
          "diagnostic stream does not match state")
    checker(run, logs, state["checkerReceipts"], failed, used)
    required = ["diagnostics.jsonl", "bindings.json", "ir.json", "instance.json",
                "sources.json", "openapi.json", "state.json"]
    if failed:
        refusal(run, state)
    else:
        identity = checksum(reply["sha256"])
        target = direct(run / binary)
        with target.open("rb") as stream:
            head = stream.read(20)
        require(not reply["diagnostics"] and head[:7] == b"\x7fELF\x02\x01\x01"
                and head[16:18] in (b"\x02\0", b"\x03\0") and head[18:20] == b">\0"
                and target.stat().st_mode & 0o111 and not target.stat().st_mode & 0o6000,
                "not a clean native Linux x86-64 publication")
        receipt = state["checkerReceipts"][-1]
        proof = state["proof"]
        exact(proof, {"name": project, "directory": "build", "executable": binary,
                      "status": "PROVED", "identity": identity, "inputSha256": pin,
                      "receipt": receipt, "elapsedMs": positive(proof["elapsedMs"])},
              "wrong proof-to-program binding")
        require(proof["elapsedMs"] <= call["elapsedMs"], "impossible proof duration")
        exact(read(run / "bin/publication.json"), proof, "wrong publication")
        require(logs[binary] == logs[product]
                == logs[product + ".verdict"] == identity,
                "different verified, published or running ELF")
        members(run / "bin", (project, "publication.json"))
        members(run / "build/link/products", (project, project + ".verdict"))
        required.extend([binary, "bin/publication.json", receipt])
    exact(reply["artifacts"], [{"path": k, "sha256": logs[k]} for k in required],
          "missing, stale or unrelated linked artifact")
    return state, subset(logs, "build/link/")


def ordered(obj, keys):
    names = keys.split()
    require(obj.keys() == set(names), "different typed receipt fields")
    return {k: obj[k] for k in names}


def failed_decision(failure):
    # The diagnostic archive uses a JSON value, so recover the published
    # typed field order before comparing its original journal digest.
    row = ordered(failure, "target compilerSha256 invocation actions sources logs sites "
                           "bodyFailed validationFailed transcript")
    row["invocation"] = ordered(row["invocation"], "workspace invocationId bazel start finish status")
    row["actions"] = [ordered(a, "actionKey target mnemonic output inputCount inputsSha256 outputs "
                                 "runner exitCode metrics") for a in row["actions"]]
    for action in row["actions"]:
        metrics = action["metrics"]
        action["metrics"] = {"startTime": metrics["startTime"], **dict(sorted(metrics.items()))}
    return typed(row, ordered=True)


def runtime_origin(actions, graph, inputs, session, library, cache, program, products, decision,
                   *, project="hello", compiler=COMPILER):
    configs = {a["actionKey"]: a["configurationId"] for a in parse(graph)["actions"]
               if a.get("mnemonic", "").startswith("Rattle")}
    context = typed(["proven.runtime.context.v1", session, compiler, library, cache,
                     h.CONFIG, project, inputs["runtime"], inputs["app"]["BUILD.bazel"]])
    pins = {}
    for key in h.LIBRARY:
        action = actions[key]
        node = {"owner": action["label"], "mnemonic": action["mnemonic"], "key": action["key"],
                "configuration": configs[action["key"]], "arguments": action["args"],
                "inputs": dict(sorted(action["inputs"].items())),
                "outputs": dict(sorted(action["outputs"].items())), "primary": key}
        pins[key] = typed(node, ordered=True)
    return {"workspace": "/work/module", "invocation": program["invocation"]["invocationId"],
            "finished": program["invocation"]["finish"], "coldReceiptSha256": decision,
            "contextSha256": context, "actions": pins, "products": products}


def execution(folder, actions, current, runtime, result, failed, *, project="hello", compiler=COMPILER):
    app = h.app_path(project)
    hole = h.ADMISSION_HOLE if project == "admission" else HOLE
    keyset = {app + suffix for suffix in (".rtb", ".tests.theorem", ".theorem")} if failed else set(current)
    by_output = unique([(a["output"], a) for a in result["actions"]])
    require(keyset == by_output.keys(), "missing or extra program actions")
    prior = {k: v for r in runtime.values() for k, v in r["products"].items()}
    command = read(folder / "command.json")
    for row in h.spawns(folder / "spawns.json"):
        [key] = keyset.intersection(row["listedOutputs"])
        keyset.remove(key)
        node = actions[key]
        code = int(failed and key != app + ".rtb")
        fields(row, {"commandArgs": node["args"], "targetLabel": node["label"],
                     "mnemonic": node["mnemonic"], "cacheHit": False, "exitCode": code,
                     "status": "NON_ZERO_EXIT" if code else ""}, "changed proof action")
        inputs, outputs = h.files(row["inputs"]), h.files(row["actualOutputs"])
        start, stop = h.window(row)
        require(row["runner"] in ("processwrapper-sandbox", "linux-sandbox")
                and len(inputs) == len(row["inputs"]) and len(outputs) == len(row["actualOutputs"])
                and sorted(row["listedOutputs"]) == sorted(node["outputs"])
                and sorted((e["name"], e["value"]) for e in row["environmentVariables"])
                == sorted((e["key"], e.get("value", "")) for e in node["env"])
                and command["startNs"] // 1_000_000 <= start <= stop <= command["stopNs"] // 1_000_000
                and (key == app or inputs[h.COMPILER] == compiler)
                and all(result["sources"][k] == v for k, v in inputs.items()
                        if k.startswith(("app/", "runtime/")))
                and all(prior[k] == v for k, v in inputs.items() if k.startswith(h.RUNTIME)),
                "wrong compiler, inputs, environment or action time")
        exact(by_output[key], {"output": key, "actionKey": node["key"], "target": node["label"],
                              "mnemonic": node["mnemonic"], "inputCount": len(inputs),
                              "inputsSha256": typed(inputs), "outputs": outputs, "exitCode": code,
                              "runner": row["runner"], "metrics": row["metrics"]},
              "changed per-action receipt")
        if code:
            require(key not in outputs and inputs["app/" + PROOF] == hole, "wrong failed theorem")
        else:
            require(key in outputs, "missing successful action")
    require(not keyset, "missing action spawn")


class Replay:
    def __init__(self):
        self.runtime = self.origin = self.upstream = self.baseline = None
        self.journal = {}
        self.cold_graph = None

    def check(self, view, run, observed, inputs, state, logs, broker, invocation):
        project = broker.project
        compiler = COMPILER
        extra = {}
        worker = "workerProgram" in broker.plan
        if worker:
            from toolchain.iteration.loopback import worker_observer as w

            require(project == "hello" and broker.reader is not None, "unregistered compiler study")
            compiler = w.CLIENT
            extra["workerProgram"] = broker.plan["workerProgram"]
        app = h.app_path(project)
        cold, failed = view == "baseline", view == "broken"
        link = run / "build/link"
        exact(read(link / "inputs.json"), inputs, "wrong archived input map")
        exact(inputs["app"], subset(state["generated"], "app/"), "wrong generated app")
        require(inputs.keys() == {"app", "runtime"} and typed(inputs["runtime"]) == h.RUNTIME_SOURCES,
                "wrong runtime or source scope")
        if broker.reader is None or cold:
            graph = raw(link / "graph/program.json")
            if broker.reader is not None:
                self.cold_graph = broker.reader.current(graph)
        else:
            require(self.cold_graph is not None, "missing enrolled cold graph")
            graph = broker.reader.current(self.cold_graph, raw(link / "graph/program.pb"))
        actions, info = h.plan(graph, project=project)
        exact(observed["graph"], info, "different action plan")
        key = state["runId"]
        request = read(run / "build/request.json")
        build_pin, app_pin = typed(state["inputs"]), typed(inputs)
        cache = checksum(request["cache"])
        # The installed checker commits the pristine toolchain. A separately
        # granted Program must also bind its worker-specific proof library.
        library = (state["inputs"]["authority/locks/worker-library.json"] if worker
                   else state["inputs"]["toolchain/library.lock.json"])
        exact(request, {"before": build_pin, "cache": cache, "compiler": compiler,
                        "generated": typed(state["generated"]), "root": "/work/module",
                        "link": core.APP + "/out/" + key + "/build/link", "name": project,
                        "project": project, "profile": "general-v1", "runId": key,
                        "source": app_pin, "revision": state["revision"]}, "different build request")
        exact(read(run / "build/after.json"), {"inputs": build_pin, "runId": key, "source": app_pin},
              "post-build drift")
        upstream = read(link / "upstream/receipt.json")
        if cold:
            self.upstream, self.baseline = subset(logs, "upstream/"), inputs["app"]
            restore(link / "upstream/spawns.json")
        exact(subset(logs, "upstream/"), self.upstream, "changed upstream archive")
        fields(upstream, {"invocation": broker.restore, "compilerSha256": compiler,
                          "cacheArchiveSha256": cache, "libraryLockSha256": library,
                          "executed": 0, "reused": 56, "logs": {
                              "upstream/" + k: v for k, v in self.upstream.items() if k != "receipt.json"
                          }}, "wrong upstream restoration")
        invocation_id, command_pin = broker.requests[-1]
        [session] = broker.sessions
        exact(read(link / "iteration.json"), {
            "format": "proven.iteration-program.v1", "releaseCredit": False, "runId": key,
            "sessionSha256": session, "inputsSha256": app_pin, "commandSha256": command_pin,
            "libraryCommandSha256": broker.library, "firstCommandSha256": broker.cold,
            "runtimeOrigin": self.origin, **extra,
        }, "changed history, runtime origin or peer")
        folder = link / "program"
        require(logs["program/launch.log"] == logs["program/stderr"], "unrelated program transcript")
        if failed:
            if project == "admission":
                require(typed(inputs["app"]) == h.ADMISSION[view][0]
                        and inputs["app"][PROOF] == h.ADMISSION_HOLE, "unrelated negative edit")
            else:
                exact(inputs["app"], {**self.baseline, PROOF: HOLE}, "unrelated negative edit")
            diagnostic = read(folder / "diagnostics.json")
            result = diagnostic["failure"]
            transcript = result["transcript"]
            require(diagnostic["upstreamReceiptSha256"] == logs["upstream/receipt.json"]
                    and state["diagnostics"][0]["facts"][0] in transcript
                    and raw(folder / "stderr").count(transcript.encode()) == 2,
                    "failure detached from transcript")
            fields(result, {"bodyFailed": False, "validationFailed": True,
                            "sites": {"app/" + k: v for k, v in inputs["app"].items()
                                      if k not in ("BUILD.bazel", "src/openapi.json")}},
                   "unexpected rejection inputs or phase")
            decision = failed_decision(result)
            current = {}
        else:
            engine = read(link / "engine.json")
            fields(engine, {"kind": "BUILT", "tests": None, "upstream": upstream}, "wrong engine result")
            result = engine["program"]
            expected = h.registered(project, view)
            require(typed(inputs["app"]) == expected[0], "wrong generation")
            if worker:
                current, fresh, times = w.application(h, folder / "spawns.json", actions, view)
            else:
                current, fresh, times = h.check_actions(
                    folder / "spawns.json", actions, expected[1], cold, COMPILER, project=project,
                )
            if cold:
                self.runtime = fresh
            products = h.join(current, self.runtime, times, cold, project=project)
            active = {**fresh, **current}
            fields(result, {"libraryLockSha256": library, "cacheArchiveSha256": cache,
                            "archivedSha256": observed["sha256"],
                            "edges": {k: v["consumed"] for k, v in active.items()},
                            "products": {k: v for row in active.values() for k, v in row["products"].items()}},
                   "changed program proof, dependencies or cache")
            require(products[app][1] == observed["sha256"], "different published product")
            current = active
            decision = typed(result, ordered=True)
            if cold:
                runtime = {k: v for r in self.runtime.values() for k, v in r["products"].items()}
                self.origin = runtime_origin(actions, graph, inputs, session, library, cache,
                                             result, runtime, decision, project=project, compiler=compiler)
        receipts = {k: v for k, v in logs.items() if not k.startswith("upstream/")
                    and k not in ("engine.json", "engine.error.json", "program/diagnostics.json")}
        receipts["upstream/receipt.json"] = logs["upstream/receipt.json"]
        fields(result, {"target": "//app:" + project, "compilerSha256": compiler, "invocation": invocation,
                        "logs": receipts, "sources": {name + "/" + k: v for name, items in inputs.items()
                                                     for k, v in items.items() if k != "BUILD.bazel"}},
               "wrong application or engine transcript")
        execution(folder, actions, current, self.runtime, result, failed, project=project, compiler=compiler)
        journal = invocation_id + ".json"
        pin = checksum(observed["chronicleSha256"])
        exact(read(broker.folder / "chronicle" / journal, pin), {
            "format": "proven.iteration-entry.v1", "runId": key, "program": invocation_id,
            "sequence": len(broker.requests), "commandSha256": command_pin,
            "inputsSha256": app_pin, "decisionSha256": decision,
        }, "unrelated decision in the native journal")
        self.journal[journal] = pin


def native_scope(native, retained, broker, journal, runs, latest, base):
    expected = {"chronicle/" + k for k in journal}
    expected |= {"broker/shutdown/" + k for k in ("command.json", "stdout", "stderr")}
    for key, _ in broker.requests:
        prefix = "broker/requests/" + key + "/"
        row = read(native / prefix / "command.json")
        expected |= {prefix + k for k in ("command.json", *row["files"])}
    expected |= {base + "/records/" + k + ".json" for k in runs.values()}
    expected |= {base + "/latest/" + k for k in latest}
    require(expected == retained["files"].keys(), "foreign or missing native evidence")
    members(native / "broker/requests", (key for key, _ in broker.requests))
    members(native / base / "records", (k + ".json" for k in runs.values()))
    members(native / base / "latest", latest)
    for name, run in latest.items():
        exact(read(native / base / "latest" / name), run, "wrong final publication pointer")


def review(out, pin, inputs, retained, log):
    """Check all four views, including the refusal, before reporting any times."""
    raw_root, native = out / "result", out / "native"
    bundle, frames, snapshots = sources(out, checksum(pin), inputs)
    build = read(out / "build.json")
    fields(build, {"signed": False, "mode": "preflight", "compilerSha256": COMPILER,
                   "cliSha256": inputs["cliSha256"], "sdkLockSha256": inputs["sdkLockSha256"]},
           "unrelated build receipt")
    require(build["identity"]["revision"] == inputs["revision"], "wrong SDK source")
    exact(read(out / "native-inventory.json"), retained, "different native inventory")
    fields(retained, {"unexpected": [], "releaseCredit": False, "signed": False},
           "unsafe retained native state")
    exact(tree(native), retained["files"], "different retained bytes")
    members(raw_root, {"watch", "new", "host.json", "admission.json", "drain.json", "peer.stderr",
                       "findings.json", *VIEWS, *(v + ".inputs.json" for v in VIEWS)})
    members(raw_root / "new", ("invocation.json", "launch.json", "command.json", "stdout", "stderr"))
    fields(read(raw_root / "host.json"), {"clock": "CLOCK_MONOTONIC", "tracerPid": 0,
                                         "interfaces": [[1, "lo"]]}, "unexpected clock or guest scope")
    admission, drain, enrollment, watch, stream, initial, new = launch(out, log, inputs, pin, snapshots)
    findings = read(raw_root / "findings.json")
    require(findings["history"].keys() == set(VIEWS), "missing or extra generations")
    processes = {1, initial["task"]["ids"][0], watch["task"]["ids"][0], admission["peer"]["ids"][0]}
    broker = Broker(native, inputs, admission, enrollment, processes)
    replay = Replay()
    root = out.parent / "state/guest/my-api"
    base = core.private(inputs["sdkLockSha256"])
    ids, sockets, challenges = {token(new["invocationId"])}, set(), set()
    live = previous_elf = None
    last, last_ms, wall = initial["stopNs"], 0, initial["wallStopNs"]
    runs, latest, services, elapsed, history, settings = {}, {}, {}, {}, {}, {}
    for view in VIEWS:
        folder = raw_root / view
        observed = read(folder / "observed.json")
        require(observed.keys() == {"savedNs", "completedNs", "elapsedNs", "observerDoneNs",
                                    "runId", "invocationId", "sha256", "snapshot", "result", "graph",
                                    "server", "commands", "chronicleSha256"}, "different view layout")
        history[view] = observed
        row, reply = window(folder, view, watch, observed, stream, last, last_ms)
        require(wall <= row["wallStartNs"] and reply["snapshot"] == snapshots[view],
                "reordered view or wrong project snapshot")
        key, call = token(reply["runId"]), token(reply["invocationId"])
        require(key != call and key not in ids and call not in ids, "replayed publication")
        ids.update((key, call))
        last, last_ms, wall = observed["observerDoneNs"], reply["elapsedMs"], row["wallStopNs"]
        runs[view], elapsed[view] = key, observed["elapsedNs"]
        services[view], listeners = service(folder, view, watch, reply, processes, sockets)
        transport_row = read(folder / "transport.json")
        server = transport(transport_row, admission, observed, listeners, row)
        require(row["stopNs"] <= transport_row["atNs"], "premature transport observation")
        if live is None:
            live = server
            require(live["pid"] not in processes and live["listener"]["inode"] not in sockets,
                    "overlapping service and build endpoint")
            processes.add(live["pid"])
            sockets.add(live["listener"]["inode"])
        exact(server, live, "changed JVM")
        if view != "broken":
            require(reply["sha256"] != previous_elf, "unchanged published application")
            previous_elf = reply["sha256"]
            latest[reply["snapshot"] + ".json"] = key
        path = root / "out" / key
        anchor = read(native / base / "records" / (key + ".json"))
        state, logs = run_state(path, anchor, inputs, bundle, frames[view], reply, row, challenges)
        settings[view] = state["inputs"]["toolchain/settings"]
        generated = read(raw_root / (view + ".inputs.json"))
        invocation = broker.capture(view, row, live, observed, generated, logs)
        replay.check(view, path, observed, generated, state, logs, broker, invocation)
    require(settings["baseline"] == settings["repair"] == settings["broken"]
            and settings["edited"] != settings["baseline"], "changed Hello authority settings")
    broker.close(watch, drain, last)
    exact(findings, {"format": PROFILE["format"], "planSha256": pin, "signed": False,
                     "releaseCredit": False, "history": history, "requests": broker.requests,
                     "chronicle": replay.journal}, "changed peer findings")
    members(root / "out", runs.values())
    exact({k: v for k, v in tree(root).items() if not k.startswith("out/")}, frames["repair"],
          "wrong terminal application")
    native_scope(native, retained, broker, replay.journal, runs, latest, base)
    return {
        "signed": False, "releaseCredit": False, "planSha256": pin,
        "runs": runs, "elapsedNs": elapsed, "requests": broker.requests,
        "inventorySha256": sha(out / "native-inventory.json"), "servicePids": services,
        "overBudget": [v for v in VIEWS[1:] if elapsed[v] >= 3_000_000_000],
    }
