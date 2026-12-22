"""Independent checks for one unsigned native SDK commissioning run.

A receipt is an input to verification. It never authorizes a result. The
request directories, lifecycle evidence and CLI outputs are retained verbatim.
"""

import os
import time
import uuid
from pathlib import Path

import chain
import handoff_observer as observer
import hostcost as h
import probe as p
from probes import parse, require, sha
from subjects import BINARY, direct, encode, files, read
from subjects import identity as digest_inputs

ROOT = Path("/work/broker")
REQUESTS = ROOT / "requests"
CHRONICLE = Path("/work/chronicle")
BAZEL = Path("/sdk/bin/bazel")
START = [str(BAZEL), "--nosystem_rc", "--nohome_rc"]
TARGETS = ["@rattle//library/std", "@rattle//bazel:checked_linux_logic"]
VIEWS = ("baseline", "edited", "broken", "repair")
FIELDS = {
    "role", "invocation", "name", "directory", "stdout", "stderr", "metadata",
    "events", "output", "argv", "cwd", "environment", "code", "start", "end",
    "startNs", "stopNs", "elapsedNs", "planSha256", "observer", "peer", "client",
    "command", "server", "listener", "sequence", "previousSha256", "files",
    "inputsSha256", "memory",
}


def equal(actual, expected, message):
    require(encode(actual) == encode(expected), message)


def invocation(value):
    key = uuid.UUID(value)
    require(
        str(key) == value and key.version == 4 and key.variant == uuid.RFC_4122,
        "noncanonical invocation",
    )
    return value


def private(path):
    item = path.lstat()
    require(
        path.resolve(strict=True) == path and path.is_dir()
        and item.st_uid == os.getuid() and item.st_gid == os.getgid()
        and item.st_mode & 0o7777 == 0o700,
        "indirect or unprotected directory",
    )
    return path


def utc(ns):
    require(type(ns) is int and ns > 0, "missing UTC timestamp")
    seconds, fraction = divmod(ns, 1_000_000_000)
    return time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(seconds)) + f".{fraction:09d}Z"


def wire_reader(plan):
    if "warmGraphProto" not in plan:
        return None
    import graph_wire

    graph_wire.enrolled(plan)
    return graph_wire


def output_file(row, wire):
    if row["role"] != "graph":
        return "spawns.json"
    return "program.pb" if wire and row["sequence"] > 1 else "program.json"


def argv(role, key, *, proto=False, project="hello"):
    h.app_path(project)
    require(not proto or project == "hello", "unregistered graph transport")
    require(role in ("graph", "upstream", "program"), "wrong request role")
    folder = REQUESTS / invocation(key)
    graph = role == "graph"
    options = [
        *START, "aquery" if graph else "build", "--define", "checked=off",
        "--lockfile_mode=error", "--jobs=4", "--spawn_strategy=sandboxed",
        "--invocation_id=" + key, f"--build_event_json_file={folder}/events.jsonl",
        "--disk_cache=/work/cache",
    ]
    if graph:
        return [
            *options, "--include_commandline", "--include_param_files",
            "--output=proto" if proto else "--output=jsonproto",
            f"--output_file={folder}/program." + ("pb" if proto else "json"),
            f"deps(//app:{project})",
        ]
    return [
        *options, f"--execution_log_json_file={folder}/spawns.json",
        "--noexecution_log_sort", *(TARGETS if role == "upstream" else [f"//app:{project}"]),
    ]


def order(rows, previous, roles):
    require(
        all(type(row.get("sequence")) is int for row, _ in rows)
        and len(rows) == len(previous) + len(roles), "wrong receipt count or sequence",
    )
    rows = sorted(rows, key=lambda pair: pair[0]["sequence"])
    chain_ids = []
    for index, (row, pin) in enumerate(rows):
        require(
            row["sequence"] == index + 1
            and row["previousSha256"] == (rows[index - 1][1] if index else None)
            and invocation(row["invocation"]) not in {key for key, _ in chain_ids},
            "receipt replay, gap or chain mismatch",
        )
        chain_ids.append((row["invocation"], pin))
    current = rows[len(previous):]
    require(
        chain_ids[:len(previous)] == previous
        and [row["role"] for row, _ in current] == roles,
        "previous command changed or different schedule",
    )
    return chain_ids, [row for row, _ in current]


def collect(previous, roles, *, wire=False, commission=False, program=False):
    require(not program or wire and not commission, "different worker Program schedule")
    if commission:
        require(not previous and roles == ["graph", "upstream"] and not wire,
                "commissioning cannot extend a program chain")
    private(ROOT)
    rows = []
    for folder in private(REQUESTS).iterdir():
        record = direct(private(folder), "command.json")
        raw = record.read_bytes()
        row = parse(raw)
        require(
            row.keys() == FIELDS and row["invocation"] == folder.name
            and raw.endswith(b"\n") and b"\n" not in raw[:-1],
            "different command layout",
        )
        output = output_file(row, wire)
        expected = {"stdout", "stderr", "events.jsonl", output}
        if (commission and row["role"] == "upstream") or (program and row["role"] == "program"):
            expected.add("dispatch.json")
        require(
            {path.name for path in folder.iterdir()} == expected | {"command.json"},
            "unexpected request member",
        )
        equal(
            row["files"], {key: sha(direct(folder, key)) for key in expected},
            "substituted command output",
        )
        # Chain the exact Rust serialization, including the final newline.
        rows.append((row, sha(record)))
    return order(rows, previous, roles)


def image(path, pin):
    meta = path.lstat()
    require(
        path.is_file() and path.resolve(strict=True) == path and meta.st_nlink == 1,
        "indirect executable",
    )
    return {"exe": str(path), "exeSha256": pin, "device": meta.st_dev, "inode": meta.st_ino}


def identity(task, path, pin):
    [pid] = task["ids"]
    return {
        "pid": pid, "start": task["start"], "parent": task["parent"],
        "uid": task["process"]["uid"], "gid": task["process"]["gid"],
        "network": task["network"], "pidNamespace": task["pidNamespace"],
        "mount": task["mount"], "userNamespace": os.readlink("/proc/1/ns/user"),
        **image(path, pin),
    }


def command_identity(task, peer, excluded):
    pid, start = task["pid"], task["start"]
    require(
        type(pid) is int and pid > 1 and pid not in excluded
        and type(start) is int and start >= peer["start"],
        "invalid Bazel client identity",
    )
    equal(
        task,
        {**peer, "pid": pid, "start": start, "parent": peer["pid"], **image(BAZEL, h.BAZEL)},
        "unexpected client image, parent or network",
    )


def memory(row, pgid):
    item = row["memory"]
    if row["sequence"] == 1:
        require(row["role"] == "graph" and item is None, "unexpected cold sample")
    else:
        require(
            type(item) is dict and item.keys() == {"serverPgid", "samples", "peakKiB"}
            and all(type(value) is int and value > 0 for value in item.values())
            and item["serverPgid"] == pgid, "wrong JVM memory observation",
        )


def observed(row, physical, peer, plan, pin, before, expected_code, *, project="hello"):
    key = row["invocation"]
    folder = REQUESTS / key
    output = output_file(row, wire_reader(plan) is not None)
    server = peer["server"]
    require(os.getpgid(server["pid"]) == peer["serverPgid"], "changed JVM process group")
    memory(row, peer["serverPgid"])
    expected = {
        "name": project, "directory": str(folder), "stdout": str(folder / "stdout"),
        "stderr": str(folder / "stderr"), "metadata": str(folder / "command.json"),
        "events": str(folder / "events.jsonl"), "output": str(folder / output),
        "argv": argv(row["role"], key, proto=output == "program.pb", project=project),
        "cwd": str(p.MODULE), "environment": p.ENV,
        "code": expected_code, "planSha256": pin,
        "observer": identity(peer["observer"], Path(observer.h.PY), peer["pythonSha256"]),
        "peer": identity(peer["peer"], BINARY, plan["cliSha256"]),
        "client": identity(physical["task"], BINARY, plan["cliSha256"]),
        "server": identity(server["task"], Path(server["exe"]), observer.JDK),
        "listener": server["listener"],
        "start": utc(row["startNs"]), "end": utc(row["stopNs"]),
    }
    equal({k: row[k] for k in expected}, expected, "different live caller, endpoint or command")
    require(
        before <= row["startNs"] <= row["stopNs"] <= physical["wallStopNs"]
        and type(row["elapsedNs"]) is int and 0 < row["elapsedNs"] <= physical["elapsedNs"],
        "Bazel command outside the real CLI interval",
    )
    command_identity(
        row["command"], row["peer"], {row[tag]["pid"] for tag in ("client", "peer", "server")},
    )


def events(folder, row, code, *, wire=False, project="hello"):
    h.app_path(project)
    require(not wire or project == "hello", "unregistered graph transport")
    records = [parse(data) for data in direct(folder, "events.jsonl").read_bytes().splitlines()]
    [start] = [item["started"] for item in records if "started" in item]
    [finish] = [item["finished"] for item in records if "finished" in item]
    [canonical] = [
        item["structuredCommandLine"] for item in records
        if item.get("structuredCommandLine", {}).get("commandLineLabel") == "canonical"
    ]
    sections = h.unique((item["sectionLabel"], item) for item in canonical["sections"])
    options = {}
    for option in sections["command options"]["optionList"]["option"]:
        options.setdefault(option["optionName"], []).append(option.get("optionValue", ""))
    role = row["role"]
    graph = role == "graph"
    mode = "aquery" if graph else "build"
    require(
        start["uuid"] == row["invocation"]
        and start["command"] == mode and start["buildToolVersion"] == "9.3.1"
        and start["workspaceDirectory"] == start["workingDirectory"] == str(p.MODULE)
        and sections["command"]["chunkList"]["chunk"] == [mode]
        and type(finish["exitCode"].get("code", 0)) is int
        and finish["exitCode"].get("code", 0) == code
        and finish["exitCode"]["name"] == ("BUILD_FAILURE" if code else "SUCCESS")
        and finish.get("overallSuccess", False) is (code == 0)
        and set(options["define"]) == {"checked=off"}
        and options["lockfile_mode"] == ["error"]
        and options["repository_disable_download"] == ["1"]
        and options["sandbox_default_allow_network"] == ["false"]
        and options["incompatible_strict_action_env"] == ["1"]
        and options["spawn_strategy"] == ["sandboxed"]
        and options["disk_cache"] == ["/work/cache"]
        and not {"remote_cache", "remote_executor", "output_groups"}.intersection(options)
        and options["invocation_id"] == [row["invocation"]]
        and options["build_event_json_file"] == [str(folder / "events.jsonl")],
        "wrong BEP identity, command, status or options",
    )
    if graph:
        output = output_file(row, wire)
        require(
            options["output_file"] == [str(folder / output)]
            and options["output"] == ["proto" if output == "program.pb" else "jsonproto"]
            and options["include_commandline"] == ["1"] and options["include_param_files"] == ["1"]
            and "skyframe_state" not in options and not any("aquery_dump" in k for k in options)
            and sections["residual"]["chunkList"]["chunk"] == [f"deps(//app:{project})"],
            "different graph path or target",
        )
    else:
        require(
            sections["residual"]["chunkList"]["chunk"] == (TARGETS if role == "upstream" else [f"//app:{project}"])
            and options["execution_log_json_file"] == [str(folder / "spawns.json")]
            and options["execution_log_sort"] in (["false"], ["0"]),
            "wrong BEP targets or logs",
        )
    return start


def actions(view, rows, runtime, result, *, reader=None, origin=None, project="hello", worker=None):
    app = h.app_path(project)
    require(reader is None or project == "hello", "unregistered graph transport")
    first, last = rows[0], rows[-1]
    cold = runtime is None
    filename = output_file(first, reader is not None)
    folder = REQUESTS / first["invocation"]
    graph_file = direct(folder, filename)
    require(sha(graph_file) == first["files"][filename], "changed current graph")
    data = graph_file.read_bytes()
    if reader is not None:
        require(cold == (first["sequence"] == 1) == (first["invocation"] == origin),
                "different cold graph origin")
        initial = direct(REQUESTS / invocation(origin), "program.json")
        data = reader.current(data) if cold else reader.current(initial.read_bytes(), data)
    actions, graph = h.plan(data, project=project)
    require(sha(graph_file) == first["files"][filename], "changed graph after analysis")
    if cold:
        chain.check_restore(list(h.spawns(REQUESTS / rows[1]["invocation"] / "spawns.json")))
    folder = REQUESTS / last["invocation"]
    generated = files(p.MODULE / "app")
    actual = files(p.MODULE / "runtime")
    require(
        generated == files(result / "generated/app") and h.digest(actual) == h.RUNTIME_SOURCES,
        "different generated application or runtime",
    )
    snapshot = {"app": generated, "runtime": actual}
    expected_inputs = digest_inputs(snapshot)
    require(
        all(row["inputsSha256"] == expected_inputs for row in rows),
        "command bound to another application or runtime",
    )
    p.record(p.RESULT / (view + ".inputs.json"), snapshot)
    if worker is not None:
        require(project == "hello" and reader is not None, "ineligible worker action")
        return worker.actions(view, actions, runtime, result, folder, generated), graph
    if view == "broken":
        if project == "admission":
            require(h.digest(generated) == h.ADMISSION[view][0]
                    and generated["proofs/Lib.antt"] == h.ADMISSION_HOLE,
                    "different registered Admission refusal")
        else:
            chain.check_hole(read(p.RESULT / "baseline.inputs.json")["app"], generated)
        chain.refusal(folder, actions, generated, runtime, project=project)
        return runtime, graph
    expected = h.registered(project, view)
    require(h.digest(generated) == expected[0], "unexpected generation")
    current, fresh, times = h.check_actions(
        folder / "spawns.json", actions, expected[1], cold, p.COMPILER, project=project
    )
    if cold:
        runtime = fresh
    joined = h.join(current, runtime, times, cold, project=project)
    root = h.root_of(p)
    require(
        all(sha(root / path) == value for path, (_, value) in joined.items())
        and not (root / (app + ".verdict.axioms")).exists()
        and sha(root / h.COMPILER) == p.COMPILER
        and current[app]["primary"] == sha(direct(result, "bin/" + project)),
        "different proof, publication or runtime",
    )
    return runtime, graph


def shutdown(drain, expected, *, program=False):
    folder = private(ROOT / "shutdown")
    record = read(direct(folder, "command.json"))
    require(
        drain["onlyObserver"] is True and drain["serverObserved"] is True
        and drain["releaseCredit"] is False and not drain["drained"]["buildListeners"]
        and not drain["drained"]["serviceListeners"]
        and drain["drained"]["javaExit"] == (record["server"]["pid"], 0)
        and {entry.name for entry in ROOT.iterdir()} == {"shutdown", "requests"}
        and {entry.name for entry in folder.iterdir()} == (
            {"stdout", "stderr", "command.json"} | ({"retire.json"} if program else set())
        )
        and record["argv"] == [*START, "shutdown"] and record["environment"] == p.ENV
        and record["cwd"] == str(p.MODULE)
        and type(record["code"]) is int and record["code"] == 0
        and record["elapsedNs"] > 0 and record["stopNs"] >= record["startNs"],
        "incomplete native shutdown or control drain",
    )
    equal(record["server"], expected, "different server at shutdown")
    peer = identity(drain["drained"]["peer"], BINARY, sha(BINARY))
    command_identity(record["command"], peer, {peer["pid"], record["server"]["pid"]})
