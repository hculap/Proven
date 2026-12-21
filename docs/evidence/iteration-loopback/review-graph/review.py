"""Read-only comparison of graph-02 results authenticated separately by the operator.

No calls to the operator, compiler or commands from the archive. Consumers must
first authenticate the artifact and controller. Output carries no release credit.
"""

import json
import sys
import uuid
from pathlib import Path

sys.path[:0] = ["/base", "/tools"]
import graph_wire as w
import hostcost as h
from probes import parse, require, sha

ROOT = Path("/result")
COMPILER = "f33002fbf311d44a0c1d4df229dbcbed5bdb06e401a992fb12f615fdc35747e0"
ENV = {
    "HOME": "/work/guest/home",
    "LANG": "C.UTF-8",
    "LC_ALL": "C.UTF-8",
    "PATH": "/sdk/bin:/usr/bin:/bin",
    "TZ": "UTC",
}


def read(path):
    return parse(w.regular(path).read_bytes())


def command(folder, event, transport, cold, known, earlier):
    file = ROOT / folder
    cmd = read(file / "command.json")
    invocation = event["uuid"]
    uid = uuid.UUID(invocation)
    require(
        uid.version == 4 and str(uid) == invocation and invocation not in known,
        "duplicate command",
    )
    mode = "aquery" if transport else "build"
    argv = [
        "/sdk/bin/bazel",
        "--nosystem_rc",
        "--nohome_rc",
        mode,
        "--define",
        "checked=off",
        "--lockfile_mode=error",
        "--jobs=4",
        "--spawn_strategy=sandboxed",
        f"--invocation_id={invocation}",
        f"--build_event_json_file={file}/events.jsonl",
        "--disk_cache=/work/cache",
    ]
    if transport:
        output = "program.json" if transport == "jsonproto" else "program.pb"
        argv += [
            "--include_commandline",
            "--include_param_files",
            f"--output={transport}",
            f"--output_file={file}/{output}",
            "deps(//app:hello)",
        ]
        require(
            w.regular(file / "stdout").stat().st_size == 0, "unexpected query stdout"
        )
    else:
        argv.append(f"--execution_log_json_file={file}/spawns.json")
        if not cold:
            argv.append("--noexecution_log_sort")
        argv.append("//app:hello")
    require(
        cmd["argv"] == argv
        and cmd["environment"] == ENV
        and cmd["cwd"] == "/work/module"
        and cmd["exit"] == 0
        and cmd["stopNs"] - cmd["startNs"] == cmd["elapsedNs"] > 0
        and cmd["startNs"] >= earlier,
        "unexpected command",
    )
    require(
        h.events(
            file, mode, invocation, cmd, "//app:hello", cold, cold, transport=transport
        )
        == event,
        "BEP mismatch",
    )
    known.add(invocation)
    return cmd["stopNs"]


def compare_pair(raw, wire):
    counts = w.compare(raw, wire)
    decoded = w.Decoder(wire).message(w.ROOT, len(wire))
    require(
        h.plan(raw) == h.plan(json.dumps(decoded).encode("utf-8")),
        "different proof projections",
    )
    return counts


def replay():
    findings = read(ROOT / "findings.json")
    require(
        findings["releaseCredit"] is False
        and findings["failed"] == []
        and set(findings["samples"]) == {name for name, _, _ in w.SAMPLES},
        "failed study",
    )
    known = set()
    latest = 0
    samples = {}
    server = None
    previous_runtime = None
    for name in ("cold", *w.FIRST):
        cold = name == "cold"
        warm_edit = not cold and not name.endswith("-baseline")
        expected = h.EDITED if warm_edit else h.STARTER
        data = read(ROOT / name / "window.json")
        require(
            data["cold"] is cold
            and data["releaseCredit"] is False
            and data["sortedLog"] is cold
            and data["directQueryFile"] is True
            and data["sourcesSha256"] == expected[0]
            and data["runtimeSourcesSha256"] == h.RUNTIME_SOURCES,
            "control identity",
        )
        if cold:
            server = data["server"]
            order = ["jsonproto"]
        else:
            report = data["transport"]
            order = report["order"]
            require(
                data["server"] == server
                and report["releaseCredit"] is False
                and report["schemaSha256"] == w.SCHEMA
                and sorted(order) == ["jsonproto", "proto"]
                and order[0] == w.FIRST[name],
                "unpaired commands",
            )
        require(data["afterGenerateNs"] >= latest, "overlapping windows")
        latest = data["afterGenerateNs"]
        files = {}
        for transport in order:
            j = transport == "jsonproto"
            folder = name + ("-graph" if j else "-wire")
            file = ROOT / folder / ("program.json" if j else "program.pb")
            files[transport] = w.regular(file)
            event = data["query"] if j else report["query"]
            require(event["pid"] == server["pid"], "query server")
            latest = command(folder, event, transport, cold, known, latest)
        source = files["jsonproto"].read_bytes()
        actions, info = h.plan(source)
        require(
            data["graph"] == dict(info, sha256=sha(files["jsonproto"])),
            "different plan",
        )
        if not cold:
            require(
                report["rows"] == compare_pair(source, files["proto"].read_bytes())
                and report["sha256"] == {k: sha(f) for k, f in files.items()}
                and report["bytes"] == {k: f.stat().st_size for k, f in files.items()},
                "different paired bytes",
            )
        latest = command(name, data["build"], None, cold, known, latest)
        require(
            data["stopNs"] >= latest and data["build"]["pid"] == server["pid"],
            "build server or clock",
        )
        program, runtime, windows = h.check_actions(
            ROOT / name / "spawns.json", actions, expected[1], cold, COMPILER
        )
        if cold:
            previous_runtime = runtime
        require(
            data["runtime"] == (runtime if cold else None)
            and data["program"] == program
            and data["windowsMs"] == windows
            and all(
                data["build"]["startMs"] <= a <= b <= data["build"]["stopMs"] + 1
                for a, b in windows.values()
            ),
            "execution record",
        )
        h.join(program, previous_runtime, windows, cold)
        latest = data["stopNs"]
        if not cold:
            json_ns = data["query"]["elapsedNs"]
            wire_ns = report["query"]["elapsedNs"]
            samples[name] = {
                "first": order[0],
                "edited": warm_edit,
                "jsonNs": json_ns,
                "protoNs": wire_ns,
                "jsonMinusProtoNs": json_ns - wire_ns,
                "buildNs": data["build"]["elapsedNs"],
                "unionNs": h.union(windows.values()) * 1_000_000,
                "comparisonNs": report["comparisonNs"],
                "bytes": report["bytes"],
                "publishedSha256": program[h.APP]["primary"],
            }
    return {"releaseCredit": False, "commandCount": len(known), "samples": samples}


if __name__ == "__main__":
    print(json.dumps(replay(), indent=2))
