"""Independent replay of the installed observer's Linux perf record format."""
from collections import Counter
import json
import re
import struct

from records import (CAP, E, HEX, OBS, PROJECT, RUNS, digest, identity, keyed, lines,
                     need, one, raw, read, ref, relative, same, sha)


def decode(buf):
    rows = []
    pos = 0
    while pos < len(buf):
        kind, flags, size = struct.unpack_from("<IHH", buf, pos)
        need(kind in (3, 4, 7, 10) and 24 <= size <= len(buf) - pos and size % 8 == 0,
             "perf-kind-size-or-loss")
        row = buf[pos:pos + size]
        pos += size
        pid, other = struct.unpack_from("<II", row, 8)
        timestamp = int.from_bytes(row[-8:], "little")
        if kind in (4, 7):
            need(size == 40, "perf-task-size")
            tid, parent_tid = struct.unpack_from("<II", row, 16)
            if pid != tid:
                continue
            rows.append(dict(pid=pid, tid=tid, atNs=timestamp, parent=other, parentTid=parent_tid,
                             type="fork" if kind == 7 else "exit"))
            continue
        if kind == 3:
            if not (flags & 8192):  # non-exec COMM
                continue
            need(pid == other, "unsupported-thread-exec")
            start = 16
        else:
            need(size >= 88 and not flags & 16384, "perf-mmap2-layout")
            major, minor, inode = struct.unpack_from("<IIQ", row, 40)
            prot = int.from_bytes(row[64:68], "little")
            if flags & 8192 or not (prot & 4) or not inode:
                continue
            start = 72
        segment = row[start:-8]
        end = segment.find(b"\0")
        need(end > 0, "perf-nonterminated-name")
        name = segment[:end].decode()
        event = dict(pid=pid, tid=other, atNs=timestamp)
        if kind == 3:
            event.update(type="exec", comm=name)
        else:
            event.update(type="map", path=name, key=[major, minor, inode])
        rows.append(event)
    return sorted(rows, key=lambda x: x["atNs"])


def images_by_key(catalog, files):
    images = {}
    for item in catalog:
        key = tuple(item["key"])
        name = item["path"]
        need(HEX.fullmatch(item["sha256"]) and len(key) == 3 and
             all(type(t) is int and t >= 0 for t in key) and key[2] > 0, "image-key")
        if name.startswith("/sdk/"):
            need(files[relative(name[5:])] == item["sha256"] and item["kind"] == "native", "sdk-image")
        pinned = images.setdefault(key, item)
        need((pinned["sha256"], pinned["kind"]) == (item["sha256"], item["kind"]), "ambiguous-image")
    return images


def lineage(rows, meta, steps, catalog):
    """Propagate the complete exec prefix through each fork and same-PID replacement."""
    worker = meta["runnerPid"]
    roots = keyed(steps.values(), "pid")
    active = {worker: (None, ())}
    seen = {worker}
    current, parents = {}, {}
    operator = []
    commands = {name: [] for name in steps}
    py = one({v["sha256"] for v in catalog.values() if v["kind"] == "python"}, "operator-image")
    for row in rows:
        at, pid, kind = (row[k] for k in ("atNs", "pid", "type"))
        need(meta["startNs"] <= at <= meta["finishNs"], "collector-window")
        if kind == "fork":
            parent = row["parent"]
            need(parent in active and pid not in seen, "missing-parent-or-pid-reuse")
            seen.add(pid)
            if parent == worker:
                step = roots[pid]
                need(step["startNs"] <= at <= step["finishNs"], "step-window")
                active[pid] = (step["name"], ())
            else:
                active[pid] = active[parent]
            continue
        scope, history = active[pid]
        if scope == "check":
            need(steps[scope]["startNs"] <= at <= steps[scope]["finishNs"], "check-window")
        if kind == "exit":
            del active[pid]
            current.pop(pid, None)
        elif kind == "exec":
            launch = dict(pid=pid, atNs=at, comm=row["comm"],
                          rootPid=worker if scope is None else steps[scope]["pid"])
            if scope is None:
                operator.append(launch)
            else:
                eid = f"{scope}/{len(commands[scope])}"
                parents[eid] = list(history)
                active[pid] = scope, history + (eid,)
                launch["eventId"] = eid
                commands[scope].append(launch)
            current[pid] = launch
        else:
            name = row["path"]
            need(kind == "map" and (scope is None or
                 not re.search(r"/(?:libpython|libpypy)[^/]*\.so", name, re.I)), "unexpected-map")
            launch = current.get(pid)
            if launch is None or "exe" in launch:
                continue
            launch.update(exe=name, key=row["key"], kind="unclassified")
            mapped = catalog.get(tuple(row["key"]))
            if mapped:
                launch.update(kind=mapped["kind"], sha256=mapped["sha256"])
            if launch.get("sha256") == py or re.search(r"/(?:pythonw?|pypy)[.0-9dtm]*$", name, re.I):
                launch["kind"] = "python"
    need(not active and len(operator) == 1 and operator[0]["kind"] == "python"
         and operator[0]["exe"] == "/operator/python/bin/python3.12", "operator-or-truncation")
    return commands, operator, parents


def validated_steps(steps, commands, cli):
    events, pending = {}, []
    for name, step in steps.items():
        relative(name)
        group = commands[name]
        need(group and group[0]["pid"] == step["pid"] and group[0]["sha256"] == cli
             and group[0]["exe"] == step["argv"][0] == "/sdk/bin/proven"
             and step["startNs"] <= group[0]["atNs"] <= step["finishNs"]
             and step["status"] in step["expected"], "observer-cli-root")
        need(step["inputsSha256"] == identity(step["inputs"]) == step["afterInputsSha256"]
             and sha(CAP / name / "stdout") == step["stdoutSha256"]
             and sha(CAP / name / "stderr") == step["stderrSha256"], "command-capture")
        if "live" in step:
            app = step["live"]
            child = one((v for v in group if v["pid"] == app["pid"] and v["exe"] == app["path"]),
                        "live-child")
            exe = RUNS / relative(app["path"].removeprefix(PROJECT + "/out/"))
            receipt = read(exe.parent / "publication.json")
            need(sha(exe) == app["sha256"] == receipt["identity"] and receipt["status"] == "PROVED"
                 and app["port"] == 8080 and app["tracerPid"] == 0, "published-live-file")
            child.update(kind="live", liveSha256=app["sha256"])
        for event in group:
            eid = event["eventId"]
            need(eid not in events and "exe" in event and event["kind"] in ("native", "live", "unclassified"),
                 "unresolved-image-or-interpreter")
            if event["kind"] == "unclassified":
                pending.append(eid)
            events[eid] = event
    return events, pending


def replay(index, pins, files):
    paths = dict(metadata=OBS / "collector.json", images=OBS / "images.json",
                 stream=OBS / "events.perf", session=CAP / "session.json")
    hashes = {k: sha(path) for k, path in paths.items()}
    oid = digest(json.dumps(hashes, sort_keys=True).encode())
    meta, session = read(paths["metadata"]), read(paths["session"])
    result, plan = read(E / "result.json"), read(E / "plan.json")
    need(index["schemaVersion"] == 1 and index["status"] == "UNREVIEWED"
         and result["status"] == "NEEDS_PURPOSE_REVIEW" and result["mode"] == session["mode"] == "exercise"
         and index["observerExit"] == result["exit"] == result["driver"]["exit"] == 6
         and index["sessionExit"] == index["runnerExit"] == meta["runnerExit"] == session["exit"] == 0
         and index["session"] == session["session"] and session["planSha256"] == sha(E / "plan.json")
         and result["sessionSha256"] == hashes["session"] and
         index["observationId"] == result["observationId"] == oid and index["rawInputHashes"] == hashes
         and index["packageResult"] == ref(E / "result.json")
         and index["observationSha256"] == sha(OBS / "observation.json"), "original-disposition")
    need(meta["format"] == 1 and meta["clock"] == "CLOCK_MONOTONIC" and meta["lost"] == 0
         and meta["cpuEvents"] > 0 and session["host"]["interfaces"] == [[1, "lo"]]
         and session["host"]["tracerPid"] == 0 and session["host"]["machine"][-1] == "x86_64"
         and "avx2" in session["host"]["flags"].split(), "observer-scope")
    release = session["release"]
    need(release == plan["release"] and release["archiveSha256"] == pins["sdkArchiveSha256"]
         and release["cliSha256"] == session["binarySha256"] == pins["cliSha256"]
         and release["compilerSha256"] == pins["compilerSha256"] and release["revision"] == pins["revision"],
         "exercise-subject")
    steps = keyed(session["steps"], "name")
    step = steps["check"]
    need(step["argv"] == ["/sdk/bin/proven", "check", "--json"] and step["cwd"] == PROJECT and
         step["status"] == 0 and step["expected"] == [0] and step["envRunId"] is None and
         step["inputsSha256"] == pins["checkInputsSha256"], "check-root")
    roots = {n: {k: v[k] for k in ("argv", "inputsSha256", "pid", "status")} for n, v in steps.items()}
    same(index["commandRoots"], roots, "index-command-roots")

    rows = decode(raw(paths["stream"]))
    same(lines(OBS / "events.jsonl"), rows, "perf-decoding")
    commands, operator, parents = lineage(rows, meta, steps, images_by_key(read(paths["images"]), files))
    events, pending = validated_steps(steps, commands, pins["cliSha256"])
    need(result["needsReview"] == pending and index["pending"].keys() == set(pending), "pending-roster")
    original = dict(inputHashes=hashes, sessionSha256=hashes["session"], observationId=oid, runnerExit=0,
                    eventCount=len(rows), observer="inherited perf task metadata", lost=0, commands=commands,
                    operator=operator, needsReview=pending, exit=6, preflight=False)
    same(read(OBS / "observation.json"), original, "perf-observation")
    driver = E / "exercise-driver"
    proc = read(driver / "process.json")
    need(proc == result["driver"] and proc["endNs"] - proc["startNs"] == proc["elapsedNs"] > 0
         and proc["stdoutSha256"] == sha(driver / "stdout") and proc["stderrSha256"] == sha(driver / "stderr"),
         "driver-metrics")
    same(lines(driver / "stdout"), [dict(capture="/result/capture", exit=0, error=None), original],
         "driver-observation")
    coverage = dict(steps=len(steps), perfEvents=len(rows), subjects=len(events), pending=len(pending),
                    classes=dict(Counter(e["kind"] for e in events.values())), rawHashes=hashes)
    return session, events, pending, parents, coverage

