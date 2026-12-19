"""Decode the task metadata stream written by collect.c. No external dependencies."""

import hashlib
import json
import os
import re
import struct
from pathlib import Path

EXEC = 1 << 13
PYTHON = re.compile(r"(?:pythonw?|pypy)(?:[\d.]+[dtm]?)?", re.IGNORECASE)


def need(ok, message):
    if not ok:
        raise ValueError(message)


def sha(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def read(path):
    def unique(pairs):
        need(len(dict(pairs)) == len(pairs), "duplicate key")
        return dict(pairs)

    return json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=unique)


def catalog(root, images):
    """Measure approved files on the same guest mounts as the rehearsal."""
    output = []
    for path, kind in images.items():
        need(kind in ("python", "native") and path.startswith("/"), "invalid image role or path")
        file = root
        for part in path.split("/")[1:]:
            need(part not in ("", ".", ".."), "nonlocal file")
            file /= part
            need(not file.is_symlink(), "give the resolved guest path")
        need(file.is_file(), f"missing image {path}")
        info = file.stat()
        output.append(
            {
                "path": path,
                "kind": kind,
                "sha256": sha(file),
                "key": [os.major(info.st_dev), os.minor(info.st_dev), info.st_ino],
            }
        )
    return output


def records(data):
    """Linux perf_event.h, little endian, sample_id_all and PERF_SAMPLE_TIME."""
    pos, events = 0, []
    while pos < len(data):
        kind, flags, size = struct.unpack_from("<IHH", data, pos)
        need(size >= 24 and not size % 8 and pos + size <= len(data), f"bad record size at {pos}")
        row = data[pos : pos + size]
        pos += size
        (stamp,) = struct.unpack_from("<Q", row, size - 8)
        pid, tid = struct.unpack_from("<II", row, 8)
        event = {"pid": pid, "tid": tid, "atNs": stamp}
        if kind in (2, 13):
            raise ValueError("lost perf records")
        if kind in (4, 7):
            need(size == 40, "bad task record")
            parent, tid, parent_tid = struct.unpack_from("<III", row, 12)
            if pid != tid:
                continue  # scope follows the process, including all its threads
            event.update(type="fork" if kind == 7 else "exit", tid=tid, parent=parent, parentTid=parent_tid)
        elif kind == 3:
            if not flags & EXEC:
                continue  # ordinary task rename
            event.update(type="exec", comm=string(row, 16))
        elif kind == 10:
            need(size >= 88 and not flags & (1 << 14), "wrong MMAP2 format")
            major, minor, ino = struct.unpack_from("<IIQ", row, 40)
            (prot,) = struct.unpack_from("<I", row, 64)
            if flags & EXEC or not prot & 4 or not ino:
                continue  # MMAP_DATA, non-executable or anonymous
            event.update(type="map", path=string(row, 72), key=[major, minor, ino])
        else:
            raise ValueError(f"unexpected perf event {kind}")
        events.append(event)
    return sorted(events, key=lambda e: e["atNs"])


def string(row, start):
    name, end, _ = row[start:-8].partition(b"\0")
    need(end and name, "missing event name")
    return os.fsdecode(name)


def image(launch, event, known, interpreters):
    path = event["path"]
    if "exe" in launch:
        if re.search(r"^lib(?:python|pypy).*\.so", Path(path).name, re.IGNORECASE):
            launch["interpreterLibrary"] = path
        return
    launch.update(exe=path, key=event["key"], kind="unclassified")
    frozen = known.get(tuple(event["key"]))
    if frozen:
        launch.update(kind=frozen["kind"], sha256=frozen["sha256"])
    if PYTHON.fullmatch(Path(path).name) or launch.get("sha256") in interpreters:
        launch["kind"] = "python"


def attribute(meta, session, events, images):
    """The runner owns its direct child roots. Kernel fork records extend each scope."""
    need(meta["format"] == 1 and meta["clock"] == "CLOCK_MONOTONIC", "wrong collector")
    need(type(meta["lost"]) is int and meta["lost"] == 0 and meta["cpuEvents"] > 0, "lossy observation")
    worker = meta["runnerPid"]
    known = {tuple(entry["key"]): entry for entry in images}
    interpreters = {entry["sha256"] for entry in images if entry["kind"] == "python"}
    for row in images:
        need(row["kind"] in ("python", "native") and len(row["key"]) == 3, "bad image role or identity")
        need(re.fullmatch("[a-f0-9]{64}", row["sha256"]), "bad manifest digest")
        need(known[tuple(row["key"])]["sha256"] == row["sha256"], "inconsistent inode identities")
    roots = {step["name"]: step for step in session["steps"]}
    need(roots and len(roots) == len(session["steps"]), "missing or duplicate command")
    commands = {name: [] for name in roots}
    active = {worker: None}
    current = {}
    operator = []
    for event in events:
        pid, stamp = event["pid"], event["atNs"]
        need(meta["startNs"] <= stamp <= meta["finishNs"], "event outside collection window")
        if event["type"] == "fork":
            parent = event["parent"]
            need(parent in active and pid not in active, f"unknown ancestry for {pid} from {parent}")
            if parent == worker:
                possible = [
                    name
                    for name, step in roots.items()
                    if step["pid"] == pid and step["startNs"] <= stamp <= step["finishNs"]
                ]
                need(len(possible) == 1, f"unmatched direct child {pid}")
                active[pid] = possible[0]
            else:
                active[pid] = active[parent]
            continue
        need(pid in active, f"event outside task tree for {pid}")
        name = active[pid]
        if event["type"] == "exit":
            current.pop(pid, None)
            del active[pid]
        elif event["type"] == "exec":
            log = operator if name is None else commands[name]
            launch = {key: event[key] for key in ("pid", "atNs", "comm")}
            launch.update(rootPid=worker if name is None else roots[name]["pid"])
            log.append(launch)
            current[pid] = launch
        elif pid in current:
            image(current[pid], event, known, interpreters)
    need(not active, f"incomplete task exits {list(active)}")
    need(
        len(operator) == 1
        and operator[0].get("kind") == "python"
        and operator[0].get("sha256") in interpreters,
        "unexpected independent runner image",
    )
    pending = []
    for name, launches in commands.items():
        step = roots[name]
        need(launches and all("exe" in e for e in launches), f"missing executable mapping for {name}")
        root = launches[0]
        need(
            root["pid"] == step["pid"]
            and root["kind"] == "native"
            and root.get("sha256") == session["binarySha256"]
            and step["startNs"] <= root["atNs"] <= step["finishNs"],
            f"wrong command image for {name}",
        )
        if "live" in step:
            live = step["live"]
            seen = [e for e in launches if e["pid"] == live["pid"] and e["exe"] == live["path"]]
            need(len(seen) == 1, "missing or ambiguous live application")
            app = seen[0]
            need(app.get("sha256", live["sha256"]) == live["sha256"], "different live digest")
            app["liveSha256"] = live["sha256"]
            if app["kind"] == "unclassified":
                app["kind"] = "live"
        for index, launch in enumerate(launches):
            launch["eventId"] = f"{name}/{index}"
            if launch["kind"] in ("python", "unclassified") or "interpreterLibrary" in launch:
                pending.append(launch["eventId"])
    return {
        "observer": "inherited perf task metadata",
        "lost": 0,
        "commands": commands,
        "operator": operator,
        "needsReview": pending,
    }
