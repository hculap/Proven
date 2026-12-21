"""Private PID 1 controller for one enrolled Hello rehearsal only.

The operator owns the only live admission map. Disk records have no readback
path into that map. Standard handoff checks still run with all sockets closed.
"""

import contextlib
import os
import re
import select
import socket
import stat
import struct
import threading
import time
import uuid
from pathlib import Path

import roster as r

require, sha, encode, parse = r.require, r.sha, r.encode, r.parse
ROOT = Path("/work/actions")
SEEDS = ROOT / "seeds"
RECEIPTS = ROOT / "receipts"
CONTROL = ROOT / "control"
MODULE = Path("/work/module")
INPUT = Path("/operator/controls")
PROC = Path("/proc")
RESULT = Path("/result")
BAZEL = Path("/work/guest/home/.cache/bazel/_bazel_tester")
INSTALL = BAZEL / "install/1fa1a41c88a552221379e9a42f282033"
WRAPPER = INSTALL / "process-wrapper"
# Embedded process-wrapper in the Bazel ELF recorded in toolchain/pins.env.
WRAPPER_SHA = "d617093642d9b3647c5623e2f9cef6e6836eaf409b598be908b960297a346482"
JAVA = INSTALL / "embedded_tools/jdk/bin/java"
ORIGINAL = Path("/sdk/lib/upstream/rattle/build/rattle")
PRISTINE = "f33002fbf311d44a0c1d4df229dbcbed5bdb06e401a992fb12f615fdc35747e0"
COMPILER = Path("/operator/worker/rattle")
PROJECTION = "1bd89fae7f66ba9bbeed51c9d4d02cd785ed9648fa42427eade75acb5647c42f"
DIRECT = "9f07e1d82b1fdfce53d35194db7f548aaf8e9d2211cf3205237ae57de287d469"
ROSTER = "6be12f728fa529459d7e59f607baf52994521265b594dbad2dac104a441291a6"
BUILD = (
    b'genrule(name="driver", srcs=["observed"], outs=["compiler"], '
    b'cmd="cp $< $@", executable=True, visibility=["//visibility:public"])\n'
)
BOUND = 2 << 20
CACHE_LIMIT = 32 << 20
MAX_TRIAL = 4
SETTINGS = {
    "HOME": "/work/guest/home",
    "LANG": "C.UTF-8",
    "LC_ALL": "C.UTF-8",
    "PATH": "/sdk/bin:/usr/bin:/bin",
    "TZ": "UTC",
}


def profile(driver):
    require(re.fullmatch("[a-f0-9]{64}", driver))
    return {
        "format": r.FORMAT,
        "project": "hello",
        "releaseCredit": False,
        "driverSha256": driver,
        "rosterSha256": ROSTER,
        "compilerSha256": r.COMPILER,
        "pristineSha256": PRISTINE,
        "projectionSha256": PROJECTION,
        "graphSha256": r.GRAPH,
    }


def check_plan(plan, driver):
    require(
        plan["format"] == "proven.iteration.v1"
        and plan["signed"] is False
        and plan["releaseCredit"] is False
        and "rustPeer" not in plan
        and "rattleAction" not in plan
        and re.fullmatch("[a-f0-9]{64}", r.COMPILER)
        and r.COMPILER not in (PRISTINE, driver, "0" * 64)
        and re.fullmatch("[a-f0-9]{64}", ROSTER)
        and ROSTER not in (DIRECT, "0" * 64)
        and plan["inputs"]["worker"] == r.COMPILER
        and encode(plan["sealedSdk"])
        == encode({"format": "proven.sealed-sdk.v1", "releaseCredit": False})
        and plan["loopbackProbe"]["format"] == "proven.loopback-probe.v1"
        and plan["loopbackProbe"]["releaseCredit"] is False
        and {"run.py", "handoff_observer.py", "peer.py", "actions.py", "roster.py", "tickets.py"}
        <= plan["loopbackProbe"]["tools"].keys()
        and plan["inputs"]["experiment.txt"] == sha(b"ticket-02\n")
        and plan["inputs"]["observed"] == driver
        and plan["inputs"]["pilot.json"] == ROSTER
        and encode(plan["rattleTicket"]) == encode(profile(driver)),
        "wrong action profile",
    )


def valid_uuid(value):
    token = uuid.UUID(str(value))
    require(
        str(token) == str(value) and token.version == 4 and token.variant == uuid.RFC_4122,
        "invalid invocation UUID",
    )
    return str(token)


def pilot_command(phase, key):
    graph = phase.endswith("-graph")
    require(phase.removesuffix("-graph") in r.PHASES)
    folder = RESULT / phase
    common = [
        "/sdk/bin/bazel",
        "--nosystem_rc",
        "--nohome_rc",
        "aquery" if graph else "build",
        "--define",
        "checked=off",
        "--lockfile_mode=error",
        "--jobs=4",
        "--disk_cache=",
        "--spawn_strategy=sandboxed",
        "--@rattle//bazel:rattle=//trusted:driver",
        "--invocation_id=" + valid_uuid(key),
        f"--build_event_json_file={folder}/events.jsonl",
    ]
    if graph:
        return common + [
            "--include_commandline",
            "--include_param_files",
            "--output=jsonproto",
            f"--output_file={folder}/program.json",
            "deps(//app:hello)",
        ]
    return common + [
        "--noexecution_log_sort",
        f"--execution_log_json_file={folder}/spawns.json",
        "//app:hello",
    ]


def direct(path):
    info = path.lstat()
    require(not stat.S_ISLNK(info.st_mode) and path.resolve(strict=True) == path, "indirect file")
    return info


def owner(info):
    return (info.st_uid, info.st_gid) == (os.getuid(), os.getgid())


def stamp(info, pin=""):
    return {
        "device": info.st_dev,
        "inode": info.st_ino,
        "uid": info.st_uid,
        "gid": info.st_gid,
        "mode": info.st_mode,
        "size": info.st_size,
        "links": info.st_nlink,
        "mtimeNs": info.st_mtime_ns,
        "ctimeNs": info.st_ctime_ns,
        "sha256": pin,
    }


def directory(path, private=False):
    m = direct(path)
    require(
        owner(m) and stat.S_ISDIR(m.st_mode) and (not private or stat.S_IMODE(m.st_mode) == 0o700),
        "foreign directory",
    )
    return stamp(m)


def create(path):
    path.mkdir(mode=0o700)
    directory(path, True)


def read(path, maximum=64 << 20, owned=True):
    info = direct(path)
    require(
        stat.S_ISREG(info.st_mode)
        and info.st_nlink == 1
        and info.st_size <= maximum
        and (not owned or owner(info)),
        "invalid file, size, links or owner",
    )
    with path.open("rb") as stream:
        require(stamp(info) == stamp(os.fstat(stream.fileno())))
        data = stream.read(maximum + 1)
        require(
            len(data) == info.st_size
            and stamp(info) == stamp(os.fstat(stream.fileno())) == stamp(direct(path))
        )
    return data


def write(path, data, mode=0o400):
    with path.open("xb") as stream:
        stream.write(data)
        os.fchmod(stream.fileno(), mode)
    require(read(path, len(data)) == data, "failed persistence")


def record(path, obj):
    data = encode(obj) + b"\n"
    write(path, data)
    return sha(data)


def collect(root, limit=800, max_size=CACHE_LIMIT, cache=False, *, internal=False):
    seen = {}
    if internal:
        import runfiles
        require(root == runfiles.APP and not cache, "invalid internal tree")

    def walk(folder, depth):
        directory(folder)
        require(depth <= 16)
        for path in folder.iterdir():
            if internal and not depth and path.name in runfiles.ROOTS:
                continue
            mode = path.lstat().st_mode
            require(len(seen) < limit and not stat.S_ISLNK(mode), "unexpected tree size or symlink")
            if stat.S_ISDIR(mode):
                require(not cache or path == root / "records", "unknown cache directory")
                walk(path, depth + 1)
            else:
                data = read(path, max_size)
                seen[str(path.relative_to(root))] = [sha(data), len(data)]

    walk(root, 0)
    return seen


def cache_members(scope):
    role = scope["role"]
    if not role:
        return {}, {}
    require(role in r.ROLES and scope["primary"] == r.APP + role)
    prefix = scope["primary"] + ".cache/"
    files = {}
    excluded = {}
    for path, entry in scope["outputs"].items():
        if not path.startswith(prefix):
            continue
        rel = path[len(prefix) :]
        if rel == "judged":
            require(role == "hello.verdict")
            excluded[rel] = entry
        else:
            require(
                re.fullmatch(
                    r"(?:records/)?(?:Program|(?:Rattle|Quoted)-[a-zA-Z0-9.'_-]+)(?:\.decls)?\.oantt",
                    rel,
                )
                and ".." not in rel
                and (not rel.startswith("records/") or rel.endswith(".decls.oantt")),
                "unsupported declaration member",
            )
            files[rel] = entry
        require(0 < entry[1] <= CACHE_LIMIT and len(files) + len(excluded) <= 512)
    require(files and sum(e[1] for e in (*files.values(), *excluded.values())) <= 64 << 20)
    return files, excluded


def stage(base, phase, build, receipt, scope, app):
    require(
        phase in ("cold", "changed")
        and scope["exit"] == 0
        and scope["role"] in r.ROLES
        and re.fullmatch("[0-9a-f]{64}", receipt)
    )
    role = scope["role"]
    files, excluded = cache_members(scope)
    src = app / (role + ".cache")
    dst = base / (role + ".cache")
    require(collect(src, cache=True) == files | excluded, "cache changed after action")
    create(dst)
    if any(n.startswith("records/") for n in files):
        create(dst / "records")
    for name, value in files.items():
        data = read(src / name, CACHE_LIMIT)
        require([sha(data), len(data)] == value)
        write(dst / name, data)
    require(
        collect(src, cache=True) == files | excluded and collect(dst, cache=True) == files,
        "incomplete transfer or excluded file",
    )
    return {
        "phase": phase,
        "build": valid_uuid(build),
        "receiptSha256": receipt,
        "role": role,
        "root": directory(dst, True),
        "records": directory(dst / "records", True) if (dst / "records").exists() else None,
        "files": {name: stamp(direct(dst / name), value[0]) for name, value in files.items()},
        "excluded": excluded,
    }


def snapshot(base, seed):
    require(seed["role"] in r.ROLES)
    directory(base, True)
    dir_ = base / (seed["role"] + ".cache")
    require(directory(dir_, True) == seed["root"], "seed root changed")
    if seed["records"] is not None:
        require(directory(dir_ / "records", True) == seed["records"], "records directory changed")
    f = collect(dir_, cache=True)
    require(set(f) == set(seed["files"]))
    for name, (pin, n) in f.items():
        meta = direct(dir_ / name)
        require(
            stat.S_IMODE(meta.st_mode) == 0o400
            and stamp(meta, pin) == seed["files"][name]
            and n == meta.st_size,
            "changed seed member",
        )


def check_events(data, phase, build, jvm):
    rows = [parse(line) for line in data.splitlines()]
    [start] = [row["started"] for row in rows if "started" in row]
    [finished] = [row["finished"] for row in rows if "finished" in row]
    command = "aquery" if phase.endswith("-graph") else "build"
    bad = phase == "broken"
    require(
        start["uuid"] == build
        and start["serverPid"] == str(jvm)
        and start["command"] == command
        and start["buildToolVersion"] == "9.3.1"
        and start["workingDirectory"] == start["workspaceDirectory"] == str(MODULE)
        and finished["exitCode"]
        == ({"name": "BUILD_FAILURE", "code": 1} if bad else {"name": "SUCCESS"})
        and sum(row.get("lastMessage") is True for row in rows) == 1
        and rows[-1]["lastMessage"] is True,
        "unrelated build events",
    )
    if command == "build":
        [complete] = [row for row in rows if "completed" in row]
        require(
            complete["id"]["targetCompleted"]["label"] == "//app:hello"
            and complete["completed"].get("success", False) is (not bad),
            "wrong target result",
        )


def check_command(data, phase, build):
    row = parse(data)
    require(
        row["argv"] == pilot_command(phase, build)
        and row["cwd"] == str(MODULE)
        and row["environment"] == SETTINGS
        and type(row["exit"]) is int
        and row["exit"] == int(phase == "broken")
        and 0 < row["startNs"] < row["stopNs"]
        and row["elapsedNs"] == row["stopNs"] - row["startNs"],
        "unapproved Bazel command",
    )


def take(stream, n):
    data = bytearray()
    while len(data) < n:
        part = stream.recv(n - len(data))
        require(part, "incomplete input")
        data.extend(part)
    return bytes(data)


def receive(channel):
    n = int.from_bytes(take(channel, 4), "big")
    require(0 < n <= BOUND, "invalid frame length")
    data = take(channel, n)
    frame = parse(data)
    require(encode(frame) == data, "noncanonical frame")
    return frame


def send(channel, value):
    raw = encode(value)
    require(0 < len(raw) <= BOUND, "oversized frame")
    channel.sendall(len(raw).to_bytes(4, "big") + raw)


def scopes(table, phase):
    rows = [r.scope(row) for row in r.expand(table, phase) if row["action"]]
    return r.unique([(row["argvSha256"], row) for row in rows])


def validate_done(permit, done, trace=None):
    from tickets import route

    expected = route(permit["phase"], permit["scope"]["role"])
    require((expected is None) == (trace is None), "missing or unexpected live ticket")
    scope = permit["scope"]
    process = done["process"]
    require(
        set(process)
        == {
            "pid",
            "start",
            "startNs",
            "stopNs",
            "elapsedNs",
            "compiler",
            "compilerSha256",
            "observedImage",
        }
        and type(process["observedImage"]) is bool
        and type(process["pid"]) is int
        and process["pid"] > 1
        and process["pid"] != permit["hello"]["pid"]
        and type(process["start"]) is int
        and (
            process["start"] >= permit["hello"]["start"]
            if trace is None
            else (
                process["start"] <= permit["hello"]["start"]
                and encode(process) == encode(trace["result"]["process"])
                and trace["result"]["exit"] == scope["exit"]
                and trace["request"]["permitSha256"] == sha(encode(permit))
            )
        )
        and 0 < process["startNs"] <= process["stopNs"]
        and process["elapsedNs"] > 0
        and process["compiler"] == str(COMPILER)
        and process["compilerSha256"] == r.COMPILER,
        "invalid compiler process observation",
    )
    files, excluded = cache_members(scope)
    expected = {
        "format": r.FORMAT,
        "releaseCredit": False,
        "nonce": permit["hello"]["nonce"],
        "phase": permit["phase"],
        "build": permit["build"],
        "scopeSha256": sha(encode(scope)),
        "permitSha256": sha(encode(permit)),
        "process": process,
        "ticketSha256": sha(encode(trace)) if trace is not None else None,
        "exit": scope["exit"],
        "inputsSha256": sha(encode(scope["inputs"])),
        "outputsSha256": sha(encode(scope["outputs"])),
        "transferable": files,
        "excluded": excluded,
    }
    require(encode(done) == encode(expected), "different compiler result")


def live_build(peer, phase, build, task):
    # The single-threaded Python engineering peer must be waiting for this
    # exact client. The daemon is a distinct, already admitted PID 1 child.
    path = PROC / str(peer.pid) / "task" / str(peer.pid) / "children"
    [child] = path.read_text().split()
    require(re.fullmatch("[1-9][0-9]*", child))
    pid = int(child)
    row = task(pid)
    proc = PROC / child
    args = pilot_command(phase, build)
    require(
        row["parent"] == peer.pid
        and row["ids"] == [pid]
        and all(row[k] == peer.peer[k] for k in ("network", "mount", "pidNamespace"))
        and os.readlink(proc / "exe") == args[0]
        and os.path.samefile(proc / "exe", args[0])
        and os.readlink(proc / "cwd") == str(MODULE)
        and (proc / "cmdline").read_bytes() == ("\0".join(args) + "\0").encode()
        and row == task(pid)
        and path.read_text().split() == [child],
        "different active Bazel client",
    )
    return row


def authenticate(peer, channel, hello, base, pin, driver, phase, build):
    """Check active tasks without treating the running Bazel client as idle."""
    import handoff_observer as h
    from guard import custody

    pid, uid, gid = struct.unpack(
        "=iII", channel.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12)
    )
    require(
        (uid, gid) == (peer.uid, peer.gid) == (os.getuid(), os.getgid())
        and os.getpid() == 1
        and os.getppid() == 0
        and pid > 1
        and not peer.native
        and peer.server is not None
        and peer.status is None
        and not peer.complete
        and not select.select([peer.javafd, peer.peerfd], [], [], 0)[0],
        "unauthenticated action",
    )

    def task(n):
        return h.h.task(n, uid, gid, control=False)

    client = live_build(peer, phase, build, task)
    here = PROC / str(pid)
    child = task(pid)
    wrapper_pid = child["parent"]
    wrapper = task(wrapper_pid)
    jvm = task(wrapper["parent"])
    server = peer.server
    for item in (child, wrapper):
        require(
            item["network"] == jvm["network"]
            and item["mount"] == jvm["mount"]
            and item["pidNamespace"] == jvm["pidNamespace"]
            and len(item["ids"]) == 1
        )
        require(os.path.samefile(PROC / str(item["ids"][0]) / "ns/user", PROC / "1/ns/user"))
    require(
        jvm == server["task"]
        and wrapper["parent"] == server["pid"]
        and h.h.task(1, uid, gid) == peer.owner
        and h.h.task(peer.pid, uid, gid) == peer.peer
        and h.peer_cmd(peer.pid)
        and os.path.samefile(PROC / str(peer.pid) / "exe", h.h.PY)
        and custody(Path("/sdk")) == peer.custody
        and h.h.profile(Path("/"), pin) == peer.profile,
        "wrong operator, daemon or adapter ancestor",
    )
    require(
        h.domain(1) == []
        and h.domain(peer.pid) == [server["listener"]]
        and h.action_listener(server["pid"], task, jvm, server["listener"]),
        "unexpected service listener or owner",
    )
    for n, image, expected in [
        (pid, base / "execroot/_main" / r.DRIVER, driver),
        (wrapper_pid, WRAPPER, WRAPPER_SHA),
        (server["pid"], JAVA, h.JDK),
    ]:
        exe = PROC / str(n) / "exe"
        require(
            os.readlink(exe) == str(image)
            and os.path.samefile(exe, image)
            and sha(read(image, 64 << 20)) == expected,
            "unapproved image",
        )
    cwd = os.readlink(here / "cwd")
    require(
        re.fullmatch(
            re.escape(str(base)) + r"/sandbox/processwrapper-sandbox/[1-9][0-9]*/execroot/_main",
            cwd,
        )
        and os.path.samefile(Path(cwd) / r.DRIVER, here / "exe"),
        "wrong action root",
    )
    cmd = (here / "cmdline").read_bytes()
    require(0 < len(cmd) <= 256 << 10 and cmd.endswith(b"\0"))
    words = cmd[:-1].decode("utf8").split("\0")
    require(words[0] in (r.DRIVER, str(Path(cwd) / r.DRIVER)))
    words[0] = r.DRIVER
    key = sha(encode(words))
    nonce = hello["nonce"]
    require(
        re.fullmatch("[a-f0-9]{64}", nonce)
        and encode(hello)
        == encode(
            {
                "format": r.FORMAT,
                "nonce": nonce,
                "pid": pid,
                "start": child["start"],
                "cwd": cwd,
                "argvSha256": key,
                "planSha256": pin,
                "driverSha256": driver,
                "rosterSha256": ROSTER,
            }
        )
        and child == task(pid)
        and wrapper == task(wrapper_pid)
        and jvm == task(server["pid"]),
        "changed action identity or arguments",
    )
    return {
        "driver": child,
        "wrapper": wrapper,
        "client": client,
        "server": server,
        "argvSha256": key,
        "cwd": cwd,
    }


def decision(phase, build, hello, scope, history):
    role = scope["role"]
    seed = None
    if role and phase in r.ORIGIN:
        prev = r.ORIGIN[phase]
        result = history[prev]
        require(
            result["phase"] == prev
            and result["exit"] == 0
            and result["build"] != build
            and role in r.ROLES
        )
        seed = result["seeds"][role]
        require(
            (seed["phase"], seed["build"], seed["role"], seed["receiptSha256"])
            == (prev, result["build"], role, result["receiptSha256"]),
            "stale or failed cache history",
        )
        snapshot(SEEDS / seed["build"], seed)
    return {
        "hello": hello,
        "phase": phase,
        "build": build,
        "graphSha256": r.GRAPH,
        "scope": scope,
        "seed": seed,
    }


class Study:
    """One local session. An interrupted or failed trial poisons this instance."""

    def __init__(self, peer, pin):
        require(os.getpid() == 1 and os.getppid() == 0 and not peer.native and peer.pin == pin)
        peer.verify_identity()
        self.pin = pin
        self.peer = peer
        plan = read(INPUT / "plan.json", owned=False)
        require(sha(plan) == pin and os.statvfs(INPUT).f_flag & os.ST_RDONLY)
        data = read(INPUT / "observed", 32 << 20, False)
        self.driver, self.size = sha(data), len(data)
        check_plan(parse(plan), self.driver)
        raw = read(INPUT / "pilot.json", 8 << 20, False)
        require(sha(raw) == ROSTER)
        self.table = parse(raw)
        require(
            self.table["format"] == r.FORMAT
            and self.table["graph"] == r.GRAPH
            and self.table["compiler"] == r.COMPILER
        )
        self.history = {}
        self.opened = None
        self.used = set()
        self.nonces = set()
        self.poisoned = False
        self.base = None
        self.journal = None
        self.finished = False
        create(ROOT)
        create(SEEDS)
        create(RECEIPTS)
        create(MODULE / "trusted")
        write(MODULE / "trusted/observed", data, 0o500)
        write(MODULE / "trusted/BUILD.bazel", BUILD)
        self.source("cold")
        from tickets import Fleet

        self.fleet = Fleet(self)

    def source(self, phase):
        require(
            sha(read(MODULE / "trusted/observed")) == self.driver
            and read(MODULE / "trusted/BUILD.bazel") == BUILD
            and set((MODULE / "trusted").iterdir())
            == {MODULE / "trusted/observed", MODULE / "trusted/BUILD.bazel"}
            and not any(Path("/work/cache").iterdir())
            and {k: v[0] for k, v in collect(MODULE / "app").items()}
            == self.table["views"][phase]["app"],
            "unexpected driver, cache or generated sources",
        )

    def idle(self):
        server = self.peer.server
        require(server is not None)
        self.peer.check(
            server_pid=server["pid"],
            address=server["listener"]["address"],
            java_sha256=server["javaSha256"],
        )
        [meta] = BAZEL.glob("*/server/server.pid.txt")
        base = meta.parents[1]
        directory(base)
        require(
            re.fullmatch("[0-9a-f]{32}", base.name)
            and (self.base is None or base == self.base)
            and read(meta, 96).decode().removesuffix("\n") == str(server["pid"])
            and read(meta.with_name("command_port"), 96).decode().removesuffix("\n")
            == server["listener"]["address"],
            "wrong output base",
        )
        self.base = base

    def recheck(self):
        require(
            {p.name for p in RECEIPTS.iterdir()} == set(self.history),
            "unknown receipt directory",
        )
        expected = {result["build"] for result in self.history.values() if result["seeds"]}
        require({p.name for p in SEEDS.iterdir()} == expected, "unknown seed directory")
        last = None
        for phase, result in self.history.items():
            folder = RECEIPTS / phase
            current = read(folder / "accepted.json")
            require(sha(current) == result["receiptSha256"], "changed prior receipt")
            proof = parse(current)
            require(
                proof["previousSha256"] == last
                and proof["phase"] == phase
                and proof["build"] == result["build"],
                "prior trial changed",
            )
            last = result["receiptSha256"]
            names = {"accepted.json"}
            for key, expected_pin in proof["actions"].items():
                name = key + ".json"
                names.add(name)
                require(sha(read(folder / name)) == expected_pin, "changed action receipt")
            if result["seeds"]:
                base = SEEDS / result["build"]
                require({p.name for p in base.iterdir()} == {role + ".cache" for role in r.ROLES})
                for seed in result["seeds"].values():
                    snapshot(base, seed)
                names.add("seeds.json")
                require(
                    read(folder / "seeds.json") == encode(result["seeds"]) + b"\n",
                    "prior stamps changed",
                )
            require({p.name for p in folder.iterdir()} == names, "unexpected receipt file")
        require(last == self.journal, "disconnected history")

    def open(self, phase, build_uuid):
        require(
            not self.finished
            and not self.poisoned
            and self.opened is None
            and len(self.history) < len(r.PHASES)
            and phase == r.PHASES[len(self.history)],
            "wrong action schedule",
        )
        self.poisoned = True
        self.recheck()
        self.idle()
        self.source(phase)
        base = RESULT / (phase + "-graph")
        graph = read(base / "program.json", 8 << 20)
        require(sha(graph) == r.GRAPH, "unapproved aquery graph")
        command = read(base / "command.json")
        [arg] = [x for x in parse(command)["argv"] if x.startswith("--invocation_id=")]
        graph_id = valid_uuid(arg.split("=", 1)[1])
        build = valid_uuid(build_uuid)
        require(
            build != graph_id and build not in self.used and graph_id not in self.used,
            "replayed invocation",
        )
        check_command(command, phase + "-graph", graph_id)
        check_events(
            read(base / "events.jsonl"), phase + "-graph", graph_id, self.peer.server["pid"]
        )
        self.used.update((build, graph_id))
        app = self.base / "execroot/_main" / r.BIN / "app"
        require(
            not os.path.lexists(RESULT / phase)
            and (not os.path.lexists(app) or (directory(app) and not list(app.iterdir()))),
            "pre-existing product or logs",
        )
        self.opened = Trial(self, phase, build, graph_id, app)
        return self.opened

    def complete(self):
        require(
            not self.finished
            and self.opened is None
            and not self.poisoned
            and tuple(self.history) == r.PHASES
            and len(self.used) == 2 * len(r.PHASES)
            and not os.path.lexists(CONTROL),
            "incomplete rehearsal",
        )
        self.idle()
        self.recheck()
        self.finished = True
        return record(
            RECEIPTS / "study.json",
            {
                "format": r.FORMAT,
                "releaseCredit": False,
                "planSha256": self.pin,
                "rosterSha256": ROSTER,
                "driverSha256": self.driver,
                "history": self.history,
                "sessions": self.fleet.complete(),
                "last": self.journal,
            },
        )


class Trial:
    def __init__(self, study, phase, build, graph, app):
        self.study = study
        self.graph = graph
        self.phase = phase
        self.build = build
        self.app = app
        self.scopes = scopes(study.table, phase)
        self.folder = RECEIPTS / phase
        create(self.folder)
        self.started = False
        self.stopped = False
        self.stop = threading.Event()
        self.lock = threading.Lock()
        self.active = set()
        self.clients = []
        self.remaining = set(self.scopes)
        self.observed = {}
        self.errors = []
        self.listener = None

    def __enter__(self):
        require(not self.started and self.study.opened is self)
        self.started = True
        self.study.fleet.begin(self.phase)
        self.listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.listener.bind(str(CONTROL))
        CONTROL.chmod(0o600)
        self.link = stamp(CONTROL.lstat())
        self.listener.listen(MAX_TRIAL)
        self.listener.settimeout(0.1)
        self.server = threading.Thread(target=self.accept)
        self.server.start()
        return self

    def failed(self, ex):
        with self.lock:
            self.errors.append(ex)
            self.stop.set()
            # Refuse later connections immediately. A stopped accept loop
            # cannot acknowledge actions still queued by the cold build.
            with contextlib.suppress(OSError):
                self.listener.shutdown(socket.SHUT_RDWR)
            for sock in tuple(self.active):
                with contextlib.suppress(OSError):
                    sock.shutdown(socket.SHUT_RDWR)

    def accept(self):
        try:
            while not self.stop.is_set():
                try:
                    sock, _ = self.listener.accept()
                except TimeoutError:
                    continue
                try:
                    with self.lock:
                        require(
                            len(self.active) < MAX_TRIAL
                            and len(self.clients) < len(self.scopes)
                            and not self.stop.is_set(),
                            "unexpected action client",
                        )
                        self.active.add(sock)
                    child = threading.Thread(target=self.serve, args=(sock,))
                    self.clients.append(child)
                    child.start()
                except BaseException:
                    sock.close()
                    raise
        except BaseException as ex:  # noqa: BLE001 - poison the trial on any thread exit
            self.failed(ex)

    def identity(self, channel, hello):
        s = self.study
        require(self.link == stamp(CONTROL.lstat()))
        return authenticate(s.peer, channel, hello, s.base, s.pin, s.driver, self.phase, self.build)

    def serve(self, channel):
        try:
            channel.settimeout(120)
            hello = receive(channel)
            start = time.monotonic_ns()
            identity = self.identity(channel, hello)
            key = identity["argvSha256"]
            with self.lock:
                require(
                    key in self.remaining and hello["nonce"] not in self.study.nonces,
                    "duplicate action",
                )
                self.remaining.remove(key)
                self.study.nonces.add(hello["nonce"])
            permit = decision(self.phase, self.build, hello, self.scopes[key], self.study.history)
            send(channel, permit)
            channel.settimeout(5700 if self.phase == "cold" else 360)

            def check_identity():
                require(self.identity(channel, hello) == identity, "driver changed during ticket")

            trace = self.study.fleet.exchange(permit, channel, check_identity)
            done = receive(channel)
            validate_done(permit, done, trace)
            require(self.identity(channel, hello) == identity, "client changed before receipt")
            if permit["seed"]:
                snapshot(SEEDS / permit["seed"]["build"], permit["seed"])
            proof = {
                "hello": hello,
                "identity": identity,
                "startNs": start,
                "endNs": time.monotonic_ns(),
                "seed": permit["seed"],
                "receipt": done,
                "ticket": trace,
            }
            pin = record(self.folder / (key + ".json"), proof)
            with self.lock:
                require(key not in self.observed and not self.errors)
                self.observed[key] = pin
            send(channel, {"nonce": hello["nonce"], "received": sha(encode(done))})
            channel.shutdown(socket.SHUT_WR)
        except BaseException as ex:  # noqa: BLE001 - poison the trial on any thread exit
            self.failed(ex)
        finally:
            with self.lock:
                self.active.discard(channel)
            channel.close()

    def __exit__(self, kind, value, trace):
        self.stop.set()
        if kind is not None:
            self.failed(value)
        self.server.join(timeout=3)
        self.listener.close()
        for child in self.clients:
            child.join(timeout=3)
        require(
            not self.server.is_alive()
            and not any(x.is_alive() for x in self.clients)
            and not self.active,
            "undrained action handoff",
        )
        require(stamp(CONTROL.lstat()) == self.link)
        CONTROL.unlink()
        self.stopped = True
        if self.errors:
            raise ValueError("action handoff failed") from self.errors[0]
        require(
            not self.remaining and self.observed.keys() == self.scopes.keys(),
            "omitted direct action",
        )
        self.study.fleet.end(self.phase)

    def finish(self, code):
        s = self.study
        phase = self.phase
        require(
            s.opened is self
            and self.started
            and self.stopped
            and not self.errors
            and s.poisoned
            and not self.remaining
            and self.observed.keys() == self.scopes.keys()
            and type(code) is int
            and code == int(phase == "broken"),
            "incomplete action trial",
        )
        s.idle()
        s.source(phase)
        folder = RESULT / phase
        command = read(folder / "command.json")
        events = read(folder / "events.jsonl")
        spawns = read(folder / "spawns.json", 128 << 20)
        check_command(command, phase, self.build)
        check_events(events, phase, self.build, s.peer.server["pid"])
        r.match(s.table, phase, spawns, s.driver, s.size)
        require(sha(read(RESULT / (phase + "-graph") / "program.json", 8 << 20)) == r.GRAPH)
        for key, pin in self.observed.items():
            require(sha(read(self.folder / (key + ".json"))) == pin, "receipt changed")
        import runfiles
        current, auxiliary = {}, {}
        if os.path.lexists(self.app):
            current, auxiliary = runfiles.check(self.app, read, bool(code), collect)
        expected = {
            k.removeprefix(r.APP): v
            for row in r.expand(s.table, phase)
            for k, v in row["outputs"].items()
            if k.startswith(r.APP)
        }
        if code:
            text = read(folder / "stderr")
            require(
                b"this hole needs " in text
                and b"Lib.antt" in text
                and all(expected.get(k) == v for k, v in current.items())
                and not any(
                    k in current
                    for k in ("hello", "hello.verdict", "hello.tests.theorem", "hello.theorem")
                ),
                "missing failed proof attribution or stale product",
            )
        else:
            require(
                current == expected and current["hello"] == current["hello.verdict"],
                "changed or missing product",
            )
        evidence = {
            "format": r.FORMAT,
            "releaseCredit": False,
            "phase": phase,
            "build": self.build,
            "graph": self.graph,
            "exit": code,
            "planSha256": s.pin,
            "rosterSha256": ROSTER,
            "driverSha256": s.driver,
            "graphSha256": r.GRAPH,
            "eventsSha256": sha(events),
            "spawnsSha256": sha(spawns),
            "commandSha256": sha(command),
            "actions": self.observed,
            "products": current,
            "runfiles": auxiliary,
            "previousSha256": s.journal,
        }
        receipt = record(self.folder / "accepted.json", evidence)
        seeds = {}
        if phase in ("cold", "changed"):
            base = SEEDS / self.build
            create(base)
            for scope in self.scopes.values():
                if scope["role"]:
                    seeds[scope["role"]] = stage(base, phase, self.build, receipt, scope, self.app)
            require(set(seeds) == set(r.ROLES))
            record(self.folder / "seeds.json", seeds)
        result = {
            "phase": phase,
            "build": self.build,
            "exit": code,
            "receiptSha256": receipt,
            "seeds": seeds,
        }
        s.history[phase] = result
        s.opened = None
        s.journal = receipt
        s.recheck()
        s.poisoned = False
        return receipt
