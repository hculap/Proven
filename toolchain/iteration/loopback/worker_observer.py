"""Unsigned Program study. Only the installed CLI issues work.

The idle census runs as the existing dropped observer. None of the records
or measured images here authorize use of a worker or cached application.
"""

import hashlib
import json
import os
import re
import select
import stat
import time
import uuid
from pathlib import Path

MARKER = b"commission-program-01\n"
FORMAT = "proven.worker-program.v1"
SDK = Path("/sdk")
ENGINE = "/sdk/lib/worker/engine"
CLIENT = "c5ab771a1c61393e8863e073ed43a2fd4f80b252519f911fd3db9b9ff4845fee"
WORKER = "c98f560f8c7029dd5d1f641c8505fe7cba04a125c14ee5702c1d6dfc38f44af8"
COMPONENTS = "80398f388e5a01335ac240a9ca26f133111e198bdd4585fa9083f6e43ef42bf1"
WORK = Path("/work")
ACTIONS = WORK / "actions"
LANES = ACTIONS / "lanes"
CACHE = SDK / "lib/worker-cache"
PROC = Path("/proc")
EXEC = WORK / "guest/home/.cache/bazel/_bazel_tester/ec754d40a506e7809bd8b5ea8888a4f2/execroot/_main"
PREFIX = "bazel-out/k8-fastbuild/bin/external/rattle+/"
DRIVER = PREFIX + "rattle"
ROLES = {"hello.theorem", "hello.tests.theorem", "hello.verdict"}
TUNING = "glibc.malloc.top_pad=67108864:glibc.malloc.hugetlb=1:glibc.malloc.tcache_count=1000"
LIMIT = 64 << 10
NAMES = sorted(f"{PREFIX}library/{lib}/{lib}.{suffix}"
               for lib in ("access", "alloc", "core", "global", "heap", "os", "std")
               for suffix in ("contracts", "theorem"))
TOOLS = {"probes.py", "probe.py", "hostcost.py", "handoff_observer.py", "chain.py", "run.py",
         "rust_run.py", "rust_receipts.py", "subjects.py", "cases.py", "graph_wire.py", "worker_observer.py"}

# Non-tree worker products from the fresh native pilot (50935805149,
# roster 8d8282cf…); input hashes match the respective Hello views.
RUNTIME = "21de3f95ac52f3889a82599e25a18a9161a4aad7451d82294ee5a0fb05cffdc8"
PRODUCTS = {
    "baseline": "9cc98368073a88894f5bd9878c0ab28b1808356374ce9c1c450e97f643eaf691",
    "edited": "7f8a1867509978773517ffc09a5634fe02f37642ec061ebb8d43961246e98b57",
    "broken": "771759862a036ecf0bede432e0837abf8dad35f6961b5d670c086f79ab7c94aa",
    "repair": "9cc98368073a88894f5bd9878c0ab28b1808356374ce9c1c450e97f643eaf691",
}
# Independent pristine strict 50930550406, result/<view>/stdout.
ELF = {
    "baseline": "eee3c86b892abc5eb9a128e11921536610202af91dea35a95346891c7e07100f",
    "edited": "a22fa292ef1c9a8f2de98392c51d701c8cb064edb74a3fd7c6c41a1f9cfcc9bc",
    "broken": None,
    "repair": "eee3c86b892abc5eb9a128e11921536610202af91dea35a95346891c7e07100f",
}


def require(ok, why):
    if not ok:
        raise ValueError(why)


def encode(value, *, ordered=False):
    return json.dumps(value, separators=(",", ":"), ensure_ascii=False, allow_nan=False,
                      sort_keys=not ordered).encode()


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def pin(value):
    require(type(value) is str and re.fullmatch("[0-9a-f]{64}", value)
            and value not in ("0" * 64, digest(b"")), "invalid worker commitment")
    return value


def positive(value):
    require(type(value) is int and 0 < value < 1 << 64, "invalid identity or counter")
    return value


def settings(library, approved):
    require(library.keys() == {"format", "releaseCredit", "workerSha256", "compilerSha256", "engineSha256",
                               "librarySha256", "library", "cacheSha256", "cacheManifestSha256",
                               "upstreamProjectionSha256", "coldReceiptSha256", "restoreReceiptSha256"}
            and library["format"] == "proven.worker-library.v1" and library["releaseCredit"] is False
            and library["workerSha256"] == COMPONENTS and library["compilerSha256"] == CLIENT
            and library["engineSha256"] == WORKER
            and digest(encode(library) + b"\n") == pin(approved)
            and digest(encode(library["library"])) == pin(library["librarySha256"]),
            "unrelated worker library")
    pins = {"componentsSha256": COMPONENTS, "engineSha256": WORKER, "clientSha256": CLIENT,
            "libraryLockSha256": approved, **{k: pin(library[k]) for k in (
                "cacheManifestSha256", "upstreamProjectionSha256", "coldReceiptSha256", "restoreReceiptSha256")}}
    unique = [*pins.values(), pin(library["librarySha256"]), pin(library["cacheSha256"])]
    require(len(set(unique)) == len(unique), "repeated or missing worker authority")
    return {"format": FORMAT, "signed": False, "releaseCredit": False, "immutableLibrary": True, **pins}


def profile(plan, marker, library, approved):
    expected = settings(library, approved)
    probe = plan["loopbackProbe"]
    require(marker == MARKER and plan["inputs"]["experiment.txt"] == digest(marker)
            and plan["inputs"].keys() == {"MODULE.bazel", "MODULE.bazel.lock", ".bazelversion", ".bazelrc",
                                         "edit.json", "experiment.txt"}
            and all(pin(v) for v in plan["inputs"].values())
            and plan.keys() == {"format", "signed", "releaseCredit", "sdkLockSha256", "cliSha256",
                                "revision", "controller", "session", "sealedSdk", "loopbackProbe",
                                "inputs", "rustPeer", "warmGraphProto", "workerProgram"}
            and plan["format"] == "proven.iteration.v1"
            and plan["signed"] is plan["releaseCredit"] is False
            and plan["controller"] == plan["revision"] and re.fullmatch("[0-9a-f]{40}", plan["revision"])
            and re.fullmatch(r"gh-[1-9][0-9]*-1", plan["session"])
            and pin(plan["sdkLockSha256"]) and pin(plan["cliSha256"])
            and encode(plan["workerProgram"]) == encode(expected)
            and encode(plan["rustPeer"]) == encode({"format": "proven.rust-peer.v1",
                                                    "project": "hello", "releaseCredit": False})
            and encode(plan["sealedSdk"]) == encode({"format": "proven.sealed-sdk.v1", "releaseCredit": False})
            and encode(plan["warmGraphProto"]) == encode({"format": "proven.warm-graph-proto.v1",
                                                          "releaseCredit": False})
            and probe.keys() == {"format", "releaseCredit", "tools"}
            and probe["format"] == "proven.loopback-probe.v1" and probe["releaseCredit"] is False
            and probe["tools"].keys() == TOOLS and all(pin(v) for v in probe["tools"].values()),
            "unregistered compiler Program plan")


def response(raw, nonce, previous, idle):
    require(0 < len(raw) <= LIMIT and str(uuid.UUID(nonce, version=4)) == nonce,
            "invalid idle challenge")
    row = json.loads(raw)
    require(encode(row, ordered=True) + b"\n" == raw and type(idle) is dict
            and idle.keys() <= ROLES
            and raw == encode([nonce, len(previous), previous[-1][1] if previous else None, idle],
                              ordered=True) + b"\n", "unrelated live idle roster or command tip")
    return row


def inspect_tip(stream, nonce, previous, idle):
    require(not select.select([stream], [], [], 0)[0], "unexpected pending lifetime bytes")
    stream.sendall(b"I" + nonce.encode("ascii"))
    data = bytearray()
    while len(data) < LIMIT and not data.endswith(b"\n"):
        block = stream.recv(min(4096, LIMIT - len(data)))
        require(block, "early peer EOF")
        data.extend(block)
    response(bytes(data), nonce, previous, idle)
    require(not select.select([stream], [], [], 0)[0], "trailing idle response")
    stream.sendall(b"A")
    require(stream.recv(2) == b"K" and not select.select([stream], [], [], 0)[0],
            "missing idle acknowledgement")
    return bytes(data)


def node(meta):
    def clock(ns):
        return list(divmod(ns, 1_000_000_000))

    return {"device": meta.st_dev, "inode": meta.st_ino, "uid": meta.st_uid, "gid": meta.st_gid,
            "mode": meta.st_mode, "links": meta.st_nlink, "bytes": meta.st_size,
            "modified": clock(meta.st_mtime_ns), "changed": clock(meta.st_ctime_ns)}


def location(member, sha):
    require(member in NAMES and pin(sha), "foreign immutable library member")
    return EXEC / member, CACHE / "cas" / sha[:2] / sha


def fdinfo(base, number):
    data = (base / "fdinfo" / str(number)).read_text()
    require(len(data) <= LIMIT, "oversize descriptor record")
    return {k: v.strip() for k, v in (row.split(":", 1) for row in data.splitlines())}


def pipe(base, number, inode, write, owner):
    name = base / "fd" / str(number)
    flags = int(fdinfo(base, number)["flags"], 8)
    meta = name.stat()
    require(os.readlink(name) == f"pipe:[{positive(inode)}]" and stat.S_ISFIFO(meta.st_mode)
            and meta.st_ino == inode and (flags & os.O_ACCMODE) == int(write)
            and bool(flags & os.O_CLOEXEC) == bool(flags & os.O_NONBLOCK) == owner,
            "worker pipe ownership or access changed")


def claim(identity, used, pipes, peer, role):
    keys = ("pid start thread session pipes ownerFds ownerPid pidFd procFd idleFd device inode "
            "compilerSha256 argvSha256").split()
    require(list(identity) == keys and role in ROLES and identity["ownerPid"] == peer
            and identity["compilerSha256"] == WORKER and pin(identity["argvSha256"])
            and identity["thread"] != identity["pid"]
            and all(positive(identity[k]) > 1 and identity[k] != peer for k in ("thread", "pid"))
            and len(identity["pipes"]) == len(identity["ownerFds"]) == 3, "different worker identity")
    for fd in [*identity["ownerFds"], identity["pidFd"], identity["procFd"], identity["idleFd"]]:
        require(8 <= positive(fd) < 1 << 20 and fd not in used, "duplicate worker descriptor")
        used.add(fd)
    for inode in identity["pipes"]:
        require(positive(inode) not in pipes, "repeated worker pipe")
        pipes.add(inode)


def check_worker(peer, role, item, used, pipes, argv):
    import handoff as hand
    import rust_receipts as rr

    ident = item["identity"]
    claim(ident, used, pipes, peer.pid, role)
    owner = PROC / str(peer.pid)
    home = rr.private(LANES / role)
    pid, tid = ident["pid"], ident["thread"]
    process = PROC / str(pid)
    ids = {str(pid), str(tid)}
    info = fdinfo(owner, ident["pidFd"])
    require(info["Pid"] == info["NSpid"] == str(pid)
            and os.readlink(owner / "fd" / str(ident["pidFd"])) == "anon_inode:[pidfd]"
            and os.path.samefile(owner / "fd" / str(ident["procFd"]), process)
            and os.path.samefile(owner / "fd" / str(ident["idleFd"]), home)
            and not list(home.iterdir()) and os.getpgid(pid) == os.getsid(pid) == pid
            and set(os.listdir(process / "task")) == ids
            and os.readlink(process / "exe") == ENGINE and os.path.samefile(process / "exe", ENGINE)
            and (process / "cmdline").read_bytes() == "\x00".join([*argv, ""]).encode()
            and digest(encode(argv)) == ident["argvSha256"]
            and (process / "environ").read_bytes() == ("GLIBC_TUNABLES=" + TUNING + "\x00").encode(),
            "worker moved, retained files or changed executable")
    image = os.stat(ENGINE)
    require((image.st_dev, image.st_ino) == (ident["device"], ident["inode"]),
            "worker engine inode changed")
    for num, fd in enumerate(ident["ownerFds"]):
        pipe(owner, fd, ident["pipes"][num], num == 0, True)
    for number in ids:
        task = process / "task" / number
        fields, _ = hand.status(task, peer.uid, peer.gid)
        state = (task / "stat").read_text().rsplit(") ", 1)[1].split()
        require(state[0] in ("R", "S", "D") and state[1:4] == [str(peer.pid), str(pid), str(pid)]
                and (number != str(pid) or int(state[19]) == positive(ident["start"]))
                and fields["Pid"].strip() == fields["NSpid"].strip() == number
                and all(fields[k].strip() == str(pid) for k in ("Tgid", "NStgid", "NSpgid", "NSsid"))
                and fields["PPid"].strip() == str(peer.pid)
                and all(os.path.samefile(task / "ns" / n, owner / "ns" / n)
                        for n in ("net", "user", "mnt", "pid"))
                and not (task / "children").read_text().strip()
                and os.readlink(task / "cwd") == str(home) and os.path.samefile(task / "cwd", home)
                and set(os.listdir(task / "fd")) == {"0", "1", "2"}, "unsafe worker thread")
        for fd, inode in enumerate(ident["pipes"]):
            pipe(task, fd, inode, fd != 0, False)


def products(records):
    return {path: value for row in records.values() for path, value in row["products"].items()}


def application(h, log, actions, view):
    """Derive application facts from real spawns, without a pristine result shortcut."""
    cold = view == "baseline"
    pending = h.PROGRAM | h.LIBRARY if cold else h.PROGRAM.copy()
    if view == "broken":
        pending -= {h.APP, h.APP + ".verdict"}
    rows, times = {}, {}
    for item in h.spawns(log):
        [key] = pending.intersection(item["listedOutputs"])
        pending.remove(key)
        node = actions[key]
        fail = int(view == "broken" and node["mnemonic"] == "RattleTheorem")
        inputs, outputs = h.files(item["inputs"]), h.files(item["actualOutputs"])
        require(item["runner"] == "processwrapper-sandbox" and item["cacheHit"] is False
                and type(item["exitCode"]) is int and item["exitCode"] == fail
                and item["status"] == ("NON_ZERO_EXIT" if fail else "")
                and item["targetLabel"] == node["label"] and item["mnemonic"] == node["mnemonic"]
                and item["commandArgs"] == node["args"]
                and sorted(item["listedOutputs"]) == sorted(node["outputs"])
                and item["environmentVariables"] == [
                    {"name": e["key"], "value": e.get("value", "")} for e in node["env"]]
                and len(inputs) == len(item["inputs"]) and len(outputs) == len(item["actualOutputs"])
                and (key == h.APP or inputs[DRIVER] == CLIENT == inputs[node["args"][0]])
                and (key not in outputs) == bool(fail), "different worker application spawn")
        rows[key] = {"inputs": h.digest(inputs), "outputs": h.digest(outputs), "primary": outputs.get(key),
                     "consumed": {k: v for k, v in inputs.items() if k.startswith((h.APP, h.RUNTIME))},
                     "products": {k: outputs[k] for k, tree in node["outputs"].items()
                                  if not tree and not (k == key and fail)}}
        times[key] = h.window(item)
    current = {k: row for k, row in rows.items() if k in h.PROGRAM}
    runtime = {k: row for k, row in rows.items() if k in h.LIBRARY}
    require(not pending and h.digest(products(current)) == PRODUCTS[view]
            and (not cold or h.digest(products(runtime)) == RUNTIME)
            and products(current).get(h.APP) == products(current).get(h.APP + ".verdict") == ELF[view],
            "unexpected compiler products or ELF")
    return current, runtime, times


class Fleet:
    def __init__(self, peer, plan, library):
        self.peer, self.plan = peer, plan
        self.idle, self.argv, self.held = {}, {}, {}
        self.epoch = None
        self.products = library["library"]["proof-products.json"]
        self.roles, self.nonces = set(), set()
        self.owner = PROC / str(peer.pid)
        self.initial = None

    def snapshot(self):
        import rust_receipts as rr

        require(self.epoch is not None and self.peer.native and self.peer.worker_guard is self
                and self.plan["loopbackProbe"]["tools"] == self.peer.profile["tools"]
                and set(os.listdir(self.owner / "task")) == {str(self.peer.pid)}
                and set(os.listdir(rr.private(ACTIONS))) == {"lanes"}
                and set(os.listdir(rr.private(LANES))) == self.roles,
                "unexpected active broker or lane roots")
        for role in self.roles:
            require(role in ROLES and not os.listdir(rr.private(LANES / role)), "dirty worker home")
        expected = {}
        for member in NAMES:
            sha = self.products[member]
            entry = self.epoch["members"][member]
            require(entry["sha256"] == sha, "unexpected library release")
            for path, kind, key in zip(location(member, sha), ("producer", "installed"),
                                       ("workMount", "sdkMount"), strict=True):
                observed = node(path.lstat())
                require(path.resolve(strict=True) == path and path.is_file()
                        and encode(observed) == encode(entry[kind]), "wrong held library identity")
                expected[str(path)] = (observed, self.epoch[key])
        expected[str(ACTIONS)] = (node(ACTIONS.lstat()), self.epoch["workMount"])
        used, pipes = set(), set()
        for role, item in self.idle.items():
            ident = item["identity"]
            check_worker(self.peer, role, item, used, pipes, self.argv[role])
            require(role in self.held and not select.select([self.held[role]], [], [], 0)[0],
                    "worker unexpectedly exited")
        fds = {int(n) for n in os.listdir(self.owner / "fd")} - set(range(8))
        require(used <= fds and len(fds) == len(expected) + len(used), "unexpected peer descriptor count")
        handles = {}
        for fd in sorted(fds):
            path = self.owner / "fd" / str(fd)
            info = fdinfo(self.owner, fd)
            flags = int(info["flags"], 8)
            require(flags & os.O_CLOEXEC, "inheritable peer descriptor")
            if fd in used:
                continue
            target = os.readlink(path)
            stamp, mount = expected.pop(target)
            require((flags & os.O_ACCMODE) == os.O_RDONLY and not flags & os.O_PATH
                    and int(info["mnt_id"]) == mount and node(path.stat()) == stamp,
                    "different library or root descriptor")
            handles[target] = fd
        require(not expected and (self.initial is None or self.initial == handles),
                "fixed library descriptors changed")
        self.initial = handles
        return {"idle": self.idle, "fixed": handles, "descriptors": sorted(fds)}

    def census(self, server):
        import handoff as hand

        snapshot = self.snapshot()
        expected = [1, self.peer.pid, server, *(v["identity"]["pid"] for v in self.idle.values())]
        require(server is not None and len(set(expected)) == len(expected)
                and sorted(expected) == hand.roster(), "unaccounted process at worker boundary")
        return snapshot

    def changed(self, report):
        epoch = report["enrollment"]
        require(self.epoch is None or encode(epoch) == encode(self.epoch), "different live epoch")
        self.epoch = epoch
        for row in report["commands"].values():
            trace = row["trace"]
            if trace is None:
                continue
            role = trace["offer"]["role"]
            require(role in ROLES and trace["argv"] == [ENGINE, "--proven-session-v2", *row["request"]["argv"][1:]],
                    "unregistered worker vector")
            self.argv[role] = trace["argv"]
            self.roles.add(role)
        idle = report["idle"]
        for role, handle in list(self.held.items()):
            if role in idle and self.idle[role]["identity"] == idle[role]["identity"]:
                continue
            require(select.select([handle], [], [], 0)[0], "worker disappeared without retirement")
            os.close(self.held.pop(role))
        for role, item in idle.items():
            if role not in self.held:
                self.held[role] = os.pidfd_open(positive(item["identity"]["pid"]))
        self.idle = idle
        self.peer.worker_guard = self

    def sample(self, view, previous, rows):
        import handoff
        import probe as p
        import rust_receipts as rr
        from subjects import direct, read

        stream = self.peer.socket
        if rows and view != "terminal":
            require(rows[-1]["role"] == "program", "missing Program record")
            folder = rr.REQUESTS / rows[-1]["invocation"]
            log = direct(folder, "dispatch.json")
            require(0 < log.stat().st_size <= 16 << 20, "oversize Program journal")
            self.changed(read(log, rows[-1]["files"]["dispatch.json"]))
        before = time.monotonic_ns()
        nonce = str(uuid.uuid4())
        require(nonce not in self.nonces, "repeated idle nonce")
        self.nonces.add(nonce)
        stream.settimeout(handoff.WAIT)
        raw = inspect_tip(stream, nonce, previous, self.idle)
        after = time.monotonic_ns()
        root = p.RESULT if view == "terminal" else p.RESULT / view
        with (root / "worker-tip.raw").open("xb") as file:
            file.write(raw)
        self.peer.verify_identity()
        controls = self.snapshot() if rows else None
        if not rows:
            require(not os.path.lexists(ACTIONS) and not previous, "premature compiler authority")
            self.peer.check()
        p.record(root / "worker-tip.json", {"nonce": nonce, "count": len(previous), "replySha256": digest(raw),
                                          "sentNs": before, "receivedNs": after, "state": controls,
                                          "checkedNs": time.monotonic_ns(), "releaseCredit": False})

    def close(self):
        for fd in self.held.values():
            os.close(fd)
        self.held.clear()

    def drained(self):
        require(all(select.select([fd], [], [], 0)[0] for fd in self.held.values()),
                "worker survived native shutdown")
        self.close()

    def actions(self, view, graph, runtime, run, folder, generated):
        import chain
        import hostcost as h
        import probe as p
        from subjects import direct, read
        from probes import sha

        cold = view == "baseline"
        current, fresh, times = application(h, folder / "spawns.json", graph, view)
        root = h.root_of(p)
        require(root == EXEC and sha(root / DRIVER) == CLIENT, "different live worker client")
        if cold:
            runtime = fresh
        if view == "broken":
            chain.check_hole(read(p.RESULT / "baseline.inputs.json")["app"], generated)
            chain.refusal(folder, graph, generated, runtime, worker=True)
            selected = {**products(runtime), **products(current)}
        else:
            require(h.digest(generated) == h.registered("hello", view)[0]
                    and sha(direct(run, "bin/hello")) == ELF[view], "different generated application")
            joined = h.join(current, runtime, times, cold)
            selected = {k: pin for k, (_, pin) in joined.items()}
        require(all(sha(direct(root, path)) == value for path, value in selected.items())
                and not os.path.lexists(root / (h.APP + ".verdict.axioms")),
                "different physical proof products")
        return runtime


def experiment(peer, plan, plan_pin, server, marker):
    import rust_run as live
    from probes import sha
    from subjects import direct, read

    approved = plan["workerProgram"]["libraryLockSha256"]
    library = read(direct(SDK, "share/locks/worker-library.json"), approved)
    profile(plan, marker, library, approved)
    require(peer.native and peer.pin == plan_pin and peer.profile["tools"] == plan["loopbackProbe"]["tools"]
            and sha(direct(SDK, "share/locks/worker.json")) == COMPONENTS
            and sha(direct(SDK, "share/locks/worker-cache.json")) == library["cacheManifestSha256"]
            and sha(direct(SDK, "lib/worker/engine")) == WORKER
            and sha(direct(SDK, "lib/worker/upstream/rattle/build/rattle")) == CLIENT,
            "changed measured compiler payload")
    fleet = Fleet(peer, plan, library)
    try:
        live.experiment(peer, plan, plan_pin, server, worker=fleet)
    finally:
        fleet.close()
