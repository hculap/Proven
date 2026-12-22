"""Unsigned dev observation with an independently authenticated Rust build peer."""

import ctypes
import os
import signal
import socket
import subprocess
import time
from pathlib import Path

import cases
import handoff
import handoff_observer as observer
import probe as p
import rust_receipts as rr
import rust_run as strict
from probes import edit, parse, require, response, sha
from subjects import APP, BINARY, PROOF, direct, encode, files, read, token

PROFILE = {"format": "proven.reload.v1", "project": "hello", "releaseCredit": False}
ARGV = [str(BINARY), "dev", "--json"]
COMMAND = {"argv": ARGV, "cwd": str(APP), "environment": strict.ENV}
REQUEST = b"GET /hello HTTP/1.1\r\nHost: 127.0.0.1:8080\r\nConnection: close\r\n\r\n"
ORDER = ("STARTING", "RELOADED", "RELOAD_FAILED", "RELOADED")
now = time.monotonic_ns
wall = time.time_ns


def save(path, data):
    with path.open("xb") as stream:
        stream.write(data)


def exchange(app, pending):
    # Same atomic directory commit and charged out/ transfer as the LAT observer.
    fn = ctypes.CDLL(None, use_errno=True).renameat2
    fn.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
    fn.restype = ctypes.c_int
    args = (-100, os.fsencode(app), -100, os.fsencode(pending), 2)
    stamp = wall()
    started = now()
    result = fn(*args)
    finished = now()
    if result:
        raise OSError(ctypes.get_errno(), "atomic edit failed")
    return {"startNs": started, "atNs": finished, "utcNs": stamp}


def commit(view, prior, sources, control, reverse, original):
    require(files(APP, True) == sources[prior], "unexpected edit preimage")
    pending = p.GUEST / ("source-" + view)
    pending.mkdir(mode=0o700)
    for name in sorted(sources[prior]):
        dest = pending / name
        dest.parent.mkdir(parents=True, exist_ok=True)
        save(dest, direct(APP, name).read_bytes())
    if view == "edited":
        edit(pending, reverse)
    elif view == "broken":
        edit(pending, control["edit"])
        edit(pending, control["broken"])
    else:
        require(view == "repair", "unsupported view")
        edit(pending, {PROOF: {"before": sources["broken"][PROOF], "text": original}})
    require(files(pending) == sources[view] and not (pending / "out").exists(),
            "foreign edit or prepared output")
    out = APP / "out"
    require(out.resolve(strict=True) == out and out.is_dir(), "indirect run tree")
    mark = exchange(APP, pending)
    (pending / "out").rename(out)
    require(files(pending) == sources[prior], "old view drift")
    return mark


def task(pid, parent):
    value = handoff.task(pid, os.getuid(), os.getgid(), control=False)
    require(
        value["ids"] == [pid] and value["parent"] == parent
        and value["network"] == handoff.network(Path("/proc/1")),
        "foreign or ambiguous process",
    )
    return value


def service(reply, parent, *, project="hello"):
    require(project in ("hello", "admission"), "unknown service")
    pid = reply["data"]["servicePid"]
    require(type(pid) is int and pid > 1 and pid != parent, "invalid service pid")
    first = task(pid, parent)
    proc = Path("/proc", str(pid))
    exe = proc / "exe"
    expected = direct(APP, "out/" + token(reply["runId"]) + "/bin/" + project)
    listeners = observer.domain(1)
    require(len(listeners) == 1 and listeners[0]["address"] == "127.0.0.1:8080",
            "wrong application listener")
    listener = listeners[0]
    endpoint = f"socket:[{listener['inode']}]"
    require(
        os.path.samefile(exe, expected)
        and sha(exe) == sha(expected) == reply["sha256"]
        and endpoint in observer.descriptor_sockets(pid).values()
        and first == task(pid, parent),
        "unexpected service image, ownership or lifetime",
    )
    return {"pid": pid, "parent": parent, "start": first["start"],
            "exeSha256": reply["sha256"], "listener": listener}


def wire(folder, view):
    save(folder / "request", REQUEST)
    message = bytearray()
    deadline = now() + 10_000_000_000
    try:
        with socket.create_connection(("127.0.0.1", 8080), timeout=5) as conn:
            conn.sendall(REQUEST)
            while True:
                left = deadline - now()
                require(left > 0, "HTTP response timeout")
                conn.settimeout(left / 1e9)
                data = conn.recv(65536)
                if not data:
                    break
                message.extend(data)
                require(len(message) <= 8192, "large response")
    finally:
        save(folder / "response", message)
    body, _ = response(bytes(message))
    expected = "Hello, world!" if view == "edited" else "Hello, Proven!"
    require(body == {"message": expected}, "wrong or stale /hello response")


def frame(stream, process, deadline):
    buffer = bytearray()
    while now() < deadline:
        chunk = stream.readline((8 << 20) + 1)
        if chunk:
            buffer.extend(chunk)
            require(len(buffer) <= 8 << 20, "oversize dev event")
            if buffer.endswith(b"\n"):
                return bytes(buffer), now()
        else:
            require(process.poll() is None, "watcher stopped before its event")
            time.sleep(0.005)
    raise TimeoutError("no terminal dev event")


class Watch:
    def __init__(self, peer, plan, pin):
        self.peer = peer
        self.plan = plan
        self.pin = pin
        self.folder = p.RESULT / "watch"
        self.process = self.live = self.reply = None
        self.services = set()
        self.events = []

    def identity(self):
        process = self.process
        require(process.poll() is None, "lost watcher")
        proc = Path("/proc", str(process.pid))
        item = task(process.pid, 1)
        require(
            os.path.samefile(proc / "exe", BINARY)
            and sha(proc / "exe") == self.plan["cliSha256"]
            and (proc / "cmdline").read_bytes() == "\x00".join([*ARGV, ""]).encode()
            and os.path.samefile(proc / "fd/0", "/dev/null")
            and os.path.samefile(proc / "fd/1", self.folder / "stdout")
            and os.path.samefile(proc / "fd/2", self.folder / "stderr")
            and task(process.pid, 1) == item, "different dev process",
        )
        return item

    def boundary(self, peer, server_pid):
        require(
            peer is self.peer and peer.pin == self.pin and self.task == self.identity()
            and encode(self.plan["reload"]) == encode(PROFILE)
            and sha(p.INPUT / "plan.json") == self.pin, "unrelated development session",
        )
        expected = [1, peer.pid, server_pid, self.process.pid]
        if self.live is not None:
            current = service(self.reply, self.process.pid)
            require(self.live == current, "service changed between observation and audit")
            expected.append(current["pid"])
        require(len(set(expected)) == len(expected) and sorted(expected) == handoff.roster(),
                "unexpected guest process at reload boundary")
        return {"watcher": self.task}, self.live

    def start(self):
        self.folder.mkdir(mode=0o700)
        p.record(self.folder / "invocation.json", COMMAND)
        with (self.folder / "stdout").open("xb") as out, (self.folder / "stderr").open("xb") as err:
            self.wall_start = wall()
            self.begin = now()
            self.process = subprocess.Popen(
                ARGV, cwd=APP, stdin=subprocess.DEVNULL, env=strict.ENV,
                stdout=out, stderr=err, close_fds=True,
            )
        self.task = self.identity()
        p.record(self.folder / "launch.json", {
            "task": self.task, "startNs": self.begin, "wallStartNs": self.wall_start,
        })
        return {"atNs": self.begin, "startNs": self.begin, "utcNs": self.wall_start}

    def receive(self, source, view, generation, mark):
        folder = p.RESULT / view
        folder.mkdir(mode=0o700)
        p.record(folder / "commit.json", mark)
        deadline = mark["atNs"] + (5400 if generation == 1 else 1200) * 1_000_000_000
        if generation > 1:
            raw, _ = frame(source, self.process, deadline)
            self.events.append(raw)
            change = parse(raw)
            p.record(folder / "changing.json", change)
            cases.envelope(change, "dev", 0)
            cases.no_verdict(change)
            require(change["result"] == "RELOADING" and change["data"]["generation"] == generation,
                    "missing reload boundary")
            if self.live is not None:
                require(not Path("/proc", str(self.live["pid"])).exists(), "old service still live")
            require(not observer.domain(1), "stale service after the reload boundary")
        raw, received = frame(source, self.process, deadline)
        self.events.append(raw)
        save(folder / "stdout", raw)
        save(folder / "stderr", (self.folder / "stderr").read_bytes())
        reply = parse(raw)
        broken = view == "broken"
        cases.envelope(reply, "dev", 4 if broken else 0)
        require(
            self.task == self.identity() and reply["projectId"] == "hello"
            and reply["result"] == ORDER[generation-1]
            and reply["data"]["generation"] == generation, "misattributed dev event",
        )
        self.reply = reply
        before = after = None
        if broken:
            cases.no_verdict(reply)
            require(not observer.domain(1), "published service after broken proof")
        else:
            require(reply["port"] == 8080 and reply["address"] == "127.0.0.1:8080",
                    "unexpected dev address")
            before = service(reply, self.process.pid)
            require(before["pid"] not in self.services, "reused service")
            wire(folder, view)
            after = service(reply, self.process.pid)
            require(before == after, "different process served response")
            self.services.add(before["pid"])
        self.live = after
        p.record(folder / "service.json", {"before": before, "after": after})
        stop, end = now(), wall()
        started = mark["atNs"]
        require(mark["startNs"] <= started < received <= stop, "invalid observation order")
        details = {
            **COMMAND, "task": self.task, "startNs": started, "receivedNs": received,
            "stopNs": stop, "elapsedNs": stop - started,
            "wallStartNs": mark["utcNs"], "wallStopNs": end,
        }
        p.record(folder / "command.json", details)
        return details, reply

    def close(self):
        if self.process is None:
            return
        proc = self.process
        try:
            if proc.poll() is None:
                proc.send_signal(signal.SIGINT)
                proc.wait(timeout=60)
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()
            stop = now()
            p.record(self.folder / "command.json", {
                **COMMAND, "task": getattr(self, "task", None), "exit": proc.returncode,
                "startNs": self.begin, "stopNs": stop, "elapsedNs": stop - self.begin,
                "wallStartNs": self.wall_start, "wallStopNs": wall(),
            })

    def verify_shutdown(self):
        require(
            len(self.events) == 7 and len(self.services) == 3
            and self.process.returncode in (0, 130, -signal.SIGINT)
            and (self.folder / "stdout").read_bytes() == b"".join(self.events)
            and (self.folder / "stderr").stat().st_size == 0
            and not observer.domain(1)
            and not any(Path("/proc", str(pid)).exists() for pid in self.services),
            "watcher shutdown or event sequence failed",
        )


def experiment(peer, plan, pin, server):
    require(
        encode(plan["reload"]) == encode(PROFILE)
        and {"rattleTicket", "rattleAction"}.isdisjoint(plan)
        and sha(Path(__file__)) == plan["loopbackProbe"]["tools"]["rust_reload.py"],
        "wrong reload enrollment",
    )
    control, sources, snapshots, private, seen, reverse = strict.setup(peer, plan)
    strict.transition("baseline", control, reverse, None)
    require(files(APP) == sources["baseline"], "unexpected baseline input")
    original = direct(APP, PROOF).read_text()
    reader = rr.wire_reader(plan)
    watch = Watch(peer, plan, pin)
    history, previous, chronicle = {}, [], {}
    runtime = None
    try:
        mark = watch.start()
        with (watch.folder / "stdout").open("rb") as stream:
            for index, view in enumerate(rr.VIEWS):
                if index:
                    mark = commit(view, rr.VIEWS[index-1], sources, control, reverse, original)
                physical, reply = watch.receive(stream, view, index+1, mark)
                roles = ["graph", "upstream", "program"] if index == 0 else ["graph", "program"]
                previous, rows = rr.collect(previous, roles, wire=reader is not None)
                endpoint = strict.check_rows(
                    peer, server, rows, physical, plan, pin, view, watch=watch,
                )
                run = strict.prove(
                    view, reply, sources[view], snapshots[view], private, seen, watcher=True,
                )
                runtime, graph = rr.actions(view, rows, runtime, run, reader=reader, origin=previous[0][0])
                key = rows[-1]["invocation"]
                record = direct(rr.CHRONICLE, key + ".json")
                read(record)
                chronicle[record.name] = sha(record)
                require(files(rr.CHRONICLE) == chronicle, "unexpected or changed chronicle")
                history[view] = {
                    "savedNs": mark["atNs"], "completedNs": physical["stopNs"],
                    "elapsedNs": physical["elapsedNs"], "observerDoneNs": now(),
                    "runId": reply["runId"], "invocationId": reply["invocationId"],
                    "sha256": reply["sha256"], "snapshot": reply["snapshot"],
                    "result": reply["result"], "graph": graph, "server": endpoint,
                    "commands": [row["invocation"] for row in rows],
                    "chronicleSha256": chronicle[record.name],
                }
                p.record(p.RESULT / view / "observed.json", history[view])
    finally:
        watch.close()
    watch.verify_shutdown()
    drain = peer.finish()
    p.record(p.RESULT / "drain.json", drain)
    rr.collect(previous, [], wire=reader is not None)
    require(files(rr.CHRONICLE) == chronicle, "changed chronicle during shutdown")
    rr.shutdown(drain, rows[-1]["server"])
    p.record(p.RESULT / "findings.json", {
        "format": PROFILE["format"], "releaseCredit": False, "signed": False,
        "planSha256": pin, "history": history, "requests": previous, "chronicle": chronicle,
    })
