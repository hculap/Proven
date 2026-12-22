"""Bidirectional frame capture. Replay reads only the nominated archive and launches nothing."""

import os
import re
import select
import signal
import subprocess
import tempfile
import time
from pathlib import Path

from probes import exchange, listeners, native, owners, parse, require, sha, tracer
from subjects import (
    APP,
    BINARY,
    GUEST,
    SDK,
    digest,
    direct,
    encode,
    files,
    local,
)

now = time.monotonic_ns
MAX_REPLY = 16 * 1024 * 1024
CLOCK = 100


def save(path, data):
    with path.open("xb") as stream:
        stream.write(data)


def current():
    return files(APP, True) if APP.exists() else {}


def processes():
    """Everything else that runs in this guest, where the recorder is PID 1."""
    result = {}
    for proc in Path("/proc").glob("[0-9]*"):
        try:
            name, rest = (proc / "stat").read_text().split("(", 1)[1].rsplit(") ", 1)
        except (FileNotFoundError, ProcessLookupError):
            continue
        fields = rest.split()
        if proc.name != "1" and fields[0] != "Z":
            result[int(proc.name)] = {
                "name": name,
                "parent": int(fields[1]),
                "ticks": int(fields[11]) + int(fields[12]),
            }
    return result


def leftovers(private):
    """Working directories that a command of the host has not removed."""
    return sorted(
        str(path.relative_to(private))
        for path in private.glob("*/p-*")
        if re.fullmatch("p-[0-9a-f]{32}", path.name)
    )


def depth(rows, pid, root):
    """Steps from a process up to the session, or zero if it lost its parents."""
    parents = {row["pid"]: row["parent"] for row in rows}
    steps = 0
    while pid != root:
        if pid not in parents or steps == len(rows):
            return 0
        pid = parents[pid]
        steps += 1
    return steps


class Tape:
    """The scenario supplies the expected operations independently on both passes."""

    def __init__(self, path, subjects, *, live=False):
        self.live = live
        self.root = path
        self.subjects = subjects
        self.position = self.last = 0
        self.view = None
        self.steps = []
        self.pending = {}
        self.log = path / "events.jsonl"
        if live:
            self.log.touch(exist_ok=False)
        else:
            raw = direct(path, "events.jsonl").read_bytes()
            require(raw.endswith(b"\n"), "truncated capture")
            self.records = [parse(row) for row in raw.splitlines()]

    def event(self, expected, observe):
        if self.live:
            row = {"index": self.position, "action": expected, "observation": observe()}
            with self.log.open("ab") as stream:
                stream.write(encode(row) + b"\n")
        else:
            require(self.position < len(self.records), "missing " + expected["kind"])
            row = self.records[self.position]
            require(
                row["index"] == self.position
                and encode(row["action"]) == encode(expected),
                "different action at " + str(self.position),
            )
        obs = row["observation"]
        require(
            type(obs["atNs"]) is int and obs["atNs"] >= self.last,
            "non-monotone observation",
        )
        self.last = obs["atNs"]
        self.position += 1
        return obs

    def snapshot(self, view):
        expected = {} if view is None else self.subjects.sources[view]
        item = self.event(
            {"kind": "snapshot", "view": view},
            lambda: {"atNs": now(), "inputs": current()},
        )
        require(item["inputs"] == expected, "wrong application source at " + str(view))
        self.view = view

    def edit(self, view):
        previous = self.view
        self.snapshot(previous)
        writes = self.subjects.transition(previous, view)
        expected = self.subjects.sources[view]
        pins = {key: expected[key] for key in writes}

        def replace():
            # Stage outside the watched tree on the very same filesystem.
            with tempfile.TemporaryDirectory(dir=GUEST) as stage:
                paths = []
                for key, raw in writes.items():
                    if raw is None:
                        raw = direct(SDK / "share/templates/hello", key).read_bytes()
                    require(digest(raw) == pins[key], "unapproved replacement")
                    path = Path(stage, str(len(paths)))
                    save(path, raw)
                    target = direct(APP, key)
                    path.chmod(target.stat().st_mode & 0o777)
                    paths.append((path, target))
                stamp = time.time_ns()
                start = now()
                for path, target in paths:
                    os.replace(path, target)
                return {"atNs": now(), "startNs": start, "utcNs": stamp}

        mark = self.last
        obs = self.event(
            {"kind": "edit", "from": previous, "to": view, "writes": pins}, replace
        )
        require(mark <= obs["startNs"] <= obs["atNs"], "invalid edit timestamp")
        self.snapshot(view)
        return obs["startNs"]

    def stopped(self, pid=None):
        def probe():
            listeners(fresh=True)
            require(
                pid is None or not Path("/proc", str(pid)).exists(),
                "old service still exists",
            )
            return {"atNs": now(), "listeners": [], "exited": True}

        obs = self.event({"kind": "idle", "pid": pid}, probe)
        require(
            obs["listeners"] == [] and obs["exited"] is True, "service remained active"
        )

    def _serving(self, kind, proc, label, pid, port):
        """Ask the named process first, then identify it while it still runs."""
        require(
            type(pid) is int and pid > 1 and pid != proc.pid, "missing separate service"
        )
        folder = proc.folder / label

        def observe():
            live = Path("/proc", str(pid))
            sockets = list(owners(proc.pid))
            require(
                sockets == [(pid, port)] and len(listeners()) == 1, "listener ownership"
            )
            folder.mkdir()
            exchange(folder, port, "hello")
            answered = now()
            exe = live / "exe"
            require(
                live.joinpath("stat").read_text().split(") ", 1)[1].split()[1]
                == str(proc.pid),
                "foreign child",
            )
            checksum = native(exe)
            path = os.readlink(exe)
            tracer(live)
            exchange(folder, port, "openapi.json")
            require(
                native(exe) == checksum and sockets == list(owners(proc.pid)),
                "changed live ELF",
            )
            return {
                "atNs": now(),
                "answeredNs": answered,
                "path": path,
                "sha256": checksum,
                "wire": files(folder),
            }

        mark = self.last
        item = self.event(
            {
                "kind": kind,
                "label": label,
                "pid": pid,
                "port": port,
                "parent": proc.pid,
            },
            observe,
        )
        require(
            mark <= item["answeredNs"] <= item["atNs"]
            and files(folder) == item["wire"]
            and len(item["wire"]) == 4,
            "different wire capture or response time",
        )
        return folder, item

    def live_elf(self, proc, doc, label):
        folder, item = self._serving(
            "service", proc, label, doc["data"]["servicePid"], doc["port"]
        )
        require(
            item["path"] == str(APP / doc["elf"]) and item["sha256"] == doc["sha256"],
            "server differs from published executable",
        )
        return folder

    def live_preview(self, proc, row, label):
        """An unverified program has its own file, outside of every run."""
        folder, item = self._serving("preview", proc, label, row["pid"], row["port"])
        require(
            item["path"].startswith(str(GUEST / "cache/proven") + "/")
            and item["sha256"] == row["sha256"],
            "preview differs from its event or runs outside private storage",
        )
        return folder, item["answeredNs"]

    def proving(self, proc):
        """Wait until the proof tools themselves are busy. The CLI starts the
        preview compiler and Bazel itself, so a proof tool is at least two
        steps below it. What an earlier proof left behind has no such path."""

        def busy(rows):
            return any(
                row["ticks"] >= CLOCK / 2 and depth(rows, row["pid"], proc.pid) > 1
                for row in rows
            )

        def observe():
            deadline = time.monotonic() + 600
            while True:
                before = processes()
                time.sleep(1)
                rows = [
                    {"pid": pid, **row, "ticks": row["ticks"] - before[pid]["ticks"]}
                    for pid, row in processes().items()
                    if pid in before and pid != proc.pid
                ]
                if busy(rows):
                    return {"atNs": now(), "load": os.getloadavg(), "processes": rows}
                require(time.monotonic() < deadline, "no proof is running")

        obs = self.event({"kind": "proving", "pid": proc.pid}, observe)
        require(busy(obs["processes"]), "the proof tools were idle")

    def cleared(self, proc):
        """A stopped proof takes its tools along. One that kept running would
        compete with the next preview and the next proof."""

        def lost(rows):
            return [row for row in rows if not depth(rows, row["pid"], proc.pid)]

        def observe():
            deadline = time.monotonic() + 10
            while True:
                rows = [
                    {"pid": pid, **row}
                    for pid, row in processes().items()
                    if pid != proc.pid
                ]
                if not lost(rows):
                    return {"atNs": now(), "processes": rows}
                require(time.monotonic() < deadline, f"left running {lost(rows)}")
                time.sleep(0.02)

        obs = self.event({"kind": "cleared", "pid": proc.pid}, observe)
        require(not lost(obs["processes"]), "a stopped proof left a tool running")

    def quiet(self):
        """Nothing that a session started or built for itself may outlive it."""

        def observe():
            deadline = time.monotonic() + 10
            while left := processes():
                require(time.monotonic() < deadline, f"left running {left}")
                time.sleep(0.02)
            kept = leftovers(GUEST / "cache/proven")
            return {"atNs": now(), "processes": {}, "directories": kept}

        obs = self.event({"kind": "quiet"}, observe)
        require(obs["processes"] == {}, "a process outlived its session")
        require(obs["directories"] == [], "a working directory outlived its session")

    def run(self, name, args, grant=None):
        return Process(self, name, args, grant)

    def cli(self, name, args, grant=None):
        with self.run(name, [*args, "--json"], grant) as proc:
            reply = proc.receive("reply")
        require(proc.exit == reply["exit"], "different CLI status")
        return reply, proc.steps[0]

    def done(self):
        require(not self.pending, "running child")
        if not self.live:
            require(self.position == len(self.records), "unconsumed events")
        return sha(self.log)


class Process:
    def __init__(self, tape, name, args, grant):
        self.tape = tape
        self.name = name
        self.steps = []
        self.folder = local(tape.root, name)
        self.command = args[0]
        self.argv = [str(BINARY), *args]
        self.env = tape.subjects.environment(grant)
        self.cwd = GUEST if self.command == "new" else APP
        self.buffer = b""

    def __enter__(self):
        tape = self.tape
        tape.snapshot(tape.view)

        def spawn():
            self.folder.mkdir()
            with (self.folder / "stderr").open("xb") as err:
                utc = time.time_ns()
                start = now()
                self.child = subprocess.Popen(
                    self.argv,
                    cwd=self.cwd,
                    env=self.env,
                    stdout=subprocess.PIPE,
                    stderr=err,
                    stdin=subprocess.PIPE
                    if self.command == "mcp"
                    else subprocess.DEVNULL,
                    bufsize=0,
                    start_new_session=True,
                )
            return {
                "pid": self.child.pid,
                "startNs": start,
                "atNs": now(),
                "utcNs": utc,
            }

        self.spec = {
            "kind": "spawn",
            "name": self.name,
            "argv": self.argv,
            "env": self.env,
            "cwd": str(self.cwd),
            "view": tape.view,
        }
        mark = tape.last
        start = tape.event(self.spec, spawn)
        self.pid = start["pid"]
        self.start = start["startNs"]
        self.utc = start["utcNs"]
        require(
            mark <= self.start <= tape.last and self.pid not in tape.pending,
            "unrelated process",
        )
        tape.pending[self.pid] = self.name
        return self

    def _read(self, deadline):
        while b"\n" not in self.buffer:
            left = deadline - time.monotonic()
            if left <= 0 or not select.select([self.child.stdout], [], [], left)[0]:
                raise TimeoutError("no response before deadline")
            more = os.read(self.child.stdout.fileno(), 65536)
            require(more, "EOF before reply")
            self.buffer += more
            require(len(self.buffer) <= MAX_REPLY, "oversized response")
        raw, self.buffer = self.buffer.split(b"\n", 1)
        return raw + b"\n", now()

    def receive(self, label, request=None):
        data = None if request is None else encode(request) + b"\n"
        spec = {
            "kind": "frame",
            "process": self.name,
            "name": label,
            "view": self.tape.view,
            "request": None if data is None else digest(data),
        }
        out = self.folder / (label + ".output")
        inp = self.folder / (label + ".input")

        def observe():
            if data is not None:
                save(inp, data)
                start = now()
                require(self.child.stdin.write(data) == len(data), "short request")
                self.child.stdin.flush()
            else:
                start = self.tape.last if self.steps else self.start
            try:
                raw, stamp = self._read(time.monotonic() + 3610)
            except BaseException:
                save(out, self.buffer)
                raise
            save(out, raw)
            return {
                "startNs": start,
                "atNs": stamp,
                "utcNs": time.time_ns(),
                "sha256": digest(raw),
            }

        mark = self.tape.last
        row = self.tape.event(spec, observe)
        if data is not None:
            require(
                direct(self.folder, inp.name).read_bytes() == data
                and row["startNs"] >= mark,
                "wrong MCP request",
            )
        elif not self.steps:
            require(row["startNs"] == self.start, "CLI clock excludes startup")
        raw = direct(self.folder, out.name).read_bytes()
        require(
            digest(raw) == row["sha256"]
            and raw.endswith(b"\n")
            and raw.count(b"\n") == 1
            and len(raw) <= MAX_REPLY
            and row["startNs"] < row["atNs"],
            "invalid frame or timing",
        )
        step = {
            "file": self.name + "/" + out.name,
            "sha256": row["sha256"],
            "startNs": row["startNs"],
            "receivedNs": row["atNs"],
            "elapsedNs": row["atNs"] - row["startNs"],
            "sinceLaunchNs": row["atNs"] - self.start,
            "launchUtcNs": self.utc,
            "receivedUtcNs": row["utcNs"],
        }
        self.steps.append(step)
        self.tape.steps.append(step)
        return parse(raw)

    def _finish(self):
        if self.child.stdin:
            self.child.stdin.close()
        if self.command == "dev":
            os.kill(self.pid, signal.SIGINT)
        deadline = time.monotonic() + 30
        while True:
            pid, code, usage = os.wait4(self.pid, os.WNOHANG)
            if pid:
                break
            if time.monotonic() > deadline:
                raise TimeoutError("client did not exit")
            time.sleep(0.01)
        self.child.returncode = os.waitstatus_to_exitcode(code)
        end = now()
        os.set_blocking(self.child.stdout.fileno(), False)
        try:
            tail = os.read(self.child.stdout.fileno(), MAX_REPLY)
            if self.buffer or tail:
                save(self.folder / "unexpected", self.buffer + (tail or b""))
            require(
                not self.buffer and tail == b"",
                "extra output or unreleased output pipe",
            )
        finally:
            self.child.stdout.close()
        return {
            "exit": self.child.returncode,
            "atNs": end,
            "elapsedNs": end - self.start,
            "utcEndNs": time.time_ns(),
            "files": files(self.folder),
            "peakProcessKiB": usage.ru_maxrss,
            "userSeconds": usage.ru_utime,
            "systemSeconds": usage.ru_stime,
        }

    def __exit__(self, kind, value, tb):
        try:
            if kind is not None:
                return False
            obs = self.tape.event(
                {"kind": "exit", "name": self.name, "pid": self.pid}, self._finish
            )
            self.exit = obs["exit"]
            require(
                files(self.folder) == obs["files"]
                and "stderr" in obs["files"]
                and obs["elapsedNs"] == obs["atNs"] - self.start
                and self.utc <= obs["utcEndNs"],
                "inconsistent exit observation",
            )
            del self.tape.pending[self.pid]
            if self.command not in ("new", "dev"):
                self.tape.snapshot(self.tape.view)
            return False
        finally:
            if self.tape.live and self.child.returncode is None:
                try:
                    os.killpg(self.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                self.child.wait(timeout=20)
