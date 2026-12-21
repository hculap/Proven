"""One external monotonic clock, atomic complete-tree saves and direct HTTP observations."""

import ctypes
import os
import signal
import socket
import subprocess
import time
from pathlib import Path

import domain
from capture import Tape, now, save
from probes import listeners, native, owners, parse, require, tracer, validate_oas
from subjects import (
    APP,
    ENV,
    GUEST,
    digest,
    direct,
    encode,
    files,
    identity,
    local,
)


def exchange(source, target):
    """The commit is one renameat2(RENAME_EXCHANGE). Never fall back to file-by-file."""
    rename = ctypes.CDLL(None, use_errno=True).renameat2
    rename.argtypes = [
        ctypes.c_int,
        ctypes.c_char_p,
        ctypes.c_int,
        ctypes.c_char_p,
        ctypes.c_uint,
    ]
    rename.restype = ctypes.c_int
    args = (-100, os.fsencode(source), -100, os.fsencode(target), 2)
    stamp = time.time_ns()
    before = now()
    result = rename(*args)
    after = now()
    if result:
        raise OSError(ctypes.get_errno(), "atomic exchange failed")
    return {"startNs": before, "atNs": after, "utcNs": stamp}


class Clock(Tape):
    def event(self, expected, observe):
        try:
            return super().event(expected, observe)
        except Exception as exc:
            if self.live:
                with self.log.open("ab") as stream:
                    stream.write(
                        encode(
                            {
                                "index": self.position,
                                "action": expected,
                                "atNs": now(),
                                "failure": type(exc).__name__,
                            }
                        )
                        + b"\n"
                    )
            raise

    def instant(self, name):
        return self.event(
            {"kind": "boundary", "name": name, "view": self.view},
            lambda: {"atNs": now(), "utcNs": time.time_ns()},
        )["atNs"]

    def latest(self, expected):
        path = (
            GUEST / "cache/proven" / identity([str(APP), self.subjects.lock]) / "latest"
        )

        def observe():
            require(not path.is_symlink(), "indirect publication index")
            return {"atNs": now(), "files": files(path) if path.exists() else {}}

        item = self.event({"kind": "activation", "view": self.view}, observe)
        require(
            item["files"]
            == {
                key + ".json": digest(encode(job) + b"\n")
                for key, job in expected.items()
            },
            "unannounced or stale active publication",
        )

    def edit(self, view):
        prior = self.view
        self.snapshot(prior)
        sources = self.subjects.sources[view]

        def commit():
            pending = GUEST / "pending"
            pending.mkdir()
            for key, pin in sorted(sources.items()):
                raw = direct(self.subjects.root / view, key).read_bytes()
                require(digest(raw) == pin, "unapproved input")
                dest = local(pending, key)
                dest.parent.mkdir(exist_ok=True, parents=True)
                save(dest, raw)
            require(
                files(pending) == sources and not (pending / "out").exists(),
                "unexpected prepared result",
            )
            if prior is None:
                require(
                    not APP.exists() and not APP.is_symlink(),
                    "nonempty starting profile",
                )
                stamp = time.time_ns()
                before = now()
                pending.rename(APP)
                return {"startNs": before, "atNs": now(), "utcNs": stamp}
            out = local(APP, "out")
            require(out.is_dir(), "missing preceding run")
            mark = exchange(APP, pending)
            # out contains only earlier observations. Its move and all scheduling
            # after the source commit are charged to the measured window.
            local(pending, "out").rename(out)
            previous = GUEST / "previous"
            previous.mkdir(exist_ok=True)
            pending.rename(previous / prior)
            return mark

        before = self.last
        obs = self.event(
            {"kind": "save", "from": prior, "to": view, "files": sources},
            commit,
        )
        require(
            type(obs["startNs"]) is int and before <= obs["startNs"] <= obs["atNs"],
            "invalid save interval",
        )
        self.view = view
        return obs

    def run(self, name, args, grant=None):
        require(args[-1] == "--json", "only structured replies are measured")
        proc = super().run(name, [*args[:-1], "--app", str(APP), "--json"], grant)
        if proc.command == "dev" and self.subjects.resident:
            # Identical on capture and replay. No inherited variables or
            # application-supplied switches can select another profile.
            proc.env["PROVEN_RESIDENT_SDK"] = "1"
        proc.cwd = GUEST
        return proc


def wire_bytes(target, port=8080):
    if target in (domain.METHOD, domain.FRAMING):
        return domain.special_request(target, port)
    require(
        target.startswith("/")
        and target.isascii()
        and all(32 < ord(c) <= 126 for c in target),
        "invalid wire path",
    )
    return f"GET {target} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n".encode()


def body(raw, status):
    header, payload = raw.split(b"\r\n\r\n", 1)
    first, *rows = header.split(b"\r\n")
    fields = {}
    for row in rows:
        key, value = row.split(b":", 1)
        fields.setdefault(key.lower(), []).append(
            value.strip() if key.lower() == b"allow" else value.strip().lower()
        )
    require(
        first.split(b" ")[:2] == [b"HTTP/1.1", str(status).encode()]
        and fields.get(b"content-length") == [str(len(payload)).encode()]
        and b"transfer-encoding" not in fields
        and (status != 405 or fields.get(b"allow") == [b"GET"])
        and fields.get(b"connection") == [b"close"]
        and fields.get(b"content-type") == [b"application/json"],
        "wrong HTTP status, framing or response type",
    )
    return parse(payload.decode()), payload


def send(folder, data):
    save(folder / "request", data)
    raw = bytearray()
    deadline = now() + 10_000_000_000
    try:
        with socket.create_connection(("127.0.0.1", 8080), timeout=5) as conn:
            conn.sendall(data)
            while True:
                left = deadline - now()
                require(left > 0, "HTTP response timeout")
                conn.settimeout(left / 1e9)
                chunk = conn.recv(65536)
                if not chunk:
                    break
                raw += chunk
                require(len(raw) <= 8 * 1024 * 1024, "HTTP response limit")
    finally:
        save(folder / "response", raw)


def binding(session, pid, parent):
    proc = Path("/proc", str(pid))
    exe = proc / "exe"
    ownership = sorted(owners(session))
    require(
        len(listeners()) == 1
        and ownership == [(pid, 8080)]
        and int((proc / "stat").read_text().split(") ", 1)[1].split()[1]) == parent,
        "foreign or missing child listener",
    )
    return {
        "pid": pid,
        "session": session,
        "parent": parent,
        "port": 8080,
        "sha256": native(exe),
        "path": os.readlink(exe),
        "tracerPid": tracer(proc),
    }


def targets(kind, view):
    require(view != "broken", "cannot serve a broken proof")
    if kind == "endpoint":
        message = "Hello, world!" if view == "edited" else "Hello, Proven!"
        return [("/hello", 200, {"message": message})]
    require(kind == "domain", "unregistered domain")
    return domain.probes(view)


class Service:
    def __init__(self, tape, view, doc, pid, watcher=None):
        self.tape = tape
        self.view = view
        self.doc = doc
        self.pid = pid
        self.parent = watcher or 1
        self.session = watcher or pid
        self.expected = {
            "pid": pid,
            "session": self.session,
            "parent": self.parent,
            "port": 8080,
            "sha256": doc["sha256"],
            "path": str(APP / doc["elf"]),
            "tracerPid": 0,
        }
        self.targets = [
            *targets(tape.subjects.kind, view),
            ("/openapi.json", 200, None),
        ]
        self.results = {}
        require(
            type(pid) is int
            and pid > 1
            and pid != self.parent
            and len({p[0] for p in self.targets}) == len(self.targets),
            "invalid server or probe",
        )

    def request(self, index):
        target, status, expected = self.targets[index]
        request = wire_bytes(target)
        key = f"wire-{self.view}/{index}"
        folder = local(self.tape.root, key)

        def observe():
            folder.mkdir(parents=True)
            before = binding(self.session, self.pid, self.parent)
            require(before == self.expected, "wrong server before request")
            send(folder, request)
            completed = now()
            after = binding(self.session, self.pid, self.parent)
            return {
                "atNs": now(),
                "completedNs": completed,
                "before": before,
                "after": after,
                "files": files(folder),
            }

        before = self.tape.last
        item = self.tape.event(
            {
                "kind": "http",
                "folder": key,
                "target": target,
                "expected": self.expected,
            },
            observe,
        )
        require(
            before < item["completedNs"] <= item["atNs"]
            and encode(item["before"]) == encode(item["after"]) == encode(self.expected)
            and item["files"] == files(folder)
            and item["files"].keys() == {"request", "response"}
            and direct(folder, "request").read_bytes() == request,
            "different HTTP capture, service or clock",
        )
        doc, raw = body(direct(folder, "response").read_bytes(), status)
        if expected is None:
            subjects = self.tape.subjects
            require(
                target == "/openapi.json"
                and digest(raw)
                == subjects.bundle[subjects.rules[self.view]["reference"]],
                "different live OpenAPI",
            )
            if subjects.kind == "endpoint":
                validate_oas(doc)
            else:
                domain.reference(doc)
        else:
            require(encode(doc) == encode(expected), "wrong or stale HTTP reply")
        self.results[target] = {
            "status": status,
            "bodySha256": digest(raw),
            "valueSha256": digest(encode(doc)),
            "wire": item["files"],
        }

    def rest(self):
        for index in range(1, len(self.targets)):
            self.request(index)


def start_published(tape, view, doc, process):
    """Direct observation after a completed strict command. Never run on replay."""
    key = "listener-" + view
    folder = local(tape.root, key)
    path = str(APP / doc["elf"])

    def launch():
        listeners(fresh=True)
        require(native(Path(path)) == doc["sha256"], "wrong published application")
        folder.mkdir()
        with (
            (folder / "stdout").open("xb") as out,
            (folder / "stderr").open("xb") as err,
        ):
            start = now()
            child = subprocess.Popen(
                [path],
                cwd=GUEST,
                env=ENV,
                start_new_session=True,
                stdin=subprocess.DEVNULL,
                stdout=out,
                stderr=err,
            )
            process.append(child)
        deadline = now() + 30_000_000_000
        while now() < deadline:
            require(
                child.poll() is None, "published application stopped before observation"
            )
            if list(owners(child.pid)):
                return {"atNs": now(), "startNs": start, "pid": child.pid}
            time.sleep(0.005)
        raise TimeoutError("published application did not bind")

    last = tape.last
    obs = tape.event(
        {"kind": "listen", "name": key, "argv": [path], "cwd": str(GUEST), "env": ENV},
        launch,
    )
    require(
        last < obs["startNs"] < obs["atNs"],
        "published probe predates command completion",
    )
    return Service(tape, view, doc, obs["pid"])


def stop_published(tape, service, child):
    folder = local(tape.root, "listener-" + service.view)

    def stop():
        proc = child[0]
        proc.send_signal(signal.SIGINT)
        code = proc.wait(timeout=20)
        return {"atNs": now(), "files": files(folder), "exit": code}

    obs = tape.event({"kind": "stop", "pid": service.pid}, stop)
    require(
        obs["files"] == files(folder)
        and obs["files"].keys() == {"stdout", "stderr"}
        and obs["exit"] in (-2, 130, 0),
        "unexpected published process termination",
    )
    tape.stopped(service.pid)
