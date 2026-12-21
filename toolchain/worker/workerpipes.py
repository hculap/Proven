"""Instrument one bounded Rattle process per role. Engineering observations only."""

import contextlib
import os
import select
import subprocess
import time
from pathlib import Path


def identity(path):
    info = path.stat()
    return [info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns]


def frame(fd, length, deadline):
    raw = bytearray()
    while len(raw) != length:
        remain = deadline - time.monotonic()
        if remain <= 0 or not select.select([fd], [], [], remain)[0]:
            raise TimeoutError("no response from compiler")
        more = os.read(fd, length - len(raw))
        if not more:
            break
        raw.extend(more)
    return bytes(raw)


def sample(pid):
    fields = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()
    return {
        "pid": pid,
        "parent": int(fields[1]),
        "start": int(fields[19]),
        "rssPages": int(fields[21]),
        "userTicks": int(fields[11]),
        "kernelTicks": int(fields[12]),
        "threads": int(fields[17]),
        "image": identity(Path(f"/proc/{pid}/exe")),
    }


class Lane:
    def __init__(self, p, root, kind, args, env, directory, driver):
        self.p = p
        self.root = root
        self.kind = kind
        self.args = args.copy()
        self.env = env.copy()
        self.directory = directory
        self.ticket = 0
        self.proc = None
        self.log = directory / "stderr"
        self.path = root / args[0]
        self.binary = identity(self.path)
        self.sha = p.sha(driver)
        p.require(
            self.sha == p.sha(self.path) != p.COMPILER
            and args[1] == ("verdict" if kind == "verdict" else "theorem")
            and ("--tests" in args) == (kind == "tests"),
            "wrong session role",
        )
        self.command = [args[0], "--proven-session-v1", *args[1:]]
        directory.mkdir()
        p.record(
            directory / "inputs.json",
            {
                "argv": self.command,
                "cwd": str(root),
                "environment": self.env,
                "image": self.binary,
                "sha256": self.sha,
                "kind": kind,
            },
        )

    def launch(self):
        with self.log.open("xb") as err:
            self.proc = subprocess.Popen(
                self.command,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=err,
                cwd=self.root,
                env=self.env,
                bufsize=0,
            )
        self.start = self.check()["start"]
        self.p.record(self.directory / "live.json", sample(self.proc.pid))

    def check(self):
        self.p.require(self.proc.poll() is None, "terminated worker")
        data = sample(self.proc.pid)
        self.p.require(
            data["parent"] == os.getpid()
            and data["image"] == self.binary == identity(self.path)
            and data["start"] == getattr(self, "start", data["start"]),
            "process identity changed",
        )
        return data

    def stop(self, expected, *, abort=False):
        proc = self.proc
        self.proc = None
        if proc is None:
            return
        try:
            if abort:
                if proc.poll() is None:
                    proc.kill()
            elif expected == 0:
                self.p.require(proc.stdin.write(b"\0") == 1, "shutdown write")
            proc.stdin.close()
            result = proc.wait(timeout=120)
            tail = frame(proc.stdout.fileno(), 1, time.monotonic() + 1)
            self.p.record(
                self.directory / "end.json",
                {
                    "pid": proc.pid,
                    "requests": self.ticket,
                    "exit": result,
                    "aborted": abort,
                    "stderr": self.p.sha(self.log),
                    "unexpected": tail.hex(),
                },
            )
            if not abort:
                self.p.require(
                    not tail
                    and result == expected
                    and self.p.sha(self.path) == self.sha,
                    "invalid worker termination",
                )
        finally:
            if proc.poll() is None:
                proc.kill()
            proc.wait(timeout=10)
            proc.stdin.close()
            proc.stdout.close()

    def run(self, label, args, env, reject):
        p = self.p
        p.require(
            args == self.args and env == self.env and self.ticket < 7,
            "changed command or expired session",
        )
        path = p.RESULT / (label + "-" + self.kind)
        path.mkdir()
        offset = self.log.stat().st_size if self.proc else 0
        started = time.monotonic_ns()
        if self.proc is None:
            self.launch()
        before = self.check()
        self.ticket += 1
        proc = self.proc
        p.require(not select.select([proc.stdout], [], [], 0)[0], "premature response")
        raw = bytes([self.ticket])
        sent = time.monotonic_ns()
        p.require(proc.stdin.write(raw) == 1, "request write")
        response = frame(proc.stdout.fileno(), 4, time.monotonic() + 360)
        finished = time.monotonic_ns()
        code = None
        after = None
        if not response:
            code = proc.wait(timeout=90)
        else:
            after = self.check()
        (path / "stdout").write_bytes(response)
        with self.log.open("rb") as stream:
            stream.seek(offset)
            (path / "stderr").write_bytes(stream.read())
        p.record(
            path / "session.json",
            {
                "before": before,
                "after": after,
                "request": raw.hex(),
                "answer": response.hex(),
                "startNs": started,
                "sentNs": sent,
                "answeredNs": finished,
                "elapsedNs": finished - started,
                "exit": code,
                "stderrOffset": offset,
                "stderrBytes": (path / "stderr").stat().st_size,
                "stderrSha256": p.sha(path / "stderr"),
                "job": self.directory.name,
            },
        )
        if reject:
            p.require(code == 1 and not response, "no ordinary refusal")
            self.stop(1)
            return code
        p.require(response == b"PV\x01" + raw and code is None, "invalid response")
        return 0


class Sessions:
    def __init__(self, p, driver, root):
        self.p, self.driver, self.root = p, driver, root
        self.lanes = {}
        self.decoder = None
        self.log = p.RESULT / "sessions"
        self.log.mkdir()
        self.count = 0

    def prepare(self, jobs):
        for kind in ("theorem", "tests", "verdict"):
            if kind not in self.lanes or not self.lanes[kind].proc:
                self.count += 1
                self.lanes[kind] = Lane(
                    self.p,
                    self.root,
                    kind,
                    *jobs[kind],
                    self.log / (str(self.count) + "-" + kind),
                    self.driver,
                )

    def retire(self):
        with contextlib.ExitStack() as stack:
            for lane in self.lanes.values():
                stack.callback(lane.stop, 0)

    def __enter__(self):
        return self

    def __exit__(self, exc, value, tb):
        with contextlib.ExitStack() as stack:
            for lane in self.lanes.values():
                stack.callback(lane.stop, 0, abort=exc is not None)


def refusals(p, root, jobs):
    """No request for an application proof. An invalid first command must fail."""
    args, env = jobs["theorem"]
    invocation = [args[0], "--proven-session-v1", *args[1:]]
    for name, payload, words, expected in (
        ("expired", b"\x02", invocation, b"wrong session ticket"),
        ("truncated", b"", invocation, b"incomplete session"),
        (
            "partial",
            b"\x01",
            [*invocation, "--unproved"],
            b"only a step that writes an unproved executable takes `--unproved`",
        ),
        (
            "diagnostic",
            b"\x01",
            [*invocation, "--trial"],
            b"unsupported session arguments",
        ),
    ):
        result = subprocess.run(
            words,
            input=payload,
            cwd=root,
            env=env,
            capture_output=True,
            timeout=60,
            check=False,
        )
        p.record(
            p.RESULT / ("negative-" + name + ".json"),
            {
                "exit": result.returncode,
                "request": payload.hex(),
                "argv": words,
                "stderr": result.stderr.decode(),
                "stdout": result.stdout.hex(),
            },
        )
        p.require(
            result.returncode == 1 and not result.stdout and expected in result.stderr,
            "session negative control",
        )
