"""Linux process ownership, raw TCP capture and artifact identity checks."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import select
import signal
import socket
import stat
import subprocess
import tempfile
import time
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

from . import launch
from .corpus import Case
from .response import Mismatch, check_response, require

HOST = "127.0.0.1"
now = time.monotonic


def encoded(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


class Stale(Exception):
    """The executable, its identity or the selected run is inconsistent."""


@dataclass(frozen=True)
class Artifact:
    path: Path
    digest: str
    kind: str

    def verify(self, pid: int | None = None) -> None:
        if not re.fullmatch(r"[a-f0-9]{64}", self.digest):
            raise Stale(f"Malformed SHA-256 for {self.kind}")
        if not stat.S_ISREG(self.path.lstat().st_mode):
            raise Stale(f"Expected a regular, non-symlink {self.kind} file")
        path = self.path if pid is None else Path(f"/proc/{pid}/exe")
        if not self.path.samefile(path):
            raise Stale(f"PID {pid} does not own the specified executable")
        with path.open("rb") as stream:
            head = stream.read(20)
            # ELF64, little-endian, current version, ET_EXEC or ET_DYN, x86-64.
            if head[:7] != b"\x7fELF\x02\x01\x01" or head[16:20] not in (
                b"\x02\x00\x3e\x00",
                b"\x03\x00\x3e\x00",
            ):
                raise Stale(f"{self.kind} is not a Linux x86-64 ELF")
            stream.seek(0)
            if hashlib.file_digest(stream, "sha256").hexdigest() != self.digest:
                raise Stale(f"SHA-256 mismatch for {self.kind}, PID {pid}")


def sockets(pid: int) -> dict[str, int]:
    """Map all process-owned socket inodes to their FDs, excluding TIME_WAIT."""
    result = {}
    for entry in Path(f"/proc/{pid}/fd").iterdir():
        try:
            target = os.readlink(entry)
        except FileNotFoundError:
            continue  # An accepted socket may have closed during enumeration.
        hit = re.fullmatch(r"socket:\[(\d+)\]", target)
        if hit:
            result[hit[1]] = int(entry.name)
    return result


def tcp_rows(pid: int, owned: dict[str, int]) -> list[dict]:
    """Filter the network namespace's TCP table to this PID before logging."""
    rows = []
    with Path(f"/proc/{pid}/net/tcp").open() as stream:
        next(stream)
        for line in stream:
            fields = line.split()
            inode = fields[9]
            if inode in owned:
                rows.append(
                    {
                        "inode": inode,
                        "fd": owned[inode],
                        "local": fields[1],
                        "remote": fields[2],
                        "state": fields[3],
                        "txBytes": int(fields[4].split(":")[0], 16),
                        "rxBytes": int(fields[4].split(":")[1], 16),
                    }
                )
    return rows


@dataclass
class Session:
    process: subprocess.Popen
    artifact: Artifact
    port: int
    log: Log
    stderr: Path
    listener: str = ""
    trace_offset: int = 0

    @property
    def pid(self) -> int:
        return self.process.pid

    def live(self) -> None:
        require(self.process.poll() is None, f"server exited with {self.process.returncode}")
        if not self.artifact.path.samefile(f"/proc/{self.pid}/exe"):
            raise Stale(f"PID {self.pid} changed executable")
        if self.listener:
            require(self.listener in sockets(self.pid), "server replaced its listener")

    def ready(self) -> None:
        deadline = now() + 5
        while now() < deadline:
            self.live()
            owned = sockets(self.pid)
            if owned:
                rows = tcp_rows(self.pid, owned)
                if rows:
                    self.log.event("sockets", pid=self.pid, stage="start", rows=rows)
                    require(len(owned) == len(rows) == 1, "unexpected extra sockets at startup")
                    row = rows[0]
                    if row["state"] == "0A":
                        require(
                            row["local"] == f"0100007F:{self.port:04X}",
                            "expected only the configured IPv4 loopback listener",
                        )
                        self.listener = row["inode"]
                        return
            time.sleep(0.005)
        raise Mismatch("no IPv4 loopback listener within 5 seconds")

    def settled(self, stage: str) -> int:
        deadline = now() + 1
        while True:
            self.live()
            owned = sockets(self.pid)
            if len(owned) == 1 or now() >= deadline:
                rows = tcp_rows(self.pid, owned)
                self.log.event("sockets", pid=self.pid, stage=stage, rows=rows, processSocketCount=len(owned))
                require(len(owned) == 1 and self.listener in owned, f"leaked socket at {stage}")
                return len(owned)
            time.sleep(0.005)

    def connected(self, *, pressure: bool = False) -> socket.socket:
        self.live()
        client = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            client.settimeout(2)
            client.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            if pressure:
                client.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1024)
            client.connect((HOST, self.port))
            return client
        except BaseException:
            client.close()
            raise

    def await_partial_read(self, peer_port: int) -> str:
        # A split into two send calls need not cause separate server reads.
        # With loopback delivery, wait for the accepted peer's RX queue to
        # drain before releasing the rest of the bytes.
        deadline = now() + 1.5
        while now() < deadline:
            for row in tcp_rows(self.pid, sockets(self.pid)):
                if (
                    row["remote"] == f"0100007F:{peer_port:04X}"
                    and row["state"] == "01"
                    and row["rxBytes"] == 0
                ):
                    self.log.event("partial-read", pid=self.pid, socket=row)
                    return row["inode"]
            time.sleep(0.002)
        raise Mismatch("server failed to consume the first fragment on an open connection")

    def trace_line(self, deadline: float, *, held: tuple[str, float] | None = None) -> bytes:
        with self.stderr.open("rb") as stream:
            while now() < deadline:
                stream.seek(self.trace_offset)
                line = stream.readline(4096)
                if line.endswith(b"\n"):
                    self.trace_offset += len(line)
                    self.log.event("stderr-line", pid=self.pid, lineBase64=encoded(line))
                    return line
                self.live()
                if held is not None:
                    inode, until = held
                    require(
                        inode in sockets(self.pid) or now() >= until,
                        "accepted socket was released before send deadline",
                    )
                time.sleep(0.005)
        raise Mismatch("missing complete diagnostic line on stderr")

    def check_trace(self, expected: bytes) -> str | None:
        if self.artifact.kind != "instrumented":
            return None
        actual = self.trace_line(now() + 1)
        require(actual == expected, f"expected {expected!r}, got {actual!r}")
        return actual.decode("ascii").strip()

    def exchange(
        self, case: Case, *, split: int | None = None, final_byte_at: float | None = None, limit: float = 7
    ) -> bytes:
        record = self.log.expect(self.pid, case)
        if final_byte_at is not None:
            if split is not None or not 0 < final_byte_at < 5:
                raise ValueError("invalid final-byte schedule")
            split = len(case.wire) - 1
        pieces = (case.wire,) if split is None else (case.wire[:split], case.wire[split:])
        record["fragments"] = [len(piece) for piece in pieces]
        record["sentAtSeconds"] = []
        raw = bytearray()
        started = now()
        try:
            with self.connected() as client:
                for index, chunk in enumerate(pieces):
                    if index:
                        self.await_partial_read(client.getsockname()[1])
                        if final_byte_at is not None:
                            delay = max(0, started + final_byte_at - now())
                            readable, _, _ = select.select([client], [], [], delay)
                            require(not readable, "early close or reply before final byte")
                            if now() >= started + 5:
                                raise OSError("host scheduling delay prevented a pre-deadline send")
                    record["sentAtSeconds"].append(now() - started)
                    client.sendall(chunk)
                record["close"] = receive(client, raw, started + limit)
            self.live()
            body = check_response(case, bytes(raw))
            record["observedTrace"] = self.check_trace(case.trace)
            record["matched"] = True
            return body
        except (ConnectionError, TimeoutError) as exc:
            raise Mismatch(f"{case.name}: {exc}") from exc
        finally:
            self.log.event("exchange", **record, responseBase64=encoded(raw), elapsed=now() - started)


def receive(client: socket.socket, raw: bytearray, deadline: float) -> str:
    """Bound time and memory even for an erroneous or never-closing response."""
    while True:
        remaining = deadline - now()
        if remaining <= 0:
            raise Mismatch("response did not close before client deadline")
        client.settimeout(remaining)
        try:
            chunk = client.recv(65536)
        except TimeoutError as exc:
            raise Mismatch("server failed to close by the observed deadline") from exc
        except ConnectionResetError:
            # Linux can reset on close with unread surplus client bytes.
            # The caller must still check a complete single response.
            return "reset"
        if not chunk:
            return "eof"
        raw.extend(chunk)
        require(len(raw) <= 1024 * 1024, "runaway response exceeded test capture budget")


class Log:
    def __init__(self, path: Path, run_id: str, suite: str, port: int, pass_port: bool):
        self.path = path
        self.path.mkdir()
        self.run_id = run_id
        self.suite = suite
        self.port = port
        self.pass_port = pass_port
        self.sessions = self.probes = 0

    def event(self, event: str, **fields) -> None:
        data = dict(
            runId=self.run_id, suite=self.suite, event=event, monotonicNs=time.monotonic_ns(), **fields
        )
        with (self.path / "events.jsonl").open("a", encoding="utf-8") as stream:
            stream.write(json.dumps(data, sort_keys=True, separators=(",", ":"), allow_nan=False) + "\n")

    def expect(self, pid: int, case: Case) -> dict:
        self.probes += 1
        body = case.body
        if isinstance(body, bytes):
            body = {"openapiSha256": hashlib.sha256(body).hexdigest()}
        return {
            "pid": pid,
            "case": case.name,
            "requestBase64": encoded(case.wire),
            "matched": False,
            "expected": {
                "operationId": case.operation,
                "status": case.status,
                "body": body,
                "stock": case.stock,
                "allow": case.allow,
                "trace": case.trace.decode("ascii").strip(),
            },
        }

    @contextmanager
    def server(self, artifact: Artifact) -> Iterator[Session]:
        artifact.verify()
        self.sessions += 1
        stdout = self.path / f"server-{self.sessions:04}.stdout"
        stderr = stdout.with_suffix(".stderr")
        command = [str(artifact.path)]
        if self.pass_port:
            command.append(str(self.port))
        with tempfile.TemporaryDirectory() as work, stdout.open("xb") as out, stderr.open("xb") as err:
            blocked = launch.inherited_mask()
            process = subprocess.Popen(
                command,
                env={},
                cwd=work,
                stdin=subprocess.DEVNULL,
                stdout=out,
                stderr=err,
                close_fds=True,
                restore_signals=True,
            )
            server = Session(process, artifact, self.port, self, stderr)
            completed = False
            try:
                self.event(
                    "launch",
                    pid=process.pid,
                    role=artifact.kind,
                    sha256=artifact.digest,
                    port=self.port,
                    stdout=stdout.name,
                    stderr=stderr.name,
                    blockedAtLaunch=blocked,
                )
                server.ready()
                artifact.verify(server.pid)
                self.event("live-identity", pid=server.pid, sha256=artifact.digest, role=artifact.kind)
                observation = launch.observed(server.pid)
                self.event("machine-premises", pid=server.pid, **observation)
                launch.check(observation)
                yield server
                server.settled("stop")
                artifact.verify(server.pid)
                completed = True
            finally:
                process.terminate()
                try:
                    code = process.wait(2)
                except subprocess.TimeoutExpired:
                    process.kill()
                    code = process.wait(2)
                self.event("stop", pid=process.pid, exit=code, role=artifact.kind)
                if completed:
                    require(code in (0, -signal.SIGTERM), f"unexpected server termination {code}")
                    if artifact.kind != "production":
                        require(
                            server.trace_offset == stderr.stat().st_size, "unexpected trailing trace data"
                        )
                    artifact.verify()
