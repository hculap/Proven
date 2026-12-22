"""Dropped engineering observer. Only PID 1 can enroll or release a peer."""

import os
import re
import select
import socket
import stat
import sys
import threading
import time
from pathlib import Path

if Path(__file__).absolute().parent == Path("/operator/tools"):
    sys.path.insert(0, "/operator/appliance")
import handoff as h

require = h.require
# embedded_tools/jdk/bin/java in the Bazel ELF pinned by toolchain/pins.env.
JDK = "89686531da3a4b84b66ced22d0642c930bc113a8ba70453bdffa452faa14eedf"
CPU = {
    "avx",
    "avx2",
    "bmi1",
    "bmi2",
    "f16c",
    "fma",
    "movbe",
    "abm",
    "sse4_2",
    "popcnt",
    "cx16",
    "lahf_lm",
}
PROC = Path("/proc")
PEER_LOG = Path("/result/peer.stderr")
FAMILIES = (
    ("tcp", "0100007F", "127.0.0.1"),
    ("tcp6", "00000000000000000000000001000000", "[::1]"),
)


def platform():
    flags = next(
        row for row in (PROC / "cpuinfo").read_text().splitlines() if row.startswith("flags")
    )
    require(
        os.uname().sysname == "Linux"
        and os.uname().machine == "x86_64"
        and CPU <= set(flags.split())
        and [x for _, x in socket.if_nameindex()] == ["lo"]
        and os.statvfs(PROC).f_flag & os.ST_RDONLY,
        "unsupported CPU, network or process namespace",
    )


def table(raw, family, loopback, text, uid):
    header, *rows = raw.splitlines()
    require("local_address" in header and "inode" in header, "invalid TCP table")
    for line in rows:
        f = line.split()
        require(len(f) >= 10 and re.fullmatch("[0-9A-F]{2}", f[3]), "invalid TCP state")
        if f[3] != "0A":
            continue
        ip, port = f[1].split(":")
        require(
            ip == loopback
            and re.fullmatch("[0-9A-F]{4}", port)
            and int(port, 16)
            and f[7] == str(uid)
            and re.fullmatch("[1-9][0-9]*", f[9]),
            "foreign listener address, UID or socket",
        )
        yield {"family": family, "address": f"{text}:{int(port, 16)}", "inode": int(f[9])}


def domain(pid):
    path = PROC / str(pid) / "net"
    interfaces = [
        line.split(":")[0].strip() for line in (path / "dev").read_text().splitlines()[2:]
    ]
    require(interfaces == ["lo"], "unexpected interface")
    for name in ("udp", "udp6"):
        lines = (path / name).read_text().splitlines()
        require(len(lines) == 1 and "local_address" in lines[0], "unexpected UDP endpoint")
    return [
        row
        for family, ip, text in FAMILIES
        for row in table((path / family).read_text(), family, ip, text, os.getuid())
    ]


def descriptor_sockets(pid):
    result = {}
    root = PROC / str(pid) / "fd"
    # listdir's own FD can disappear before readlink in the observer.
    for fd in os.listdir(root):
        try:
            target = os.readlink(root / fd)
        except FileNotFoundError:
            if pid == 1:
                continue
            raise
        if re.fullmatch(r"socket:\[[1-9][0-9]*\]", target):
            result[int(fd)] = target
    return result


def action_listener(pid, task, identity, listener):
    """Reacquire a complete FD snapshot when the active JVM closes a descriptor."""
    for attempt in range(8):
        require(task(pid) == identity, "Bazel process changed during listener check")
        try:
            snapshot = descriptor_sockets(pid)
        except FileNotFoundError:
            if attempt == 7:
                raise
            continue
        require(task(pid) == identity, "Bazel process changed after listener check")
        return f"socket:[{listener['inode']}]" in snapshot.values()
    raise ValueError("unavailable JVM descriptor inventory")


def bindings(app, build, holders, observer, peer, server_pid, address, native=False, service=None):
    require(len(build) == int(server_pid is not None), "unexpected builder listener count")
    if service is None:
        require(not app, "unexpected service listener")
    else:
        require(native and server_pid is not None and app == [service["listener"]]
                and service["pid"] not in (1, peer["ids"][0], server_pid)
                and app[0]["address"] == "127.0.0.1:8080", "wrong development listener")
        endpoint = f"socket:[{app[0]['inode']}]"
        require({pid for pid, fds in holders.items() if endpoint in fds.values()} == {service["pid"]},
                "service listener changed owner")
    for pid, proc in ((1, observer), (peer["ids"][0], peer)):
        endpoint = proc["stdin"]
        expected = [(pid, 0)]
        if native and pid != 1:
            expected.append((pid, 3))
        require(
            sorted(
                (owner, fd)
                for owner, fds in holders.items()
                for fd, value in fds.items()
                if value == endpoint
            )
            == expected,
            "control channel leaked or replaced",
        )
    if native:
        listener = peer["control"]["socket"]
        require(
            sorted(
                (owner, fd)
                for owner, fds in holders.items()
                for fd, value in fds.items()
                if value == listener
            )
            == [(peer["ids"][0], 7)],
            "native control listener leaked or replaced",
        )
    if server_pid is None:
        require(address is None, "command port without a server")
        return None
    (item,) = build
    endpoint = f"socket:[{item['inode']}]"
    require(
        item["address"] == address
        and {pid for pid, fds in holders.items() if endpoint in fds.values()} == {server_pid},
        "different JVM endpoint or owner",
    )
    return item


def native_listener(raw):
    header, *rows = raw.splitlines()
    require("Inode" in header and "Path" in header, "invalid Unix table")
    listeners = []
    for line in rows:
        fields = line.split()
        require(len(fields) >= 7, "invalid Unix socket")
        if fields[3] == "00010000":
            require(
                len(fields) == 8
                and fields[4:6] == ["0001", "01"]
                and re.fullmatch(r"[1-9][0-9]*", fields[6])
                and fields[7] == "/work/broker/control",
                "unexpected native listener",
            )
            listeners.append(f"socket:[{fields[6]}]")
    require(len(listeners) == 1, "wrong local listener count")
    return listeners[0]


def native_descriptors(pid):
    source = PROC / str(pid)
    root = source / "fd"
    unix = native_listener((source / "net/unix").read_text())
    control = Path("/work/broker/control")
    info = control.lstat()
    directory = control.parent.lstat()
    require(
        control.resolve(strict=True) == control
        and stat.S_ISDIR(directory.st_mode)
        and stat.S_IMODE(directory.st_mode) == 0o700
        and stat.S_ISSOCK(info.st_mode)
        and info.st_nlink == 1
        and stat.S_IMODE(info.st_mode) == 0o600
        and info.st_uid == directory.st_uid == os.getuid()
        and info.st_gid == directory.st_gid == os.getgid()
        and os.path.samefile(root / "0", root / "3")
        and os.path.samefile(root / "4", h.NATIVE[0])
        and os.path.samefile(root / "5", source / "ns/mnt")
        and os.path.samefile(root / "6", "/sdk")
        and os.readlink(root / "7") == unix,
        "unexpected native control or custody descriptor",
    )
    for fd in range(3, 8):
        raw = (source / "fdinfo" / str(fd)).read_text()
        (flags,) = re.findall(r"^flags:\s+([0-7]+)$", raw, re.MULTILINE)
        require(int(flags, 8) & os.O_CLOEXEC, "native descriptor survives exec")
    return {
        "socket": unix,
        "device": info.st_dev,
        "inode": info.st_ino,
        "directory": directory.st_ino,
    }


def peer_stdio(pid, native=False, extra=()):
    root = PROC / str(pid) / "fd"
    info = PEER_LOG.lstat()
    require(
        set(os.listdir(root)) == set(map(str, range(8 if native else 3))) | set(map(str, extra))
        and os.path.samefile(root / "1", "/dev/null")
        and stat.S_ISREG(info.st_mode)
        and info.st_nlink == 1
        and info.st_uid == os.getuid()
        and stat.S_IMODE(info.st_mode) == 0o600
        and os.path.samefile(root / "2", PEER_LOG),
        "unexpected peer descriptors",
    )


def peer_cmd(pid, native=False):
    if native:
        return (PROC / str(pid) / "cmdline").read_bytes() == (
            "\x00".join((*h.NATIVE, "")).encode()
        )
    return (PROC / str(pid) / "cmdline").read_bytes() == (
        f"{h.PY}\x00-IBS\x00{h.PEER}\x00".encode()
    )


def peer_task(pid, uid, gid, observer, native=False, *, extra=()):
    peer = h.task(pid, uid, gid)
    require(
        peer["ids"] == [pid]
        and pid > 1
        and peer["parent"] == 0
        and os.getsid(pid) == pid
        and peer_cmd(pid, native)
        and os.path.samefile(PROC / str(pid) / "exe", h.NATIVE[0] if native else h.PY)
        and peer["network"] != observer["network"]
        and peer["mount"] == observer["mount"]
        and peer["pidNamespace"] == observer["pidNamespace"]
        and observer["stdin"] != peer["stdin"],
        "unrelated peer",
    )
    peer_stdio(pid, native, extra)
    if native:
        peer["control"] = native_descriptors(pid)
    return peer


def verify_java(row, peer, pid, image, expected):
    require(
        type(pid) is int
        and pid > 1
        and row["ids"] == [pid]
        and row["parent"] == 1
        and row["network"] == peer["network"]
        and row["mount"] == peer["mount"]
        and row["pidNamespace"] == peer["pidNamespace"]
        and image == expected == JDK,
        "unexpected daemon ancestry, namespace or executable",
    )


def idle_processes(pid, server_pid):
    expected = [1, pid] if server_pid is None else [1, pid, server_pid]
    require(
        len(set(expected)) == len(expected) and h.roster() == sorted(expected),
        "unexpected processes at quiescent boundary",
    )


class Peer:
    def __init__(self, stream, pid, pin):
        from guard import custody

        self.socket, self.pid, self.pin = stream, pid, pin
        self.uid, self.gid = os.getuid(), os.getgid()
        self.owner = h.task(1, self.uid, self.gid)
        self.profile = h.profile(Path("/"), pin)
        self.native = "rustPeer" in self.profile
        self.peer = peer_task(pid, self.uid, self.gid, self.owner, self.native)
        self.custody = custody(Path("/sdk"))
        self.peerfd, self.javafd = os.pidfd_open(pid), None
        self.server = self.reaper = self.status = self.exit_ns = None
        self.complete = False
        self.ticket_guard = self.worker_guard = None
        self.admission = self.check()

    def __enter__(self):
        return self

    def __exit__(self, kind, value, trace):
        if kind is not None and self.ticket_guard is not None:
            self.ticket_guard.abort()
        self.socket.close()
        for fd in (self.peerfd, self.javafd):
            if fd is not None:
                os.close(fd)
        if kind is None:
            require(self.complete, "peer.finish() required")

    def reap(self, pid):
        try:
            self.status = os.waitpid(pid, 0)
        except OSError:
            self.status = (pid, -1)
        self.exit_ns = h.timestamp()

    def workers(self):
        if self.worker_guard is not None:
            from worker_observer import Fleet

            require(self.native and self.ticket_guard is None and type(self.worker_guard) is Fleet
                    and self.worker_guard.peer is self and "worker_observer.py" in self.profile["tools"],
                    "invalid native worker supervision")
        return self.worker_guard

    def verify_identity(self):
        from guard import custody, identity

        identity(self.uid, self.gid)
        guard = self.workers()
        args = {"extra": guard.snapshot()["descriptors"]} if guard is not None else {}
        require(
            not self.complete
            and not select.select([self.peerfd], [], [], 0)[0]
            and self.profile == h.profile(Path("/"), self.pin)
            and self.custody == custody(Path("/sdk"))
            and self.owner == h.task(1, self.uid, self.gid)
            and self.peer == peer_task(self.pid, self.uid, self.gid, self.owner, self.native, **args),
            "operator, peer, controls or SDK changed",
        )

    def idle_workers(self, server_pid):
        guard = self.workers()
        if guard is not None:
            return guard.census(server_pid)
        if self.ticket_guard is None:
            idle_processes(self.pid, server_pid)
            return {}
        from tickets import Fleet

        require(
            type(self.ticket_guard) is Fleet
            and self.ticket_guard.study.peer is self
            and self.ticket_guard.study.pin == self.pin
            and not self.native,
            "invalid ticket ownership",
        )
        workers = self.ticket_guard.snapshot()
        expected = [1, self.pid]
        if server_pid is not None:
            expected.append(server_pid)
        require(not workers or server_pid is not None, "worker without an observed daemon")
        for value in workers.values():
            expected.append(value["identity"]["pid"])
        require(
            len(expected) == len(set(expected)) and sorted(expected) == h.roster(),
            "unexpected process at ticket boundary",
        )
        return workers

    def check(self, *, server_pid=None, address=None, java_sha256=None, watch=None):
        """Check quiescence. Caller independently reads and verifies the server metadata."""
        self.verify_identity()
        if server_pid is None:
            require(address is None and java_sha256 is None, "incomplete server identity")
            if self.reaper is not None:
                self.reaper.join(timeout=10)
                require(self.status == (self.server["pid"], 0), "JVM still live or failed")
        else:
            require(
                type(server_pid) is int
                and server_pid > 1
                and server_pid != self.pid
                and type(address) is str
                and java_sha256 == JDK
                and self.status is None,
                "invalid JVM request",
            )
        if watch is not None:
            require(self.native and self.ticket_guard is None and self.worker_guard is None and server_pid is not None,
                    "unexpected watch peer")
            if self.profile["rustPeer"]["project"] == "admission":
                from admission_run import AdmissionWatch as Watch
            else:
                from rust_reload import Watch

            require(type(watch) is Watch, "unexpected watch peer")

        def actors():
            if watch is not None:
                return watch.boundary(self, server_pid)
            return self.idle_workers(server_pid), None

        workers, service = actors()
        app, build = domain(1), domain(self.pid)
        holders = {pid: descriptor_sockets(pid) for pid in h.roster()}
        listener = bindings(app, build, holders, self.owner, self.peer, server_pid, address,
                            self.native, service)
        live = None
        if listener is not None:
            if self.javafd is None:
                self.javafd = os.pidfd_open(server_pid)
            proc = PROC / str(server_pid)
            task = h.task(server_pid, self.uid, self.gid, control=False)
            image = h.sha(proc / "exe")
            verify_java(task, self.peer, server_pid, image, java_sha256)
            live = {
                "pid": server_pid,
                "task": task,
                "javaSha256": image,
                "listener": listener,
                "exe": os.readlink(proc / "exe"),
            }
            require(
                task == h.task(server_pid, self.uid, self.gid, control=False)
                and not select.select([self.javafd], [], [], 0)[0]
                and (self.server is None or self.server == live),
                "daemon identity changed",
            )
            if self.server is None:
                self.server = live
                self.reaper = threading.Thread(target=self.reap, args=(server_pid,), daemon=True)
                self.reaper.start()
        self.verify_identity()
        require((workers, service) == actors(), "worker or service roster changed")
        require(
            (app, build) == (domain(1), domain(self.pid)), "listener changed during observation"
        )
        checked = {pid: descriptor_sockets(pid) for pid in h.roster()}
        require(
            bindings(app, build, checked, self.owner, self.peer, server_pid, address,
                     self.native, service) == listener,
            "listener holder changed",
        )
        if live is not None:
            require(
                self.status is None and not select.select([self.javafd], [], [], 0)[0],
                "server exited during observation",
            )
        return {
            **self.profile,
            "atNs": h.timestamp(),
            "observer": self.owner,
            "peer": self.peer,
            "serviceListeners": app,
            "buildListeners": build,
            "server": live,
            "javaExit": self.status,
            "javaExitObservedNs": self.exit_ns,
            "custody": self.custody,
            **({"ticketWorkers": workers} if self.ticket_guard is not None else {}),
            **({"workerBoundary": workers} if self.worker_guard is not None else {}),
        }

    def finish(self):
        """Peer must acknowledge shutdown and wait for EOF before exiting successfully."""
        from guard import custody, exclusive, identity

        if self.ticket_guard is not None:
            self.ticket_guard.complete()
        if self.native:
            require(self.server is not None, "native JVM never observed")
            self.check(
                server_pid=self.server["pid"],
                address=self.server["listener"]["address"],
                java_sha256=self.server["javaSha256"],
            )
            self.socket.settimeout(2 * h.WAIT)
            self.socket.sendall(b"Q")
            require(self.socket.recv(2) == b"D", "missing native shutdown acknowledgement")
            if self.workers() is not None:
                self.worker_guard.drained()
                self.worker_guard = None
        before = self.check()
        self.socket.settimeout(h.WAIT)
        self.socket.shutdown(socket.SHUT_WR)
        require(self.socket.recv(1) == b"", "unexpected terminal peer bytes")
        require(select.select([self.peerfd], [], [], h.WAIT)[0], "peer did not exit")
        deadline = time.monotonic() + h.WAIT
        while (PROC / str(self.pid)).exists() and time.monotonic() < deadline:
            time.sleep(0.01)
        exclusive()
        identity(self.uid, self.gid)
        require(
            not domain(1)
            and self.custody == custody(Path("/sdk"))
            and self.profile == h.profile(Path("/"), self.pin)
            and self.owner == h.task(1, self.uid, self.gid),
            "unexpected terminal listener or operator change",
        )
        self.complete = True
        return {
            "drained": before,
            "onlyObserver": True,
            "serverObserved": self.server is not None,
            "atNs": h.timestamp(),
            "peerLogSha256": h.sha(PEER_LOG),
            "releaseCredit": False,
        }


def accept():
    """First action in the dedicated /operator/tools/run.py after the unchanged guard."""
    from guard import custody, exclusive, identity

    _, suite, pin = sys.argv
    uid, gid = os.getuid(), os.getgid()
    require(
        suite in ("endpoint", "domain")
        and sys.argv[0] == "/operator/tools/run.py"
        and os.getppid() == 0
        and os.readlink("/proc/self/exe") == h.PY,
        "wrong observer launch",
    )
    exclusive()
    identity(uid, gid)
    platform()
    custody(Path("/sdk"))
    profile = h.profile(Path("/"), pin)
    require(not domain(1), "preexisting listener")
    stream = h.channel(0)
    stream.sendall(b"G")
    # The native peer cannot start until the launcher finishes measuring
    # the complete SDK. All later transitions retain their original bounds.
    pid = h.receive(stream, b"B", uid, gid, 720 if "rustPeer" in profile else h.WAIT)
    require(pid > 1, "unexpected sibling")
    idle_processes(pid, None)
    stream.sendall(b"S")
    # The final measured module reports readiness after its imports. This
    # prevents a race with Python's temporary source and bytecode descriptors.
    require(h.receive(stream, b"R", uid, gid) == pid, "wrong final peer")
    stream.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 0)
    stream.set_inheritable(False)
    return Peer(stream, pid, pin)
