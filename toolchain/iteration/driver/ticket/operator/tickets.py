"""Private PID 1 pipes for the separately measured, closed Hello projection.

There are no user arguments, stored credentials or external endpoints. An
execution remains pending until the current Rust driver and the independent
observer both accept its receipt and the current Bazel trial is complete.
"""

import contextlib
import os
import re
import select
import stat
import subprocess
import threading
import time
import uuid
from pathlib import Path

import actions as a
import roster as r

require = r.require
IDLE = a.ROOT / "lanes"
BASE = a.BAZEL / "ec754d40a506e7809bd8b5ea8888a4f2"
SESSION = "--proven-session-v2"
PROJECTION = "1bd89fae7f66ba9bbeed51c9d4d02cd785ed9648fa42427eade75acb5647c42f"
MAX_ERROR = 512 * 1024
TIMEOUT = 340


def fingerprint(obj):
    return r.sha(r.encode(obj))


def route(phase, role):
    if not role:
        return None
    require(role in r.ROLES, "unregistered worker role")
    if phase == "control":
        return None
    require(phase != "broken" or role != "hello.verdict", "broken view cannot run a verdict")
    return {"cold": (1, 1), "changed": (1, 2), "broken": (1, 3), "repair": (2, 1)}[phase]


def ticket_command(table, phase, role):
    require(role in r.ROLES and phase in ("cold", "repair"))
    [row] = [
        row
        for row in table["views"][phase]["actions"]
        if row["action"] and row["action"]["role"] == role
    ]
    words = table["commands"][row["command"]]
    require(
        words[0] == r.DRIVER
        and fingerprint(words) == row["action"]["argvSha256"] == row["command"]
        and row["action"]["primary"] == r.APP + role
        and words[1] == r.PILOT[role][0]
        and words[words.index("--output") + 1] == r.APP + role
        and ("--tests" in words) == (role == "hello.tests.theorem"),
        "different named ticket command",
    )
    return [str(a.COMPILER), SESSION, *words[1:]], row["command"]


def number(cwd):
    match = re.fullmatch(
        re.escape(str(BASE)) + r"/sandbox/processwrapper-sandbox/([1-9][0-9]{0,9})/execroot/_main",
        cwd,
    )
    require(match and int(match[1]) < 2**32, "unregistered sandbox")
    return int(match[1])


def request_for(permit, meta):
    role = permit["scope"]["role"]
    generation, ticket = route(permit["phase"], role)
    hello = permit["hello"]
    require(re.fullmatch(r"[a-f0-9]{64}", hello["nonce"]))
    return {
        "kind": "activate",
        "permitSha256": fingerprint(permit),
        "nonce": hello["nonce"],
        "generation": generation,
        "ticket": ticket,
        "sandbox": number(hello["cwd"]),
        "device": meta.st_dev,
        "inode": meta.st_ino,
    }


def frame(kind, request):
    require(kind in (b"PA", b"PG", b"PV", b"PF") and 1 <= request["ticket"] <= 7)
    return kind + bytes([2, request["ticket"]]) + bytes.fromhex(request["nonce"])


def entry(request):
    return (
        bytes([request["ticket"]])
        + request["sandbox"].to_bytes(4, "big")
        + bytes.fromhex(request["nonce"])
    )


def same_held(fd, cwd):
    m = a.direct(cwd)
    held = os.fstat(fd)
    require(
        stat.S_ISDIR(m.st_mode) and a.owner(m) and os.path.samestat(held, m), "replaced sandbox"
    )


def pipe_key(stream):
    fd = stream.fileno()
    m = os.fstat(fd)
    require(
        not os.get_inheritable(fd)
        and stat.S_ISFIFO(m.st_mode)
        and os.readlink(a.PROC / "1/fd" / str(fd)) == f"pipe:[{m.st_ino}]",
        "wrong owner pipe",
    )
    return m.st_ino


def check_executable():
    folder = a.direct(a.COMPILER.parent)
    program = a.direct(a.COMPILER)
    require(
        (folder.st_uid, folder.st_gid, folder.st_mode) == (0, 0, 0o40755)
        and (program.st_uid, program.st_gid, program.st_mode, program.st_nlink)
        == (0, 0, 0o100555, 1)
        and list(a.COMPILER.parent.iterdir()) == [a.COMPILER]
        and r.sha(a.read(a.COMPILER, 512 << 20, False)) == r.COMPILER
        and r.sha(a.read(a.INPUT / "worker", 512 << 20, False)) == r.COMPILER
        and r.sha(a.read(a.ORIGINAL, 512 << 20)) == a.PRISTINE,
        "different projected or pristine compiler",
    )
    return a.stamp(program, r.COMPILER)


def bounded_read(stream, limit):
    try:
        return os.read(stream.fileno(), limit)
    except BlockingIOError:
        return None


def wait_io(out, err, client, until, deadline):
    """Read exactly one response or demand EOF, while collecting raw stderr."""
    message = bytearray()
    errors = bytearray()
    watched = [out, err]
    while watched:
        require(time.monotonic() < deadline, "worker timeout")
        wait = watched + ([client] if client is not None else [])
        ready = select.select(wait, [], [], min(0.2, max(0, deadline - time.monotonic())))[0]
        require(client is None or client not in ready, "lost or premature client message")
        for stream in ready:
            data = bounded_read(stream, 65536)
            if data is None:
                continue
            if data == b"":
                require(
                    stream is err or until == 0 or len(message) == until,
                    "worker closed without a valid receipt",
                )
                watched.remove(stream)
                continue
            if stream is err:
                errors.extend(data)
                require(len(errors) <= MAX_ERROR, "diagnostic too large")
            else:
                message.extend(data)
                require(len(message) <= until, "unsolicited worker output")
        if until > 0 and len(message) == until:
            while True:
                data = bounded_read(err, 65536)
                if not data:
                    break
                errors.extend(data)
                require(len(errors) <= MAX_ERROR)
            break
    require(len(message) == until, "incomplete response")
    return bytes(message), bytes(errors)


def between(task, cwd, held):
    """Keep distinct evidence for a failed idle or entered boundary."""
    at = task / "cwd"
    require(os.readlink(at) == str(cwd), "compiler working directory name drift")
    require(os.path.samestat(at.stat(), os.fstat(held)), "compiler directory inode drift")
    require((task / "children").read_text().strip() == "", "retained compiler child")
    numbers = sorted(os.listdir(task / "fd"), key=int)
    if numbers != ["0", "1", "2"]:
        # Never read the files. Report only sanitized, bounded identities from the
        # enrolled worker's own namespace. A transient disappearance also fails.
        details = []
        for n in numbers[:12]:
            try:
                target = os.readlink(task / "fd" / n)
            except FileNotFoundError:
                target = "closed"
            if not (re.fullmatch(r"(?:pipe|socket):\[[0-9]+\]|anon_inode:\[[a-z_-]+\]|closed", target)
                    or re.fullmatch(r"/(?:work|sdk)/[A-Za-z0-9_.+/'-]{1,512}(?: \(deleted\))?", target)):
                target = "other:" + r.sha(os.fsencode(target))
            details.append((n, target))
        raise ValueError(f"compiler descriptors tid={task.name} count={len(numbers)} {details!r}")


def identity(process, pidfd, owner, argv, session, cwd, held, program):
    import handoff_observer as h

    pid = process.pid
    proc = a.PROC / str(pid)
    require(
        os.getpid() == 1
        and os.getppid() == 0
        and os.getsid(pid) == pid == os.getpgid(pid)
        and process.poll() is None
        and not select.select([pidfd], [], [], 0)[0],
        "lost worker",
    )
    row = h.h.task(pid, os.getuid(), os.getgid(), control=False)
    require(
        row["parent"] == 1
        and row["ids"] == [pid]
        and all(row[k] == owner[k] for k in ("network", "mount", "pidNamespace"))
        and os.path.samefile(proc / "ns/user", a.PROC / "1/ns/user")
        and os.readlink(proc / "exe") == str(a.COMPILER)
        and os.path.samefile(proc / "exe", a.COMPILER)
        and a.stamp(a.direct(a.COMPILER), r.COMPILER) == program
        and (proc / "cmdline").read_bytes() == ("\0".join(argv) + "\0").encode()
        and (proc / "environ").read_bytes() == f"GLIBC_TUNABLES={r.TUNING}\0".encode(),
        "different session image, parent, credentials or command",
    )
    pipes = [pipe_key(stream) for stream in (process.stdin, process.stdout, process.stderr)]
    require(len(set(pipes)) == 3)
    roots = list((proc / "task").iterdir())
    require(len(roots) == 2 and proc / "task" / str(pid) in roots, "not between worker steps")
    [other] = [int(p.name) for p in roots if p.name != str(pid)]
    for task in roots:
        h.h.status(task, os.getuid(), os.getgid())
        between(task, cwd, held)
        for fd, pipe in enumerate(pipes):
            require(os.readlink(task / "fd" / str(fd)) == f"pipe:[{pipe}]", "wrong worker pipes")
    same_held(held, cwd)
    require(
        not select.select([pidfd, process.stdout, process.stderr], [], [], 0)[0]
        and row == h.h.task(pid, os.getuid(), os.getgid(), control=False),
        "worker changed at boundary",
    )
    return {
        "pid": pid,
        "start": row["start"],
        "thread": other,
        "session": session,
        "pipes": pipes,
        "ownerFds": [stream.fileno() for stream in (process.stdin, process.stdout, process.stderr)],
        "device": program["device"],
        "inode": program["inode"],
        "compilerSha256": r.COMPILER,
        "argvSha256": fingerprint(argv),
    }


class Lane:
    def __init__(self, fleet, phase, role):
        self.fleet = fleet
        self.role = role
        self.generation, _ = route(phase, role)
        self.argv, self.key = ticket_command(fleet.study.table, phase, role)
        self.session = str(uuid.uuid4())
        self.ticket = 0
        self.lock = threading.Lock()
        self.process = None
        self.pidfd = None
        self.home = IDLE / role
        self.idle = os.open(self.home, os.O_NOFOLLOW | os.O_DIRECTORY | os.O_RDONLY)
        self.started = time.monotonic_ns()
        self.seen = None
        self.terminal = None

    def launch(self):
        require(not self.process and os.getpid() == 1)
        a.directory(self.home, True)
        require(not any(self.home.iterdir()), "foreign idle data")
        self.process = subprocess.Popen(
            self.argv,
            cwd=self.home,
            env={"GLIBC_TUNABLES": r.TUNING},
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            bufsize=0,
            start_new_session=True,
            close_fds=True,
        )
        self.pidfd = os.pidfd_open(self.process.pid)
        for fd in (self.process.stdout, self.process.stderr):
            os.set_blocking(fd.fileno(), False)
        self.seen = self.check(self.home, self.idle, settle=True)

    def check(self, path, held, settle=False):
        proc = self.process
        if settle:
            # The launcher joins the CLI thread. Earlier pool children must
            # disappear before the next request can enter its sandbox.
            deadline = time.monotonic() + 3
            while len(os.listdir(a.PROC / str(proc.pid) / "task")) != 2:
                require(proc.poll() is None and time.monotonic() < deadline, "worker did not join")
                time.sleep(0.005)
        view = identity(
            proc,
            self.pidfd,
            self.fleet.study.peer.owner,
            self.argv,
            self.session,
            path,
            held,
            self.fleet.program,
        )
        require(self.seen is None or self.seen == view, "worker identity changed")
        require(not any(self.home.iterdir()), "retained idle file")
        return view

    def close(self, status, errors=b""):
        proc = self.process
        deadline = time.monotonic() + 10
        if status == 0:
            self.check(self.home, self.idle)
            require(proc.stdin.write(b"\0") == 1)
        proc.stdin.close()
        _, tail = wait_io(proc.stdout, proc.stderr, None, 0, deadline)
        combined = errors + tail
        code = proc.wait(timeout=10)
        require(
            code == status
            and len(combined) <= MAX_ERROR
            and (status == 1 or not combined)
            and select.select([self.pidfd], [], [], 0)[0]
            and not any(self.home.iterdir()),
            "wrong terminal status",
        )
        self.terminal = {
            "exit": code,
            "stderrSha256": r.sha(combined),
            "stderrBytes": len(combined),
            "requests": self.ticket,
            "stoppedNs": time.monotonic_ns(),
        }
        self.release()
        return combined

    def release(self):
        if self.process is not None:
            proc = self.process
            if proc.poll() is None:
                proc.kill()
            proc.wait(timeout=10)
            for stream in (proc.stdin, proc.stdout, proc.stderr):
                stream.close()
            self.process = None
        if self.pidfd is not None:
            os.close(self.pidfd)
            self.pidfd = None
        if self.idle is not None:
            os.close(self.idle)
            self.idle = None

    def execute(self, permit, channel, confirm):
        require(self.lock.acquire(blocking=False), "duplicate role")
        try:
            return self.step(permit, channel, confirm)
        finally:
            self.lock.release()

    def step(self, permit, channel, confirm):
        cwd = Path(permit["hello"]["cwd"])
        scope = permit["scope"]
        require(
            self.process is not None
            and not self.terminal
            and scope["argvSha256"] == self.key
            and self.role == scope["role"],
            "wrong or retired lane",
        )
        request = a.receive(channel)
        with contextlib.ExitStack() as stack:
            held = os.open(cwd, os.O_NOFOLLOW | os.O_DIRECTORY | os.O_RDONLY)
            stack.callback(os.close, held)
            expected = request_for(permit, os.fstat(held))
            require(
                r.encode(request) == r.encode(expected)
                and request["ticket"] == self.ticket + 1 <= 7
                and request["generation"] == self.generation,
                "stale worker transaction",
            )
            same_held(held, cwd)
            confirm()
            self.check(self.home, self.idle)
            self.ticket = request["ticket"]
            proc = self.process
            token = entry(request)
            activated = time.monotonic_ns()
            deadline = time.monotonic() + TIMEOUT
            require(proc.stdin.write(token) == len(token), "short worker request")
            reply, diagnostic = wait_io(proc.stdout, proc.stderr, channel, 36, deadline)
            require(reply == frame(b"PA", request) and not diagnostic, "invalid entry response")
            current = self.check(cwd, held)
            entered = {
                "kind": "entered",
                "requestSha256": fingerprint(request),
                "identity": current,
                "answer": reply.hex(),
            }
            a.send(channel, entered)
            go = a.receive(channel)
            require(
                r.encode(go)
                == r.encode(
                    {
                        "kind": "execute",
                        "enterSha256": fingerprint(entered),
                        "nonce": request["nonce"],
                    }
                ),
                "driver did not release this transaction",
            )
            self.check(cwd, held)
            confirm()
            if permit["seed"]:
                a.snapshot(a.SEEDS / permit["seed"]["build"], permit["seed"])
            same_held(held, cwd)
            message = frame(b"PG", request)
            started = time.monotonic_ns()
            wall = time.time_ns()
            require(
                started > activated
                and time.monotonic() < deadline
                and proc.stdin.write(message) == len(message),
                "short execution request",
            )
            reply, errors = wait_io(proc.stdout, proc.stderr, channel, 36, deadline)
            if reply == frame(b"PV", request):
                code = 0
                self.check(self.home, self.idle, settle=True)
            elif reply == frame(b"PF", request):
                code = 1
                errors = self.close(1, errors)
            else:
                raise ValueError("foreign worker receipt")
            same_held(held, cwd)
            confirm()
            stop = time.monotonic_ns()
            result = {
                "kind": "returned",
                "goSha256": fingerprint(go),
                "exit": code,
                "answer": reply.hex(),
                "stderrHex": errors.hex(),
                "process": {
                    "pid": current["pid"],
                    "start": current["start"],
                    "observedImage": True,
                    "startNs": wall,
                    "stopNs": time.time_ns(),
                    "elapsedNs": stop - started,
                    "compiler": str(a.COMPILER),
                    "compilerSha256": r.COMPILER,
                },
            }
            trace = {"request": request, "entered": entered, "go": go, "result": result}
            # Forward the original diagnostic before applying the expected
            # view's status check. A mismatch poisons all remaining turns.
            a.send(channel, result)
            require(
                code == scope["exit"]
                and (
                    code == 0
                    or (b"app/proofs/Lib.antt:9:41" in errors and b"this hole needs " in errors)
                ),
                "unexpected proof error",
            )
            self.fleet.journal[self.session]["steps"].append(
                {
                    "enteredNs": activated,
                    "releasedNs": started,
                    "stopNs": stop,
                    "traceSha256": fingerprint(trace),
                    "stderrSha256": r.sha(errors),
                    "exit": code,
                    "nonce": request["nonce"],
                    "build": permit["build"],
                    "phase": permit["phase"],
                }
            )
            return trace


class Fleet:
    def __init__(self, study):
        require(os.getpid() == 1 and not study.peer.native and study.peer.ticket_guard is None)
        self.study = study
        require(a.PROJECTION == PROJECTION and "tickets.py" in study.peer.profile["tools"])
        self.program = check_executable()
        self.lanes = {}
        self.journal = {}
        self.completed = []
        self.active = None
        self.poisoned = False
        a.create(IDLE)
        for role in r.ROLES:
            a.create(IDLE / role)
        study.peer.ticket_guard = self

    def begin(self, phase):
        require(
            not self.poisoned and self.active is None and phase == r.PHASES[len(self.completed)],
            "out of order",
        )
        self.active = phase
        if phase in ("cold", "repair"):
            require(not self.lanes and self.program == check_executable())
            for role in r.ROLES:
                lane = Lane(self, phase, role)
                self.lanes[role] = lane
                lane.launch()
                require(lane.session not in self.journal)
                self.journal[lane.session] = {
                    "generation": lane.generation,
                    "role": role,
                    "identity": lane.seen,
                    "argv": lane.argv,
                    "startedNs": lane.started,
                    "steps": [],
                }
        require(
            set(self.lanes) == (set() if phase == "control" else set(r.ROLES)), "missing worker(s)"
        )

    def exchange(self, permit, channel, confirm):
        role = permit["scope"]["role"]
        require(self.active == permit["phase"] and not self.poisoned)
        if route(self.active, role) is None:
            return None
        return self.lanes[role].execute(permit, channel, confirm)

    def end(self, phase):
        require(self.active == phase and not self.poisoned)
        for role, lane in self.lanes.items():
            require(not lane.lock.locked())
            target = route(
                "changed" if phase == "broken" and role == "hello.verdict" else phase, role
            )
            require(target == (lane.generation, lane.ticket), "missing ticket")
            if phase == "broken" and role != "hello.verdict":
                require(
                    lane.terminal is not None
                    and lane.terminal["exit"] == 1
                    and lane.process is None
                )
            elif phase in ("broken", "repair"):
                lane.close(0)
            else:
                lane.check(lane.home, lane.idle)
            if lane.terminal is not None:
                self.journal[lane.session]["terminal"] = lane.terminal
        if phase in ("broken", "repair"):
            self.lanes = {}
        self.completed.append(phase)
        self.active = None

    def snapshot(self):
        require(self.active is None and not self.poisoned and self.study.peer.ticket_guard is self)
        result = {}
        for role, lane in self.lanes.items():
            require(not lane.lock.locked() and lane.terminal is None)
            data = lane.check(lane.home, lane.idle)
            result[role] = {"identity": data, "number": lane.ticket, "generation": lane.generation}
        require({p.name for p in IDLE.iterdir()} == set(r.ROLES))
        for role in r.ROLES:
            a.directory(IDLE / role, True)
            require(not any((IDLE / role).iterdir()))
        return result

    def complete(self):
        require(
            not self.lanes
            and not self.poisoned
            and self.active is None
            and tuple(self.completed) == r.PHASES
            and len(self.journal) == 6
            and all("terminal" in item for item in self.journal.values()),
            "unretired workers",
        )
        require(self.snapshot() == {})
        audit(self.study, self.journal)
        return self.journal

    def abort(self):
        self.poisoned = True
        with contextlib.ExitStack() as stack:
            for lane in self.lanes.values():
                stack.callback(lane.release)


def verify_step(permit, identity, step, record):
    """Check the complete transaction against a measured session and phase."""
    from types import SimpleNamespace

    trace = record["ticket"]
    req = trace["request"]
    require(
        type(req["device"]) is int
        and req["device"] > 0
        and type(req["inode"]) is int
        and req["inode"] > 0
    )
    meta = SimpleNamespace(st_dev=req["device"], st_ino=req["inode"])
    expected = request_for(permit, meta)
    entered = {
        "kind": "entered",
        "requestSha256": fingerprint(expected),
        "identity": identity,
        "answer": frame(b"PA", expected).hex(),
    }
    go = {"kind": "execute", "enterSha256": fingerprint(entered), "nonce": expected["nonce"]}
    proc = record["receipt"]["process"]
    code = permit["scope"]["exit"]
    errors = bytes.fromhex(trace["result"]["stderrHex"])
    reply = {
        "kind": "returned",
        "goSha256": fingerprint(go),
        "process": proc,
        "exit": code,
        "answer": frame(b"PF" if code else b"PV", expected).hex(),
        "stderrHex": errors.hex(),
    }
    require(
        r.encode(trace)
        == r.encode({"request": expected, "entered": entered, "go": go, "result": reply})
        and proc["observedImage"] is True
        and proc["pid"] == identity["pid"]
        and proc["start"] == identity["start"]
        and len(errors) <= MAX_ERROR
        and (not code or (b"app/proofs/Lib.antt:9:41" in errors and b"this hole needs " in errors)),
        "different ticket, worker or outcome",
    )
    require(
        step["phase"] == permit["phase"]
        and step["build"] == permit["build"]
        and step["exit"] == code
        and step["nonce"] == expected["nonce"]
        and step["traceSha256"] == fingerprint(trace)
        and step["stderrSha256"] == r.sha(errors)
        and record["startNs"]
        <= step["enteredNs"]
        < step["releasedNs"]
        < step["stopNs"]
        <= record["endNs"]
        and step["stopNs"] - step["releasedNs"] == proc["elapsedNs"],
        "disconnected session step",
    )
    a.validate_done(permit, record["receipt"], trace)
    return errors


def audit(study, journal):
    """The live owner already enforced these steps. Never ingest this journal as a grant."""
    pairs = set()
    processes = set()
    retired = []
    replacements = []
    for session, entry in journal.items():
        generation = entry["generation"]
        role = entry["role"]
        require(generation in (1, 2) and role in r.ROLES and (generation, role) not in pairs)
        pairs.add((generation, role))
        phases = ["repair"] if generation == 2 else ["cold", "changed"]
        if generation == 1 and role != "hello.verdict":
            phases.append("broken")
        identity = entry["identity"]
        origin = (identity["pid"], identity["start"])
        argv, key = ticket_command(study.table, phases[0], role)
        require(
            origin not in processes
            and a.valid_uuid(session) == identity["session"]
            and entry["argv"] == argv
            and identity["argvSha256"] == fingerprint(argv)
            and identity["compilerSha256"] == r.COMPILER
            and [row["phase"] for row in entry["steps"]] == phases,
            "wrong session sequence",
        )
        processes.add(origin)
        previous = entry["startedNs"]
        for step in entry["steps"]:
            phase = step["phase"]
            folder = a.RECEIPTS / phase
            state = study.history[phase]
            raw = a.read(folder / "accepted.json")
            data = a.read(folder / (key + ".json"))
            require(
                r.sha(raw) == state["receiptSha256"] and r.parse(raw)["actions"][key] == r.sha(data)
            )
            record = r.parse(data)
            scope = a.scopes(study.table, phase)[key]
            permit = a.decision(phase, state["build"], record["hello"], scope, study.history)
            require(record["seed"] == permit["seed"] and previous < step["enteredNs"])
            errors = verify_step(permit, identity, step, record)
            previous = step["stopNs"]
        terminal = entry["terminal"]
        refused = phases[-1] == "broken"
        diagnostic = errors if refused else b""
        exit_ns = terminal["stoppedNs"]
        require(
            terminal["requests"] == len(phases)
            and terminal["exit"] == int(refused)
            and terminal["stderrSha256"] == r.sha(diagnostic)
            and terminal["stderrBytes"] == len(diagnostic)
            and (step["releasedNs"] < exit_ns <= previous if refused else previous < exit_ns),
            "wrong session termination",
        )
        if generation == 1:
            retired.append(exit_ns)
        else:
            replacements.append(entry["startedNs"])
    require(len(pairs) == 6 and max(retired) < min(replacements), "repair skipped full retirement")
