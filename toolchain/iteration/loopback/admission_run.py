"""Dropped PID 1 only. Use the approved measurement clock with the sealed native peer."""

import os
import time
from pathlib import Path

import admission_profile as profile
import handoff
import handoff_observer as observer
import hostcost
import probe as p
import rust_receipts as rr
import rust_run as strict
from admission_review import generated
from capture import now, save
from observe import Clock
from probes import native, require, sha
from scenarios import Exercise
from subjects import (
    APP,
    BINARY,
    CONTROLS,
    GUEST,
    SDK,
    direct,
    encode,
    files,
    identity,
    read,
    write,
)


def cli(process, launch, plan):
    """The measured CLI uses the original session, exact arguments and a private stdout pipe."""
    pid = process.child.pid
    proc = Path("/proc", str(pid))

    def actor():
        return handoff.task(pid, os.getuid(), os.getgid(), control=False)

    task = actor()
    require(
        process.child.returncode is None and launch["pid"] == pid == os.getsid(pid)
        and task["parent"] == 1 and task["ids"] == [pid]
        and task["network"] == handoff.network(Path("/proc/1"))
        and os.path.samefile(proc / "exe", BINARY) and sha(proc / "exe") == plan["cliSha256"]
        and os.path.samefile(proc / "cwd", GUEST)
        and (proc / "cmdline").read_bytes() == "\x00".join([*process.argv, ""]).encode()
        and os.path.samefile(proc / "fd/0", "/dev/null")
        and os.path.samefile(proc / "fd/1", process.child.stdout.fileno())
        and os.path.samefile(proc / "fd/2", process.folder / "stderr")
        and actor() == task, "unexpected installed Admission CLI",
    )
    return task


def service(expected):
    """Snapshot the unique app listener on both sides of the discriminating request."""
    pid = expected["pid"]
    task = handoff.task(pid, os.getuid(), os.getgid(), control=False)
    [listener] = observer.domain(1)
    sock = f"socket:[{listener['inode']}]"
    require(
        task["ids"] == [pid] and task["parent"] == expected["parent"]
        and task["network"] == handoff.network(Path("/proc/1")) and os.getsid(pid) == expected["session"]
        and listener["address"] == "127.0.0.1:8080"
        and sock in observer.descriptor_sockets(pid).values()
        and os.path.samefile(Path("/proc", str(pid), "exe"), expected["path"]),
        "misattributed service or listener",
    )
    return {"task": task, "listener": listener}


class AdmissionWatch:
    """This exact type is admitted only alongside the fixed dev plan and sibling JVM."""

    def __init__(self, clock, reply):
        self.clock, self.reply = clock, reply

    def boundary(self, peer, server_pid):
        from rust_reload import service

        clock = self.clock
        require(
            peer is clock.peer and peer.pin == clock.pin and clock.subjects.mode == "dev"
            and sha(CONTROLS / "plan.json") == clock.pin
            and profile.enrolled(clock.plan, direct(CONTROLS, "experiment.txt").read_bytes()) == "dev"
            and clock.launch["task"] == cli(clock.current, clock.launch, clock.plan),
            "different development observer or command",
        )
        expected = [1, peer.pid, server_pid, clock.launch["pid"]]
        live = None
        if clock.view != "broken":
            live = service(self.reply, clock.launch["pid"], project=profile.PROJECT)
            expected.append(live["pid"])
        require(len(expected) == len(set(expected)) and sorted(expected) == handoff.roster(),
                "unexpected development guest process")
        return {"watcher": clock.launch["task"]}, live


class Live(Clock):
    """Leave the original start, first discriminating HTTP and terminal boundaries intact."""

    def __init__(self, folder, subject, peer, plan, pin, server):
        super().__init__(folder, subject, live=True)
        self.peer, self.plan, self.pin, self.server = peer, plan, pin, server
        self.private = GUEST / "cache/proven" / identity([str(APP), subject.lock])
        self.previous, self.chronicle, self.history = [], {}, {}
        self.seen, self.runtime = set(), None

    def run(self, name, args, grant=None):
        proc = super().run(name, args, grant)
        args = ["dev"] if self.subjects.mode == "dev" else ["prove", "--strict"]
        require(proc.argv == [str(BINARY), *args, "--app", str(APP), "--json"]
                and proc.env == strict.ENV and proc.cwd == GUEST, "unrelated CLI request")
        self.current = proc
        return proc

    def event(self, expected, observe):
        def measured():
            first = expected["kind"] == "http" and expected["folder"].endswith("/0")
            if first:
                before = service(expected["expected"])
            item = observe()
            if first:
                require(before == service(expected["expected"]), "service replaced during response")
                item["service"] = before
            if expected["kind"] == "spawn":
                try:
                    item["task"] = cli(self.current, item, self.plan)
                    self.launch = item
                except BaseException:
                    self.current.child.kill()
                    self.current.child.wait()
                    raise
            if expected["kind"] == "save":
                self.saved = item
            return item

        return super().event(expected, measured)

    def instant(self, name):
        stamp = super().instant(name)
        if name.startswith("checked-"):
            require(name == "checked-" + self.view and self.view not in self.history, "repeated boundary")
            self.inspect(stamp)
        return stamp

    def inspect(self, stamp):
        """Post-window, before any strict HTTP launch, new source edit or server retirement."""
        view, subject = self.view, self.subjects
        step = self.steps[-1]
        reply = read(direct(self.root, step["file"]), step["sha256"])
        watch = AdmissionWatch(self, reply) if subject.mode == "dev" else None
        start = self.launch["startNs"] if view == "baseline" else self.saved["atNs"]
        wall = max(self.launch["utcNs"], self.saved["utcNs"])
        physical = {
            "task": self.launch["task"], "receivedNs": step["receivedNs"],
            "startNs": start, "stopNs": stamp, "elapsedNs": stamp - start,
            "wallStartNs": wall, "wallStopNs": step["receivedUtcNs"],
        }
        folder = p.RESULT / view
        folder.mkdir(mode=0o700)
        roles = ["graph", "upstream", "program"] if view == "baseline" else ["graph", "program"]
        self.previous, rows = rr.collect(self.previous, roles)
        self.endpoint = strict.check_rows(
            self.peer, self.server, rows, physical, self.plan, self.pin, view, watch=watch,
        )
        run = strict.prove(
            view, reply, subject.sources[view], subject.source_id(view), self.private, self.seen,
            watcher=watch is not None, project=subject.name,
        )
        generated(run / "generated/app", view)
        self.runtime, graph = rr.actions(view, rows, self.runtime, run, project=subject.name)
        record = direct(rr.CHRONICLE, rows[-1]["invocation"] + ".json")
        read(record)
        self.chronicle[record.name] = sha(record)
        require(files(rr.CHRONICLE) == self.chronicle, "unexpected or changed chronicle")
        self.history[view] = {
            "physical": physical, "runId": reply["runId"], "invocationId": reply["invocationId"],
            "sha256": reply["sha256"], "snapshot": reply["snapshot"], "result": reply["result"],
            "graph": graph, "server": self.endpoint, "commands": [row["invocation"] for row in rows],
            "chronicleSha256": self.chronicle[record.name], "observerDoneNs": now(),
        }
        write(folder / "observed.json", self.history[view])


def experiment(peer, plan, pin, server):
    tools = Path(__file__).absolute().parent
    require(
        os.getpid() == 1 and os.getuid() and os.getgid() and peer.native and peer.pin == pin
        and tools == Path("/operator/tools") and files(tools) == plan["loopbackProbe"]["tools"]
        and all(os.statvfs(root).f_flag & os.ST_RDONLY for root in (SDK, CONTROLS))
        and encode(read(direct(CONTROLS, "plan.json"), pin)) == encode(plan),
        "not the enrolled sealed hosted observer",
    )
    subject = profile.subject(CONTROLS, pin, SDK / "sdk.lock.json", SDK / "share",
                              p.COMPILER, hostcost.BAZEL)
    require(native(BINARY) == subject.cli and subject.environment(None) == strict.ENV,
            "different installation or execution environment")
    strict.empty()
    (GUEST / "tmp").mkdir(mode=0o700)
    require(not files(GUEST) and not list(Path("/tmp").iterdir()), "unexpected prepared work")
    peer.check()
    root = p.RESULT / "timing"
    root.mkdir(mode=0o700)
    for name in subject.documents:
        target = root / "documents" / name
        target.parent.mkdir(parents=True, exist_ok=True)
        save(target, direct(SDK / "share", name).read_bytes())
    require(files(root / "documents") == subject.documents, "changed policy documents")
    clock = Live(root, subject, peer, plan, pin, server)
    session = {
        "format": profile.FORMAT, "planSha256": pin, "signed": False, "releaseCredit": False,
        "startedNs": now(), "startedUtcNs": time.time_ns(), "suite": subject.suite,
        "documents": subject.documents, "operatorFiles": files(tools), "initial": files(GUEST),
    }
    try:
        measured = Exercise(clock, APP, subject.suite).measure()
        write(root / "measured.json", measured)
        session.update(eventsSha256=measured["eventsSha256"], measuredSha256=sha(root / "measured.json"))
        peer.check(**clock.endpoint)
    finally:
        session.update(finishedUtcNs=time.time_ns(), finishedNs=now())
        write(root / "session.json", session)
    drain = peer.finish()
    write(p.RESULT / "drain.json", drain)
    rr.collect(clock.previous, [])
    require(files(rr.CHRONICLE) == clock.chronicle, "changed chronicle during shutdown")
    last = read(direct(rr.REQUESTS / clock.previous[-1][0], "command.json"))
    rr.shutdown(drain, last["server"])
    write(p.RESULT / "findings.json", {
        "format": profile.FORMAT, "releaseCredit": False, "signed": False,
        "planSha256": pin, "sessionSha256": sha(root / "session.json"),
        "history": clock.history, "requests": clock.previous, "chronicle": clock.chronicle,
    })
