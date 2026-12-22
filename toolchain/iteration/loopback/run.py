"""Independent loopback/broker commissioning. No application or release result."""

import os
import re
import sys
import time
import uuid
from contextlib import nullcontext
from pathlib import Path

sys.path.insert(0, str(Path(__file__).absolute().parent))
import handoff_observer as handoff
import hostcost
import probe as p
from probes import native, parse, require, sha


def read_value(path):
    identity = path.lstat()
    require(
        identity.st_uid == os.getuid()
        and identity.st_nlink == 1
        and path.resolve(strict=True) == path
        and path.is_file()
        and 0 < identity.st_size <= 96,
        "unexpected server file " + path.name,
    )
    return path.read_bytes().decode("ascii").removesuffix("\n")


def server(home, start):
    """Only public endpoint metadata. Do not copy Bazel's private RPC files."""
    [location] = home.glob(".cache/bazel/*/*/server/command_port")
    base = location.parent
    value = read_value(location)
    pid = read_value(base / "server.pid.txt")
    endpoint = re.fullmatch(r"(?:127\.0\.0\.1|\[::1\]):([1-9][0-9]{0,4})", value)
    require(
        endpoint
        and 0 < int(endpoint[1]) <= 65535
        and re.fullmatch("[1-9][0-9]*", pid)
        and pid == str(start["serverPid"])
        and start["workspaceDirectory"] == start["workingDirectory"] == str(p.MODULE)
        and start["buildToolVersion"] == "9.3.1",
        "unexpected daemon address or identity",
    )
    return {"address": value, "server_pid": int(pid), "java_sha256": handoff.JDK}


class Operator:
    """Supply the existing measurement reader with one remote command method."""

    def __init__(self, linked, schedule=None):
        import peer as wire

        if schedule is None:
            schedule = wire.SCHEDULE
        require(schedule in (wire.CHAIN, wire.SCHEDULE, wire.PILOT), "unexpected schedule")
        self.schedule = schedule
        self.study = None
        self.peer = linked
        self.completed = []
        self.invocations = set()
        self.address = None

    def __getattr__(self, name):
        return getattr(p, name)

    def run(self, name, argv, cwd):
        import peer as wire

        index = len(self.completed)
        require(name == self.schedule[index] and cwd == p.MODULE, "unexpected caller")
        final = name == "shutdown"
        if final:
            invocation = uuid.UUID(int=0)
        else:
            [item] = [arg for arg in argv if arg.startswith("--invocation_id=")]
            invocation = uuid.UUID(item.split("=", 1)[1])
        require(
            invocation not in self.invocations
            and argv == wire.command(index, invocation, self.schedule),
            "different client invocation",
        )
        self.invocations.add(invocation)
        frame = bytes([index]) + invocation.bytes
        channel = self.peer.socket
        limit = 990 if name in ("cold", "upstream", "baseline") else 390
        pilot = self.schedule == wire.PILOT
        require(pilot == (self.study is not None), "unbound pilot schedule")
        channel.settimeout(2430 if pilot and name == "cold" else limit)
        measure = pilot and not final and not name.endswith("-graph")
        with (self.study.open(name, invocation) if measure else nullcontext()) as trial:
            start = time.monotonic_ns()
            channel.sendall(frame)
            require(
                wire.take(channel, len(frame)) == frame, "missing or wrong acknowledgment"
            )
            stop = time.monotonic_ns()
        folder = p.RESULT / name
        command = parse((folder / "command.json").read_bytes())
        require(
            command["argv"] == argv
            and command["environment"] == p.ENV
            and command["cwd"] == str(cwd)
            and type(command["exit"]) is int
            and command["exit"] == (1 if name == "broken" else 0)
            and start <= command["startNs"] < command["stopNs"] <= stop
            and command["elapsedNs"] == command["stopNs"] - command["startNs"],
            "unrelated or failed client execution",
        )
        evidence = {
            "name": name,
            "sentNs": start,
            "receivedNs": stop,
            "commandSha256": sha(folder / "command.json"),
            "releaseCredit": False,
        }
        if final:
            evidence["drain"] = self.peer.finish()
        else:
            events = folder / "events.jsonl"
            rows = [parse(data) for data in events.read_bytes().splitlines()]
            [bep] = [row["started"] for row in rows if "started" in row]
            require(
                bep["uuid"] == str(invocation) and bep["command"] == argv[3],
                "wrong BEP",
            )
            address = server(p.GUEST / "home", bep)
            require(self.address is None or self.address == address, "server replaced")
            self.address = address
            evidence["eventsSha256"] = sha(events)
            evidence["server"] = address
            evidence["identity"] = self.peer.check(**address)
            require(
                address == server(p.GUEST / "home", bep),
                "metadata changed during measurement",
            )
        if measure:
            trial.finish(command["exit"])
        p.record(folder / "transport.json", evidence)
        self.completed.append(name)
        return command["exit"]


def main():
    os.umask(0o077)
    with handoff.accept() as peer:
        p.record(p.RESULT / "admission.json", peer.admission)
        expected = p.files(p.INPUT)
        require(
            expected.pop("plan.json") == sys.argv[2] and sys.argv[1] == "endpoint",
            "wrong suite",
        )
        data = parse((p.INPUT / "plan.json").read_bytes())
        require(
            expected == data["inputs"]
            and data["releaseCredit"] is False
            and data["cliSha256"] == sha(Path("/sdk/bin/proven"))
            and native(Path("/sdk/bin/bazel")) == hostcost.BAZEL
            and sha(Path("/sdk/lib/upstream/rattle/build/rattle")) == p.COMPILER,
            "changed engineering inputs",
        )
        p.record(p.RESULT / "host.json", {**p.host(), **p.capacity()})
        marker = (p.INPUT / "experiment.txt").read_bytes()
        require(("warmGraphProto" in data) == (marker in (b"rust-peer-03\n", b"reload-02\n", b"commission-program-01\n")),
                "unbound graph transport")
        if "workerProgram" in data or marker == b"commission-program-01\n":
            import worker_observer

            require(sys.argv[1] == "endpoint", "worker Program outside endpoint suite")
            return worker_observer.experiment(peer, data, sys.argv[2], server, marker)
        if "workerRestoration" in data or marker == b"commission-restore-01\n":
            import restore_run

            return restore_run.experiment(peer, data, sys.argv[2], server, marker)
        if "workerCommission" in data or marker.startswith(b"commission-"):
            import commission

            return commission.experiment(peer, data, sys.argv[2], server, marker)
        if "admissionLatency" in data or marker.startswith(b"admission-"):
            import admission_run

            return admission_run.experiment(peer, data, sys.argv[2], server)
        if marker in (b"reload-01\n", b"reload-02\n"):
            import rust_reload

            return rust_reload.experiment(peer, data, sys.argv[2], server)
        if marker in (b"rust-peer-01\n", b"rust-peer-03\n"):
            import rust_run

            return rust_run.experiment(peer, data, sys.argv[2], server)
        import peer as wire

        if marker in (b"action-01\n", b"ticket-02\n"):
            import pilot
            require(("rattleTicket" in data) == (marker == b"ticket-02\n")
                    and ("rattleAction" in data) == (marker == b"action-01\n"),
                    "unbound controller selection")

            return pilot.experiment(Operator(peer, wire.PILOT), data, sys.argv[2])
        if marker == b"loopback-02\n":
            import chain

            return chain.experiment(Operator(peer, wire.CHAIN), data, sys.argv[2])
        require(marker == b"loopback-01\n", "wrong experiment")
        operator = Operator(peer)
        p.setup()
        p.generate("starter")
        peer.check()
        cold = hostcost.measure(
            operator, "cold", "starter", None, hostcost.STARTER, True, False, None
        )
        control = parse((p.INPUT / "edit.json").read_bytes())
        p.edit(p.APP, control["edit"])
        saved = time.monotonic_ns()
        p.generate("edited")
        peer.check(**operator.address)
        warm = hostcost.measure(
            operator, "changed", "edited", saved, hostcost.EDITED, True, False, cold
        )
        operator.run("shutdown", [*wire.START, "shutdown"], p.MODULE)
        require(
            tuple(operator.completed) == wire.SCHEDULE
            and warm["server"] == cold["server"],
            "incomplete run",
        )
        p.record(
            p.RESULT / "findings.json",
            {
                "format": data["loopbackProbe"]["format"],
                "releaseCredit": False,
                "commands": operator.completed,
                "cold": cold["externalNs"],
                "changed": warm["sinceSaveNs"],
                "server": warm["server"],
                "planSha256": sys.argv[2],
            },
        )


if __name__ == "__main__":
    main()
