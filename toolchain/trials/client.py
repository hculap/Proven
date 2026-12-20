"""External observer of the isolated client's filesystem. No credentials enter requests."""

from __future__ import annotations

import argparse
import os
import secrets
import sys
import time
from pathlib import Path

REPO = Path(__file__).absolute().parents[2]
sys.path.insert(0, str(REPO))
from toolchain.trials.channel import (
    Channel,
    Refusal,
    canonical,
    decode,
    identity,
    public,
    require,
    write_once,
)
from toolchain.trials.files import create, inbox, respond, snapshot
from toolchain.trials.disclosure import view
from toolchain.trials.limits import Meter, issue


class Client:
    def __init__(self, config, folder, work):
        self.config = config
        self.folder = folder
        self.work = work
        self.project = work / config["project"]
        self.link = Channel(
            folder / "operator", config["trial"], identity(config), False
        )
        self.meter = None
        self.closed = False
        self.seen = set()
        self.captures = []

    def open(self):
        pin = identity(self.config)
        self.link.send({"open": pin})
        ready = self.link.receive(time.monotonic() + 2400, interval=10)
        require(ready["ready"] == pin, "unexpected worker")
        write_once(self.folder / "ready.json", canonical(ready))
        print("Hosted worker ready", ready["job"], self.config["trial"], flush=True)

    def start(self):
        require(not self.meter, "one start only")
        self.meter = Meter(self.config["task"], self.config["budget"])
        start = time.time_ns()
        header = {
            "start": start,
            "deadline": start + self.config["budget"]["activeSeconds"] * 10**9,
        }
        write_once(self.folder / "start.json", canonical(header))
        self.link.send(header)
        ack = self.link.receive(time.monotonic() + 90, interval=3)
        require(ack == {"running": self.config["trial"]}, "wrong trial start")

    def exchange(self, packet, *, active=None):
        require(self.meter and not self.closed, "not running")
        require(packet["id"] not in self.seen, "duplicate client request")
        self.seen.add(packet["id"])
        clock = self.meter.consume(packet)
        nr = clock["ordinal"]
        log = self.folder / f"observation-{nr:04d}"
        write_once(log / "clock.json", canonical(clock))
        try:
            op = issue(
                packet,
                self.config["project"],
                self.config["arm"],
                allow_disallowed=self.config["task"] == "AI08",
            )
            files = {}
            if op not in ("new", "discovery") and "--help" not in packet["request"].get(
                "argv", []
            ):
                files = snapshot(self.project)
            item = {"call": packet, "files": files, "meter": clock}
            wire = public(item)
        except (OSError, ValueError, TypeError, KeyError) as error:
            # Nothing unreviewed is sent remotely. A local refusal is not an
            # SDK diagnostic and receives no product acceptance credit.
            notice = {"refusal": "model-boundary", "meter": clock}
            write_once(log / "denied.json", canonical(notice))
            self.link.send(notice)
            ack = self.link.receive(self.meter.deadline, interval=3, active=active)
            require(ack == {"denied": identity(notice)}, "different refusal")
            reason = (
                str(error)
                if isinstance(error, Refusal)
                else "unavailable or unsafe project input"
            )
            result = {
                "layer": "model-boundary",
                "answer": {
                    "code": 3,
                    "stdout": "",
                    "stderr": "Trial policy refused this request (" + reason + ").\n",
                },
            }
            write_once(log / "local-refusal.json", canonical(result))
        else:
            write_once(log / "request.json", wire)
            self.link.send(item)
            msg = self.link.receive(self.meter.deadline, interval=3, active=active)
            require(msg["observation"] == identity(item), "unrelated observation")
            result = msg["response"]
            write_once(log / "response.json", canonical(result))
            if "created" in result:
                require(
                    op == "new"
                    and not self.project.exists()
                    and result["answer"]["code"] == 0
                    and result["layer"] == "sdk",
                    "unexpected project creation",
                )
                create(self.project, result["created"])
            if result.get("view"):
                create(self.work / ("observation-" + str(nr)), result["view"])
        self.captures.append(
            {
                **clock,
                "layer": result["layer"],
                "response": identity(result),
                "exit": result["answer"]["code"],
            }
        )
        print(
            nr,
            clock["operation"],
            result["layer"],
            result["answer"]["code"],
            flush=True,
        )
        return result

    def service(self, directory, active=None):
        packet = inbox(directory)
        if packet is None:
            return False
        result = self.exchange(packet, active=active)
        shown = view(packet, result)
        write_once(
            self.folder / f"observation-{self.meter.calls:04d}" / "display.json",
            public(shown),
        )
        respond(directory, packet["id"], shown)
        return True

    def finish(self, outcome):
        require(self.meter and not self.closed, "invalid completion")
        self.closed = True
        files = snapshot(self.project) if self.project.is_dir() else {}
        record = {
            "trial": self.config["trial"],
            "observations": self.captures,
            "state": outcome,
            "end": time.time_ns(),
            "elapsedNs": time.monotonic_ns() - self.meter.start,
            "source": identity(files),
        }
        write_once(self.folder / "end.json", canonical(record))
        packet = {"finish": outcome, "files": files, "record": identity(record)}
        write_once(self.folder / "submission.json", public(packet))
        self.link.send(packet)
        receipt = self.link.receive(time.monotonic() + 120, interval=3)
        require(
            receipt
            == {
                "recorded": identity(packet),
                "attempted": self.meter.calls,
                "iterations": self.meter.iterations,
            },
            "inconsistent counts or session outcome",
        )
        write_once(self.folder / "receipt.json", canonical(receipt))


def rehearse(client):
    """Use only the original starter in an unmeasured linked-host calibration."""
    require(
        client.config["task"] == "calibration"
        and client.config["profile"] == "starter",
        "expected the starter",
    )
    project = client.config["project"]
    client.open()
    client.start()
    completed = False

    def send(request, root=False):
        packet = {
            "cwd": "/work" if root else "/work/" + project,
            "id": secrets.token_hex(16),
            "request": request,
        }
        row = client.exchange(packet)
        require(
            row["layer"] == "sdk" and row["answer"]["code"] == 0,
            "unsuccessful calibration",
        )
        return decode(row["answer"]["stdout"].encode())

    def rpc(msg_id, method, params=None):
        doc = {"jsonrpc": "2.0", "method": method, "params": params or {}}
        if msg_id is not None:
            doc["id"] = msg_id
        return canonical(doc).decode().rstrip()

    try:
        send({"argv": ["--help", "--json"]}, True)
        init = rpc(
            1,
            "initialize",
            {
                "protocolVersion": "2025-11-25",
                "capabilities": {},
                "clientInfo": {"name": "operator-calibration", "version": "1"},
            },
        )
        ready = rpc(None, "notifications/initialized")
        require(
            "result" in send({"mcp": init, "handshake": {}}, True), "initialization"
        )
        handshake = {"initialize": init, "ready": ready}
        tools = send({"mcp": rpc(2, "tools/list"), "handshake": handshake}, True)
        require(len(tools["result"]["tools"]) == 9, "MCP discovery")
        send({"argv": ["new", project, "--json"]}, True)
        cli = send({"argv": ["describe", "--json"]})
        view = send(
            {
                "mcp": rpc(
                    3, "tools/call", {"name": "proven_describe", "arguments": {}}
                ),
                "handshake": handshake,
            },
            True,
        )
        require(
            view["result"]["structuredContent"]["description"] == cli["description"]
            and view["result"]["structuredContent"]["exit"] == cli["exit"] == 0,
            "inconsistent interfaces",
        )
        send({"argv": ["openapi", "--check", "--json"]})
        check = send({"argv": ["check", "--json"]})
        require(
            check["exit"] == 0 and check["complete"] is False,
            "unexpected development result",
        )
        completed = True
    finally:
        if client.link.sequence % 2 == 0:
            client.finish("submitted" if completed else "infrastructure")


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    cli.add_argument("--ticket", type=Path, required=True)
    cli.add_argument("--out", type=Path, required=True)
    args = cli.parse_args()
    os.umask(0o077)
    ticket = decode(args.ticket.read_bytes())
    require(identity(ticket["assignment"]) == ticket["sha256"], "different submission")
    (cfg,) = ticket["assignment"]["trials"].values()
    args.out.mkdir(mode=0o700, parents=True, exist_ok=False)
    target = args.out / "work"
    target.mkdir(mode=0o700)
    rehearse(Client(cfg, args.out, target))
