"""Independent per-attempt metering and admission for the trial harness."""

from __future__ import annotations

import re
import time
from dataclasses import dataclass

from toolchain.trials.channel import TRIAL, decode, identity, public, require
from toolchain.trials.files import APPLICATION, valid

WORDS = frozenset(
    (
        "dev",
        "check",
        "build",
        "prove",
        "test",
        "mutate",
        "openapi",
        "report",
        "new",
        "describe",
        "contracts",
        "goals",
        "explain",
        "read-report",
    )
)
TOKEN = re.compile(r"(?:--)?[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}")
MCP = {
    "proven_check": "check",
    "proven_prove": "prove",
    "proven_test": "test",
    "proven_mutate": "mutate",
    "proven_describe": "describe",
    "proven_contracts": "contracts",
    "proven_goals": "goals",
    "proven_explain": "explain",
    "proven_report": "read-report",
}
SENSITIVE = (
    "authorization",
    "token",
    "key",
    "password",
    "secret",
    "environment",
    "accessToken",
)


def method(request):
    if not isinstance(request, dict):
        return "invalid"
    argv = request.get("argv")
    if isinstance(argv, list):
        for arg in argv:
            if arg in ("--json", "--help"):
                continue
            return arg if isinstance(arg, str) and arg in WORDS else "disallowed"
        return "help"
    if isinstance(request.get("mcp"), str):
        msg = decode(request["mcp"].encode())
        if msg.get("method") != "tools/call":
            return "discovery"
        return MCP.get(msg.get("params", {}).get("name"), "disallowed")
    return "invalid"


def frame(text, expected=None):
    require(
        type(text) is str
        and "\n" not in text
        and "\r" not in text
        and 0 < len(text.encode()) <= 262144,
        "MCP framing",
    )
    msg = decode(text.encode())
    require(
        type(msg) is dict
        and msg.get("jsonrpc") == "2.0"
        and set(msg) <= {"jsonrpc", "id", "method", "params"}
        and isinstance(msg.get("method"), str)
        and (not expected or msg["method"] == expected)
        and isinstance(msg.get("params", {}), dict),
        "MCP envelope",
    )
    stack = [msg]
    while stack:
        item = stack.pop()
        if isinstance(item, dict):
            require(
                all(
                    k.lower() not in {name.lower() for name in SENSITIVE} for k in item
                ),
                "non-public MCP key",
            )
            stack.extend(item.values())
        elif isinstance(item, list):
            stack.extend(item)
    return msg


def issue(packet, project, arm, *, allow_disallowed=False):
    """Check capabilities before requesting any process. The SDK rechecks all inputs."""
    require(
        isinstance(packet, dict)
        and set(packet) == {"id", "cwd", "request"}
        and TRIAL.fullmatch(packet["id"])
        and APPLICATION.fullmatch(project),
        "malformed call",
    )
    request = packet["request"]
    require(type(request) is dict, "malformed request")
    public(packet)
    if set(request) == {"argv"}:
        args = request["argv"]
        require(
            type(args) is list
            and 0 < len(args) <= 12
            and all(isinstance(s, str) and TOKEN.fullmatch(s) for s in args)
            and "--app" not in args
            and "mcp" not in args,
            "unsupported command, caller path or server launch",
        )
        name = method(request)
        require(
            name in WORDS
            or name == "help"
            and "--help" in args
            or allow_disallowed
            and args[0] == "unavailable",
            "not a permitted SDK command",
        )
        if name == "new" and "--help" not in args:
            require(
                packet["cwd"] == "/work"
                and [v for v in args if v != "--json"] == ["new", project],
                "create only the assigned new application",
            )
        elif "--help" not in args:
            require(
                packet["cwd"] == "/work/" + project,
                "use the assigned application directory",
            )
        else:
            require(
                packet["cwd"] in {"/work", "/work/" + project},
                "outside the assigned application",
            )
        return name
    require(
        arm in ("C", "calibration")
        and set(request) == {"mcp", "handshake"}
        and packet["cwd"] == "/work",
        "MCP unavailable in this configuration",
    )
    info = frame(request["mcp"])
    hand = request["handshake"]
    require(isinstance(hand, dict) and "id" in info, "missing MCP identity")
    if info["method"] == "initialize":
        require(not hand, "reinitialization")
    else:
        require(set(hand) == {"initialize", "ready"}, "missing MCP session")
        frame(hand["initialize"], "initialize")
        frame(hand["ready"], "notifications/initialized")
    require(
        info["method"]
        in {
            "initialize",
            "tools/list",
            "tools/call",
            "ping",
            "resources/list",
            "resources/templates/list",
            "prompts/list",
        },
        "unsupported discovery method",
    )
    name = method(request)
    require(name != "disallowed" or allow_disallowed, "not a permitted MCP capability")
    return name


def instruction(packet, files, config):
    task = config["task"]
    name = issue(
        packet, config["project"], config["arm"], allow_disallowed=task == "AI08"
    )
    valid(files)
    help_only = "--help" in packet["request"].get("argv", [])
    if name not in ("new", "discovery") and not help_only:
        require(files, "no application snapshot")
    else:
        require(not files, "unexpected attached source")
    return name


@dataclass
class Meter:
    task: str
    limits: dict
    start: int = 0
    calls: int = 0
    iterations: int = 0
    stopped: bool = False

    def __post_init__(self):
        require(
            set(self.limits) == {"activeSeconds", "iterations", "toolCalls"}
            and all(type(v) is int and v > 0 for v in self.limits.values()),
            "budget",
        )
        if self.task == "T13":
            require(
                self.limits["activeSeconds"] == 7200
                and self.limits["iterations"] == 30,
                "T13 budget",
            )
        self.start = time.monotonic_ns()

    @property
    def deadline(self):
        return self.start / 10**9 + self.limits["activeSeconds"]

    def consume(self, packet):
        require(not self.stopped, "closed trial")
        self.calls += 1
        name = method(packet.get("request"))
        if name in {"check", "prove", "dev", "build"}:
            self.iterations += 1
        self.stopped = (
            self.calls > self.limits["toolCalls"]
            or self.iterations > self.limits["iterations"]
            or time.monotonic() > self.deadline
        )
        require(not self.stopped, "trial budget exhausted")
        return {
            "ordinal": self.calls,
            "operation": name,
            "iterations": self.iterations,
            "elapsedNs": time.monotonic_ns() - self.start,
            "request": identity(packet),
        }
