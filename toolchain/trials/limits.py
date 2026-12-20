"""Independent per-attempt metering and admission for the trial harness."""

from __future__ import annotations

import re
import time
from dataclasses import dataclass

from toolchain.trials.channel import PIN, TRIAL, decode, identity, public, require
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
        try:
            msg = decode(request["mcp"].encode())
        except ValueError:
            return "invalid"
        if type(msg) is not dict or type(msg.get("params", {})) is not dict:
            return "invalid"
        if msg.get("method") != "tools/call":
            return "discovery"
        name = msg.get("params", {}).get("name")
        return MCP.get(name, "disallowed") if isinstance(name, str) else "invalid"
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
    if task in ("AI03", "AI07"):
        require(
            name == "discovery" or help_only,
            "written task permits documentation and discovery only",
        )
    if name == "new" and not help_only:
        require(config["start"] == "empty", "no creation on a supplied project")
    if task == "AI08":
        require(
            name in ("describe", "discovery", "disallowed"), "AI08 read-only exercise"
        )
        if "argv" in packet["request"]:
            require(
                packet["request"]["argv"]
                in (["describe", "--json"], ["unavailable", "--json"]),
                "AI08 command outside the controlled set",
            )
        elif name == "disallowed":
            message = decode(packet["request"]["mcp"].encode())
            require(
                message["params"]["name"] == "proven_unavailable",
                "unrecognized AI08 refusal probe",
            )
    if name not in ("new", "discovery") and not help_only:
        require(files, "no application snapshot")
        if task in ("AI02", "AI04", "AI06"):
            from toolchain.trials import predecessor

            predecessor.admit(config, files)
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
        return self._account(method(packet.get("request")), identity(packet))

    def refusal(self, notice):
        """Verify and record a non-executable local denial, without receiving its contents."""
        require(
            set(notice) == {"refusal", "meter"}
            and notice["refusal"] == "model-boundary"
            and type(notice["meter"]) is dict,
            "unexpected denial",
        )
        clk = notice["meter"]
        require(
            set(clk) == {"ordinal", "operation", "iterations", "request", "elapsedNs"}
            and clk["operation"]
            in WORDS | {"invalid", "disallowed", "help", "discovery"}
            and PIN.fullmatch(clk["request"])
            and all(
                type(clk[k]) is int and clk[k] >= 0
                for k in ("elapsedNs", "iterations", "ordinal")
            )
            and clk["elapsedNs"] <= self.limits["activeSeconds"] * 10**9,
            "invalid refusal receipt",
        )
        measured = self._account(clk["operation"], clk["request"])
        require(
            measured["ordinal"] == clk["ordinal"]
            and measured["iterations"] == clk["iterations"],
            "inconsistent refusal count",
        )
        return measured

    def _account(self, name, request):
        require(not self.stopped, "closed trial")
        iterations = self.iterations + int(name in {"check", "prove", "dev", "build"})
        elapsed = time.monotonic_ns() - self.start
        self.stopped = (
            self.calls >= self.limits["toolCalls"]
            or iterations > self.limits["iterations"]
            or elapsed > self.limits["activeSeconds"] * 10**9
        )
        require(not self.stopped, "trial budget exhausted")
        self.calls += 1
        self.iterations = iterations
        return {
            "ordinal": self.calls,
            "operation": name,
            "iterations": self.iterations,
            "elapsedNs": elapsed,
            "request": request,
        }
