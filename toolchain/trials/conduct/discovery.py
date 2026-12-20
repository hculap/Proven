"""Recognize one metered refusal before any MCP session or SDK dispatch."""

from toolchain.trials.channel import identity
from toolchain.trials.judge.records import checksum, decode, exact, require
from toolchain.trials.limits import MCP, frame

from .provenance import data, same

LOCAL = {"clock.json", "denied.json", "local-refusal.json", "display.json"}
RESPONSE = {
    "layer": "model-boundary",
    "answer": {
        "code": 3,
        "stdout": "",
        "stderr": "Trial policy refused this request (missing MCP session).\n",
    },
}


def subsequent(session, records):
    """Require the very next SDK observations to initialize and list in that order.

    calls.reconstruct separately verifies all these actual processes and MCP streams.
    """
    init = None
    for i, method in ((2, "initialize"), (3, "tools/list")):
        row = records[i - 1]
        base = f"evidence/calls/{i}/"
        message = session.record(base + "message.json")
        result = session.record(base + "result.json")
        require(
            row["ordinal"] == i
            and row["layer"] == "sdk"
            and row["operation"] == "discovery"
            and all(
                type(n) is int and n == 0
                for n in (row["iterations"], row["exit"], result["answer"]["code"])
            )
            and row["request"] == identity(message["call"])
            and message["files"] == {}
            and row["response"] == identity(result)
            and result["source"] is None
            and result["layer"] == "sdk",
            "missing successful MCP discovery",
        )
        packet = exact(message["call"]["request"], "mcp handshake")
        request = frame(packet["mcp"], method)
        response = exact(
            decode(result["answer"]["stdout"].encode()), "jsonrpc id result"
        )
        require(
            response["jsonrpc"] == "2.0"
            and response["id"] == request["id"]
            and type(response["result"]) is dict,
            "different discovery response",
        )
        hand = packet["handshake"]
        if i == 2:
            init = packet["mcp"]
            require(
                hand == {} and response["result"].get("protocolVersion"),
                "missing initial negotiation",
            )
        else:
            exact(hand, "initialize ready")
            require(
                hand["initialize"] == init
                and "id" not in frame(hand["ready"], "notifications/initialized")
                and sorted(t["name"] for t in response["result"]["tools"])
                == sorted(MCP),
                "unmatched handshake or incomplete tool discovery",
            )


def preinit(session):
    """archive.bind has already verified the full chain and both clocks.

    The rejected packet intentionally never reaches the worker. Its exact
    method is unavailable. Only its classified digest and the refusal survive.
    """
    cfg = session.cfg
    records = session.end["observations"]
    require(
        session.client
        and cfg["arm"] == "C"
        and cfg["task"] in ("AI03", "AI07", "AI08")
        and len(records) >= 3
        and len({r["request"] for r in records}) == len(records)
        and not (session.root / "evidence/calls/1").exists()
        and not session.snapshot("evidence/calls/1"),
        "unassigned or executed refusal",
    )
    first = records[0]
    elapsed = first["elapsedNs"]
    require(
        type(elapsed) is int and 0 <= elapsed <= session.end["elapsedNs"],
        "wrong denial clock",
    )
    clock = {
        "ordinal": 1,
        "operation": "discovery",
        "iterations": 0,
        "elapsedNs": elapsed,
        "request": checksum(first["request"]),
    }
    notice = {"meter": clock, "refusal": "model-boundary"}
    same(
        first,
        {**clock, "layer": "model-boundary", "exit": 3, "response": identity(RESPONSE)},
        "unrecognized denial",
    )
    site = "observation-0001"
    files = session.context["clientCalls"][site]
    require(files.keys() == LOCAL, "different local evidence")
    expected = {
        "clock.json": clock,
        "denied.json": notice,
        "local-refusal.json": RESPONSE,
        "display.json": RESPONSE["answer"],
    }
    for name, value in expected.items():
        pin = files[name]
        require(pin == identity(value), "wrong client refusal bytes")
        data(session.client / site / name, pin)

    count = "evidence/counts/1.json"
    meter = session.record(count)
    stamp = meter["elapsedNs"]
    require(
        type(stamp) is int and 0 <= stamp <= cfg["budget"]["activeSeconds"] * 10**9,
        "wrong worker refusal time",
    )
    same(
        meter,
        {**clock, "elapsedNs": stamp, "refusal": "model-boundary"},
        "worker did not account for local refusal",
    )
    retained = {count: session.files[count]}
    for order, content in ((4, notice), (5, {"denied": identity(notice)})):
        prefix = f"evidence/frames/{order:04d}"
        (path,) = [
            name
            for name in session.files
            if name.startswith(prefix + "-") and name.endswith(".json")
        ]
        row = session.record(path)
        require(
            row["sequence"] == order
            and row["worker"] is bool(order % 2)
            and row["control"] == identity(cfg)
            and row["trial"] == cfg["trial"],
            "mismatched refusal frame",
        )
        same(row["content"], content, "unacknowledged refusal")
        for key in (path, prefix + ".clock"):
            retained[key] = session.files[key]
    subsequent(session, records)
    return {
        **first,
        "clientCapture": site,
        "workerFiles": retained,
        "method": None,
        "source": None,
        "processes": [],
        "attachedSha256": None,
        "accepted": False,
    }
