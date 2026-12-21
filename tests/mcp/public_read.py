"""Offline transcript checks for the pinned R6 through R9 MCP runs.

    python3 -IBS tests/mcp/public_read.py docs/evidence/mcp-r6
    python3 -IBS tests/mcp/public_read.py --release r7 docs/evidence/mcp-r7
    python3 -IBS tests/mcp/public_read.py --release r8 docs/evidence/mcp-r8

Only Python 3.10+ and the ten named public files are needed. This checks
recorded replies and their agreement. It cannot attest to a process launch,
binary or side effects.
"""

import argparse
import hashlib
import json
import re
import sys
from copy import deepcopy
from pathlib import Path
from typing import NamedTuple


class Pins(NamedTuple):
    discovery: dict[str, str]
    messages: dict[str, str]
    report: str
    elf: str


# GitHub run 50619920740, attempt 1, artifact 17364322563.
DISCOVERY = {
    "modern": "d50df55fd01c423067bf99a3e5dc5c4f760ec3da2d055e31ab65fda6d1664048",
    "legacy": "7969079bb20cbc78741548d25bb6739a62fae3c9bbc8593a2787381c157f423a",
}
MESSAGES = {
    "read/modern": "0df6d91b1aed1b735a92665bd2398757bfe43acf8dbff90f8973c9353cbb10e5",
    "read/legacy": "035dd93c235a225500ac10e6550a12a4f22e13f6ca6a393c91aebc3ddef509ac",
    "execute/modern": "8b6116584bef2878fc195c763050f7dd1562789841230dd6d070a57d1e7c1ca3",
    "deny/modern": "f3feeae0328578059a3ad0df623b473e2fecc698cc728407a4bce4872a41aff5",
    "interrupt/modern": "426471a6328f1d018b6546fe649b6010a7a127e450548599aed92a41a6212d33",
}
CATALOGUE = "5e021610c8a5c560aa9ea59bef13ccd2bea4cf8e4e8047eb3df1a7d40fa012ff"
REPORT = "cde009c44af3df3b048e19d772feb422f9f21dbdb3495a6b930168e0a920c44f"
ELF = "b4a7535a8ab52f5c5ced9570a50708cde8b726b4a92598cac691e9c253d31fd3"
RELEASES = {
    "r6": Pins(DISCOVERY, MESSAGES, REPORT, ELF),
    # GitHub run 50646451912, attempt 1, artifact 17375966784.
    "r7": Pins(
        discovery={
            "modern": "7705e1dd39b08517bc49f95e1b28a9eb64fc7dc0ccbad31049b91efe09dae465",
            "legacy": "3717fbebb5aa6431ae7f2943dfce119a5aa988b15a2ecd25d2ea3c2bedb19e66",
        },
        messages={
            "read/modern": "438f70dd8fe678218c35a7d76c3a954a1241255e4352533a48b31b0294407014",
            "read/legacy": "b31c918a96c987105fb66c888905aecb25c5f4ac650dc521b2bb1da97b3c57b3",
            "execute/modern": "0f9f20d70d20fcee687cac4ec06a5c1ee83184a443f7b51103b9c0d5ea7863f7",
            "deny/modern": "d9ea40dbc8a21e566d3c2bf49f4a3c3d2ab410df9bd5a30b209913868384166d",
            "interrupt/modern": "7820f9c8e19b450bcd4f216649af6595a928dc5b9c1dfd43e7e79b61916c3124",
        },
        report="6763c188ce154e88918912234ef3d55296713f6d8c8b4de7719de0788ac31d83",
        elf="315ba9e01ea8d167e9f93e1d96081db945fcbe57f07cccbb9dfaf6c6e9af022d",
    ),
    # GitHub run 50761926451, attempt 1, artifact 17423073189.
    "r8": Pins(
        discovery={
            "modern": "346d51cf312a7926a724ae2a1a8f13b70917bc3f227d446e39fa3d865fa6a1cf",
            "legacy": "c6d4603e57a9389f5f35f8bc402ae9809a3941dd03ddc79c374267ebb87f5cc5",
        },
        messages={
            "read/modern": "44c920b9c4d1bf9e421df80c516f6e741f1a02c31d4070b94e8762af28a3446c",
            "read/legacy": "3c114c82613f8ea1b7d8c5ab7a1037c5e0afd3c93e9c5c09730d2c4467641d1b",
            "execute/modern": "d5adcc4ab13e2643dd38051de1d0d0ad824c4125692fe5bdaee0a8b11f79cfa5",
            "deny/modern": "278a9e19db0e641428ad32798c52f37a7b506f01963509196151c9be7189f165",
            "interrupt/modern": "0a499ae307cf12d79cd6054c44b3cc19b0dfe8caa2b897103e7b1f49b3ee6612",
        },
        report="e1b10708380292114d95c91ce805b5bb1335eb537b2409b53f2ee534d9572878",
        elf="315ba9e01ea8d167e9f93e1d96081db945fcbe57f07cccbb9dfaf6c6e9af022d",
    ),
    # GitHub run 50800249702, attempt 1, artifact 17440081998.
    "r9": Pins(
        discovery={
            "modern": "1723dcb53700b4fdb6089de3b60c3d85c43d34108db3b98f4d8b77cbb01ccbaf",
            "legacy": "8a81f6bb022ce7307e048dc8844d7d6b636ab49aaaaad19df6d9758c3c701f90",
        },
        messages={
            "read/modern": "b3cca9e51d3d3005c51ccc98c2bcd60b667576f3c52eec1e74bdff35aa8099c9",
            "read/legacy": "30284100177a83bb4c26cab81d60ce046400033fb391517ff1d78dc440978bf2",
            "execute/modern": "dbca489adf439c0d47d752294d9de53127482cfb668ea81e71f241856379c24f",
            "deny/modern": "88bf48cf98caa8f595b74b472e1e97c7719267670abe020ad1178e9d5de48159",
            "interrupt/modern": "ec112c87b07aa82d1d41c0b39a231675c59f6cf2eec2137bee9dde9afe3f6332",
        },
        report="dcdbe948a9b873bfb397bf192213d27b51772cf13ef2d69a3f1213d32cc08deb",
        elf="315ba9e01ea8d167e9f93e1d96081db945fcbe57f07cccbb9dfaf6c6e9af022d",
    ),
}
READ = ("describe", "contracts", "goals", "explain", "report")
EXECUTE = ("check", "prove", "test", "mutate")
MALFORMED = {
    "oversized": b"x" * 262145 + b"\n",
    "truncated": b'{"jsonrpc":\n',
    "not-utf8": b"\xff\n",
    "duplicate": b'{"jsonrpc":"2.0","id":3,"\\u0069d":4,"method":"tools/list"}\n',
}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def encode(obj, *, sort=True):
    return json.dumps(obj, ensure_ascii=False, sort_keys=sort, separators=(",", ":"), allow_nan=False).encode()


def decode(raw):
    def unique(items):
        obj = dict(items)
        require(len(items) == len(obj), "duplicate key")
        return obj

    def invalid(_):
        raise ValueError("nonfinite number")

    return json.loads(raw, object_pairs_hook=unique, parse_constant=invalid)


def pinned(path, digest):
    require(path.is_file() and path.absolute() == path.resolve(strict=True), f"missing or indirect {path}")
    limit = 512 * 1024
    with path.open("rb") as stream:
        raw = stream.read(limit + 1)
    require(len(raw) <= limit and sha(raw) == digest, f"wrong SHA-256 for {path}")
    return raw.decode("utf-8")


def load_lane(root, lane, *, release="r6"):
    directory = root / lane
    pins = RELEASES[release]
    discovery = pinned(directory / "discovery.json", pins.discovery[lane.split("/")[1]])
    messages = pinned(directory / "messages.jsonl", pins.messages[lane])
    return decode(discovery), [decode(line) for line in messages.splitlines()]


def catalogue(doc, events, client):
    tools = doc["tools"]
    require(sha(encode(tools)) == CATALOGUE, "catalogue hash")
    require([t["name"] for t in tools] == ["proven_" + n for n in READ + EXECUTE], "tool names")
    for i, t in enumerate(tools):
        require(t["annotations"]["readOnlyHint"] is (i < len(READ)), "access hint")
        require(t["inputSchema"]["$schema"] == "https://json-schema.org/draft/2020-12/schema", "input schema")
        require(t["inputSchema"]["additionalProperties"] is False, "open input")
        require(t["outputSchema"]["properties"]["schemaVersion"] == {"const": 1}, "output schema")
    first = events[0]["json"]
    discovery = doc["discovery"]
    require(encode(events[1]["json"]["result"]) == encode(discovery), "discovery response")
    if client == "modern":
        v = first["params"]["_meta"]["io.modelcontextprotocol/protocolVersion"]
        require(
            first["method"] == "server/discover" and v == "2026-07-28" and v in discovery["supportedVersions"],
            "modern protocol",
        )
    else:
        require(
            first["method"] == "initialize"
            and first["params"]["protocolVersion"] == discovery["protocolVersion"] == "2025-11-25",
            "legacy protocol",
        )


def transcript(lane, doc, events):
    mode, client = lane.split("/")
    catalogue(doc, events, client)
    pending, calls, cli, errors = {}, {}, {}, {}
    listed, successful = [], set()
    last, cancelled = -1, None
    for i, event in enumerate(events):
        case, side = event["case"], event["side"]
        require(i == event["index"] and last < event["atNs"], "record order")
        last = event["atNs"]
        q = event.get("json")
        if q is None:
            require(mode == "deny" and side == "client" and case in MALFORMED, "missing JSON")
            wire = MALFORMED[case]
        else:
            wire = encode(q, sort=False) + b"\n"
        require(len(wire) == event["bytes"] and sha(wire) == event["sha256"], "wire digest")
        if q is None:
            continue
        if side == "cli":
            require(case not in cli, "duplicate CLI record")
            cli[case] = q
            continue
        require(side in ("client", "server") and q["jsonrpc"] == "2.0", "RPC envelope")
        if side == "client":
            if "id" in q:
                require(q["id"] not in pending, "duplicate request")
                pending[q["id"]] = (case, q)
            elif case == "cancel":
                require(q["method"] == "notifications/cancelled", "cancellation")
                cancelled = q["params"]["requestId"]
            else:
                require(case == "ready" and q["method"] == "notifications/initialized", "notification")
            if case.startswith("extra-"):
                require(q["params"]["arguments"][case[6:]] == "blocked-fixture", "negative fixture")
            continue
        if case in MALFORMED:
            require(q.get("id") is None and q["error"]["code"] == -32700, "parse refusal")
            errors[case] = -32700
            continue
        require(q["id"] in pending, "unmatched response")
        requested, request = pending.pop(q["id"])
        require(requested == case, "response case")
        if "error" in q:
            errors[case] = q["error"]["code"]
            continue
        result = q["result"]
        if case == "responsive":
            require(request["method"] == "server/discover" and result == doc["discovery"], "interrupt recovery")
        elif request["method"] == "tools/list":
            require(sha(encode(result["tools"])) == CATALOGUE, "list differs")
            listed.append(case)
        elif request["method"] == "tools/call":
            reply = result["structuredContent"]
            (text,) = result["content"]
            require(text["type"] == "text" and encode(decode(text["text"])) == encode(reply), "text differs")
            require(reply["schemaVersion"] == 1 and result["isError"] is (reply["exit"] != 0), "reply status")
            require(case not in calls, "duplicate reply")
            calls[case] = reply
            name = request["params"]["name"]
            command = reply["command"].removeprefix("proven_").removeprefix("read-")
            require(name == "proven_" + command, "wrong tool")
            if reply["exit"] == 0:
                successful.add(name)
    if mode == "interrupt":
        require(set(pending) == {cancelled} and pending[cancelled][0] == "cancel-target", "cancelled request")
    else:
        require(not pending and cancelled is None, "pending calls")
    expected = {key: -32700 for key in MALFORMED} | {"unknown": -32602, "unsupported": -32022, "arbitrary": -32601}
    require(errors == (expected if mode == "deny" else {}), "RPC errors")
    lists = ["tools/list" if client == "legacy" else "list"]
    require(listed == lists + (["recovery"] if mode == "deny" else []), "catalogue discovery or recovery")
    names = {"read": READ, "execute": ("describe", *EXECUTE)}.get(mode, ("describe",))
    require(successful == {"proven_" + n for n in names}, "successful calls")
    return calls, cli


def compare(left, right, *, filtered=False):
    """Keep all evidence, including run IDs on reads and every reported artifact digest."""

    def projected(obj):
        body = deepcopy(obj)
        data, elapsed = body["data"], body.pop("elapsedMs")
        require(body["exit"] == 0 and type(elapsed) is int and elapsed >= 0, "CLI status")
        fresh = [body.pop("invocationId")]
        require(re.fullmatch("p-[a-f0-9]{32}", fresh[0]), "invocation ID")
        if filtered:
            (attempt,) = data["development"]["attempts"]
            record = data["runRecord"]
            require(record["path"] == "state.json" and re.fullmatch("[a-f0-9]{64}", record["sha256"]), "state")
            require(re.fullmatch("p-[a-f0-9]{32}", body["runId"]) and attempt["only"] == "reserve", "filtered run")
            require(re.fullmatch("[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}", attempt["invocationId"]), "attempt")
            fresh.extend([body.pop("runId"), attempt.pop("invocationId"), record.pop("sha256")])
        else:
            request = data.pop("request")
            require(re.fullmatch("[1-9][0-9]{0,19}", request) and int(request) < 2**64, "read request")
            fresh.append(request)
        return encode(body), fresh

    a, first = projected(left)
    b, second = projected(right)
    require(a == b, "CLI or client disagreement")
    require(all(x != y for x, y in zip(first, second, strict=True)), "unexpected repeated invocation fields")


def observations(calls, cli, *, release="r6"):
    pins = RELEASES[release]
    reads, older, run = calls["read/modern"], calls["read/legacy"], calls["execute/modern"]
    for case in READ:
        compare(reads[case], older[case])
        compare(reads[case], cli["read/modern"]["read-report" if case == "report" else case])
    for case in ("goals", "explain"):
        (d,) = reads[case]["diagnostics"]
        require(
            (d["operationId"], d["propertyId"], d["goal"], d["code"], d["exit"])
            == ("reserve", "V03", "returns-then-id-eq1-clause-balance", "OPEN_GOAL", 4),
            "goal",
        )
        require(
            all(
                d[k] for k in ("expectedClause", "permittedEdits", "protectedDependencies", "logRef", "suggestedAction")
            ),
            "repair details",
        )
    report = reads["report"]
    require(
        report["decision"] == "REJECTED"
        and [a["sha256"] for a in report["artifacts"] if a["path"] == "report.json"] == [pins.report],
        "report",
    )
    compare(run["filtered"], cli["execute/modern"]["filtered"], filtered=True)
    require(sum(map(len, cli.values())) == 6 and len(run["filtered"]["artifacts"]) == 6, "CLI coverage")
    require(run["filtered"]["elf"] is None and run["filtered"]["proof"] is None, "development result")
    require(
        [run[k]["result"] for k in ("check", "filtered", "prove", "subset", "full", "mutation")]
        == ["CHECKED", "CHECKED", "PROVED", "INCOMPLETE", "TESTED", "MUTATIONS_CHECKED"],
        "workflow",
    )
    primary = run["prove"]
    require(primary["sha256"] == pins.elf and primary["proof"] == "PROVED", "proved identity")
    for k in ("subset", "full", "mutation"):
        require(
            run[k]["complete"] is (k != "subset")
            and all(run[k][f] == primary[f] for f in ("runId", "elf", "sha256", "proof")),
            "workflow link",
        )

    def refused(reply, code, exit_code=3):
        require(reply["exit"] == exit_code and [d["code"] for d in reply["diagnostics"]] == [code], code)

    deny, interrupted = calls["deny/modern"], calls["interrupt/modern"]
    for k in ("STALE_SNAPSHOT", "UNSUPPORTED_ARGUMENT"):
        refused(older[k], k)
    for k in ("path", "command", "credentials", "approved", "policy", "permissions"):
        refused(deny["extra-" + k], "UNSUPPORTED_ARGUMENT")
    for k in ["denied-" + n for n in EXECUTE] + [f"burst-{i}" for i in range(112)]:
        refused(deny[k], "EXECUTION_DENIED")
    refused(deny["stale"], "STALE_SNAPSHOT")
    refused(deny["foreign"], "FOREIGN_PROJECT")
    refused(deny["foreign-run"], "UNKNOWN_RUN")
    refused(deny["invalid-prefix"], "INVALID_ARGUMENT", 2)
    refused(deny["rate"], "RATE_LIMIT", 6)
    refused(interrupted["deadline"], "TIMEOUT", 6)
    for k in ("busy", "deadline-idle-0", "cancel-idle-0"):
        refused(interrupted[k], "BUSY", 6)
    require(interrupted["deadline-idle-1"]["exit"] == interrupted["cancel-idle-1"]["exit"] == 0, "recovery")


def verify(root, *, release="r6"):
    calls, cli, records = {}, {}, 0
    pins = RELEASES[release]
    for lane in pins.messages:
        doc, events = load_lane(root, lane, release=release)
        records += len(events)
        calls[lane], cli[lane] = transcript(lane, doc, events)
    observations(calls, cli, release=release)
    replies = sum(map(len, calls.values()))
    require((records, replies) == (357, 154), "coverage")
    return {
        "status": "MATCH",
        "scope": f"{release.upper()} MCP transcripts",
        "files": 2 * len(calls),
        "records": records,
        "typedReplies": replies,
        "tools": len(READ + EXECUTE),
        "clientPairs": len(READ),
        "cliPairs": 6,
        "catalogueSha256": CATALOGUE,
        "reportedElfSha256": pins.elf,
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--release", choices=RELEASES, default="r6")
    parser.add_argument("root", type=Path)
    args = parser.parse_args()
    try:
        print(encode(verify(args.root, release=args.release)).decode())
    except (OSError, ValueError, LookupError, TypeError) as error:
        sys.exit(f"MCP evidence refused: {error}")
