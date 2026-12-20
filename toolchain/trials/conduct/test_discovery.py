"""Inert denial and transport records. No client, SDK, submission or approval."""

import copy
import sys
import tempfile
import unittest
from pathlib import Path

if not __package__:
    sys.path.insert(0, str(Path(__file__).absolute().parents[3]))
    __package__ = "toolchain.trials.conduct"

from toolchain.trials.channel import canonical, identity
from toolchain.trials.judge.records import decode, digest, tree
from toolchain.trials.limits import MCP

from .calls import reconstruct
from .provenance import Session


def example(root):
    cfg = {
        "arm": "C",
        "task": "AI07",
        "project": "boundary-api",
        "trial": "1" * 32,
        "commandSeconds": 42,
        "budget": {"activeSeconds": 80},
        "sdk": {"cliSha256": digest(b"inert")},
    }
    start = {"start": 100, "deadline": 8000}
    docs = {
        "state/operator/active.json": {"trial": cfg["trial"], **start},
        "evidence/started.json": start,
    }
    first = {
        "request": digest(b"unavailable"),
        "operation": "discovery",
        "iterations": 0,
        "elapsedNs": 100,
        "ordinal": 1,
    }
    notice = {"meter": first, "refusal": "model-boundary"}
    declined = {
        "layer": "model-boundary",
        "answer": {
            "code": 3,
            "stdout": "",
            "stderr": "Trial policy refused this request (missing MCP session).\n",
        },
    }
    records = [
        {**first, "layer": "model-boundary", "response": identity(declined), "exit": 3}
    ]
    clock = "evidence/counts/1.json"
    docs[clock] = {**first, "elapsedNs": 91, "refusal": "model-boundary"}
    for i, content in ((4, notice), (5, {"denied": identity(notice)})):
        prefix = f"evidence/frames/{i:04d}"
        docs[prefix + "-inert.json"] = {
            "content": content,
            "worker": bool(i % 2),
            "sequence": i,
            "control": identity(cfg),
            "trial": cfg["trial"],
        }
        docs[prefix + ".clock"] = {"inert": True}
    client = root / "client"
    site = client / "observation-0001"
    site.mkdir(parents=True)
    for name, obj in {
        "clock": first,
        "denied": notice,
        "local-refusal": declined,
        "display": declined["answer"],
    }.items():
        (site / (name + ".json")).write_bytes(canonical(obj))

    def message(id_, **fields):
        return canonical({"jsonrpc": "2.0", "id": id_, **fields})

    init = message(7, method="initialize").decode().rstrip()
    hello = message(7, result={"protocolVersion": "fixture"})
    ready = '{"jsonrpc":"2.0","method":"notifications/initialized"}'
    listing = message(8, method="tools/list").decode().rstrip()
    reply = message(8, result={"tools": [{"name": n} for n in MCP]})
    for i in (2, 3):
        prefix = f"evidence/calls/{i}/"
        hand = {} if i == 2 else {"initialize": init, "ready": ready}
        packet = {
            "cwd": "/work",
            "id": str(i) * 32,
            "request": {"mcp": init if i == 2 else listing, "handshake": hand},
        }
        result = {
            "source": None,
            "layer": "sdk",
            "answer": {
                "code": 0,
                "stderr": "",
                "stdout": (hello if i == 2 else reply).decode(),
            },
        }
        docs[prefix + "message.json"] = {
            "files": {},
            "call": packet,
            "configSha256": identity(cfg),
        }
        docs[prefix + "result.json"] = result
        docs[prefix + "client.command.json"] = {
            "argv": ["/sdk/bin/proven", "mcp"],
            "authority": None,
            "image": cfg["sdk"]["cliSha256"],
            "timeout": cfg["commandSeconds"],
            "cwd": "/work/guest",
        }
        docs[prefix + "client.metrics.json"] = {
            "pid": 1,
            "exit": 0,
            "elapsedNs": 50,
            "timeout": False,
        }
        docs[prefix + "client.stdout"] = hello if i == 2 else hello + reply
        docs[prefix + "client.stderr"] = b""
        docs[prefix + "mcp.stdin"] = (
            (init if i == 2 else f"{init}\n{ready}\n{listing}") + "\n"
        ).encode()
        for filename in (
            "cost.json",
            "mounts",
            "handoff.json",
            "isolation.json",
            "controller.log",
        ):
            docs[prefix + filename] = b"inert"
        meter = {
            **first,
            "request": identity(packet),
            "elapsedNs": 100 * i,
            "ordinal": i,
        }
        docs[f"evidence/counts/{i}.json"] = meter
        records.append(
            {**meter, "layer": "sdk", "response": identity(result), "exit": 0}
        )
    remote = root / "remote"
    for path, obj in docs.items():
        dest = remote / path
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(obj if isinstance(obj, bytes) else canonical(obj))
    return Session(
        cfg,
        remote,
        tree(remote),
        {},
        {},
        {},
        {"observations": records, "elapsedNs": 500},
        b"unreviewed",
        {},
        {"clientCalls": {site.name: tree(site)}},
        client,
    )


class Discovery(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.s = example(Path(temp.name))

    def test_digest_only_refusal_retained(self):
        rows = reconstruct(self.s, {})
        self.assertEqual(len(rows), 3)
        denial = rows[0]
        self.assertEqual([r["ordinal"] for r in rows], [1, 2, 3])
        self.assertEqual(denial["layer"], "model-boundary")
        self.assertEqual(denial["processes"], [])
        self.assertFalse(denial["accepted"])
        self.assertIsNone(denial["method"])
        self.assertEqual(len(denial["workerFiles"]), 5)
        self.assertNotIn("probe", denial)
        self.assertEqual([len(r["processes"]) for r in rows], [0, 1, 1])

    def test_only_first_arm_c_discovery(self):
        for target, change in [
            ("cfg", {"arm": "B"}),
            ("cfg", {"task": "AI04"}),
            (0, {"exit": 0}),
            (0, {"operation": "check"}),
            (0, {"iterations": 1}),
            (0, {"ordinal": 2}),
            (0, {"response": digest(b"new")}),
            (1, {"layer": "model-boundary"}),
            (2, {"operation": "describe"}),
            (2, {"exit": 3}),
        ]:
            other = copy.deepcopy(self.s)
            where = other.cfg if target == "cfg" else other.end["observations"][target]
            where.update(change)
            with self.assertRaises((ValueError, KeyError)):
                reconstruct(other, {})
        self.s.end["observations"].pop()
        with self.assertRaises(ValueError):
            reconstruct(self.s, {})

    def test_missing_or_unacknowledged_notice(self):
        for prefix, field, value in [
            ("counts/1.json", "request", digest(b"changed")),
            ("counts/1.json", "refusal", "sdk"),
            ("frames/0005-inert.json", "content", {"denied": digest(b"wrong")}),
            ("frames/0004-inert.json", "worker", True),
            ("calls/2/message.json", "files", {"api.toml": "x"}),
            ("calls/3/result.json", "layer", "operator"),
        ]:
            name = "evidence/" + prefix
            path = self.s.root / name
            original = path.read_bytes()
            path.write_bytes(canonical({**decode(original), field: value}))
            self.s.files = tree(self.s.root)
            with self.assertRaises(ValueError):
                reconstruct(self.s, {})
            path.write_bytes(original)

    def test_changed_local_response_and_hidden_launch(self):
        fake = self.s.root / "evidence/calls/1"
        fake.mkdir()
        with self.assertRaises(ValueError):
            reconstruct(self.s, {})
        fake.rmdir()
        folder = self.s.client / "observation-0001"
        (folder / "display.json").write_bytes(b"{}")
        self.s.context["clientCalls"][folder.name] = tree(folder)
        with self.assertRaises(ValueError):
            reconstruct(self.s, {})

    def test_bad_handshake_and_methods(self):
        key = "evidence/calls/3/message.json"
        path = self.s.root / key
        message = decode(path.read_bytes())
        for fields in (
            {"mcp": '{"id":8,"jsonrpc":"2.0","method":"tools/call"}'},
            {"handshake": {}},
            {"handshake": {"initialize": "bad", "ready": "bad"}},
        ):
            modified = copy.deepcopy(message)
            modified["call"]["request"].update(fields)
            path.write_bytes(canonical(modified))
            self.s.files = tree(self.s.root)
            self.s.end["observations"][2]["request"] = identity(modified["call"])
            with self.assertRaises(ValueError):
                reconstruct(self.s, {})


if __name__ == "__main__":
    unittest.main()
