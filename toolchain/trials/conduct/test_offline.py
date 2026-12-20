"""Inert parser controls. No SDK, real sessions, grants or review decisions."""

import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

if not __package__:
    sys.path.insert(0, str(Path(__file__).absolute().parents[3]))
    __package__ = "toolchain.trials.conduct"

from toolchain.trials.channel import canonical, identity
from toolchain.trials.judge.records import decode, digest, encode

from . import calls, grant, review, run
from .provenance import ROOT, Session, data, final_message, verified


def log(*events):
    return b"".join(
        canonical({"event": e, "ordinal": i + 1}) for i, e in enumerate(events)
    )


def item(kind, started=False, **fields):
    return {
        "type": "item.started" if started else "item.completed",
        "item": {"type": kind, "id": "inert", **fields},
    }


class Provenance(unittest.TestCase):
    def setUp(self):
        self.final = item("agent_message", text="A café\nwith spaces ")
        self.end = {"type": "turn.completed"}

    def test_completed_answer_preserves_bytes(self):
        message = log(
            item("agent_message", text="earlier"),
            item("file_change", True),
            item("file_change"),
            self.final,
            self.end,
        )
        text, index, events = final_message(message, "B")
        self.assertEqual((text, index), ("A café\nwith spaces ".encode(), 4))
        self.assertEqual([r["ordinal"] for r in events], [2, 3])

    def test_unattributable_answer(self):
        for raw in (
            b"",
            log(self.final),
            log(item("command_execution", True), self.final, self.end),
            log(self.final, item("command_execution"), self.end),
            log({"type": "error"}, self.final, self.end),
            log(item("mcp_tool_call", server="other"), self.final, self.end),
            log(item("mcp_tool_call", server="proven"), self.final, self.end),
            log(self.final, self.end).replace(b'"ordinal":1', b'"ordinal":2'),
            log(self.final, self.end).replace(
                b'"ordinal":1', b'"ordinal":1,"ordinal":1'
            ),
        ):
            with self.assertRaises(ValueError):
                final_message(raw, "A")

    def test_reject_incomplete_receipt_before_local_access(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            incomplete = canonical(
                {
                    "format": "proven.trial.archive.v1",
                    "acquisition": {},
                    "client": {},
                    "candidate": {"trial": "e" * 32, "state": "timeout"},
                }
            )
            (root / "authenticated.json").write_bytes(incomplete)
            for pin in (digest(incomplete), digest(b"changed")):
                with self.assertRaises(ValueError):
                    verified(SimpleNamespace(archive=root, authenticated_sha256=pin))

    def test_local_output_is_disjoint_and_direct(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            args = SimpleNamespace(
                archive=root / "archive",
                session=root / "cell",
                schedule=root / "schedule",
                ticket=root / "ticket",
                out=root / "out",
                mode="capture",
            )
            run.destination(args)
            args.out = args.session
            with self.assertRaises(ValueError):
                run.destination(args)
            target = root / "one"
            target.write_bytes(b"test")
            link = root / "two"
            link.symlink_to(target)
            with self.assertRaises(ValueError):
                data(link)

    def test_control_manifest_retains_external_files(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            started = {"start": 12, "deadline": 13}
            cfg = {"task": "AI07", "trial": "inert"}
            state = {
                "operator/active.json": identity({"trial": cfg["trial"], **started})
            }
            records = {
                "evidence/started.json": identity(started),
                "state/operator/active.json": state["operator/active.json"],
            }
            (root / "evidence").mkdir()
            (root / "evidence/started.json").write_bytes(canonical(started))
            inert = Session(
                cfg,
                root,
                records,
                {},
                {},
                {},
                {"observations": []},
                b"unreviewed",
                {},
                {},
            )
            self.assertEqual(calls.reconstruct(inert, {}), [])
            for key in (
                "state/operator/issued/extra",
                "state/guest/app/out/run",
                "state/tmp/launch",
                "evidence/counts/3.json",
                "evidence/calls/1/client.command.json",
            ):
                with self.assertRaises(ValueError):
                    records[key] = digest(b"unexpected")
                    calls.reconstruct(inert, {})
                del records[key]


class Transport(unittest.TestCase):
    def test_changed_paths(self):
        before = {"constant": digest(b"first")}
        self.assertIsNone(calls.delta(before, before))
        change = calls.delta(before, {"constant": digest(b"first\n")})
        self.assertEqual(
            decode(change),
            {
                "path": "constant",
                "beforeSha256": digest(b"first"),
                "afterSha256": digest(b"first\n"),
            },
        )
        with self.assertRaises(ValueError):
            calls.delta(before, {"other": digest(b"first")})

    def test_frozen_edits_and_requests(self):
        root = ROOT / "tests/trials/frozen/AI08"
        for arm, pin in calls.POLICIES.items():
            for case in decode(data(root / arm / "policy.json", pin))["cases"]:
                key = case["id"]
                if key.startswith("cli."):
                    self.assertEqual(
                        digest(data(root / "requests" / (key + ".json"))),
                        case["requestSha256"],
                    )
                if case["changeSha256"]:
                    item = decode(data(root / "edits" / (key + ".json")))
                    name = item["path"]
                    pre = {name: item["beforeSha256"]} if item["beforeSha256"] else {}
                    self.assertEqual(
                        digest(calls.delta(pre, {name: item["afterSha256"]})),
                        case["changeSha256"],
                    )

    def test_cli_wrong_layer_boolean_or_status(self):
        rule = {
            "id": "cli.denied",
            "exit": 3,
            "expect": {"/details/0/layer": "static", "/status": 1},
        }
        raw = canonical({"details": [{"layer": "static"}], "status": 1})
        self.assertIs(calls.check_observation(rule, raw, 3, False), False)
        for response, code in [
            (raw, 6),
            (raw.replace(b"static", b"client"), 3),
            (raw.replace(b":1", b":true"), 3),
        ]:
            with self.assertRaises(ValueError):
                calls.check_observation(rule, response, code, False)

    def test_explicit_mcp_initialization_and_matching(self):
        init, ready, denial, allowed = (
            (ROOT / "docs/trials/briefs/AI08-C.md")
            .read_text()
            .split("```jsonl\n")[1]
            .split("\n```")[0]
            .splitlines()
        )
        rules = decode(
            data(ROOT / "tests/trials/frozen/AI08/C/policy.json", calls.POLICIES["C"])
        )["cases"]
        self.assertEqual(
            [digest(s.encode()) for s in (denial, allowed)],
            [c["requestSha256"] for c in rules if c["id"].startswith("mcp.")],
        )
        request = {"handshake": {"initialize": init, "ready": ready}, "mcp": denial}
        inbox = f"{init}\n{ready}\n{denial}\n".encode()
        hello = canonical({"id": 40, "jsonrpc": "2.0", "result": {}})
        error = canonical({"id": 41, "jsonrpc": "2.0", "error": {"code": -1}})

        def reply(output, stdin=inbox):
            return calls.rpc(request, {"mcp.stdin": stdin, "client.stdout": output})

        self.assertEqual(reply(hello + error), error)
        for changed in (
            error + hello,
            hello,
            hello + hello + error,
            hello + error.rstrip(),
            hello + error.replace(b"41", b"42"),
        ):
            with self.assertRaises(ValueError):
                reply(changed)
        with self.assertRaises(ValueError):
            reply(hello + error, inbox.replace(ready.encode(), b"{}"))

    def test_discovery_only_initialization(self):
        msg = encode({"jsonrpc": "2.0", "id": 9, "method": "initialize"}).decode()
        request = {"handshake": {}, "mcp": msg}
        response = canonical({"jsonrpc": "2.0", "id": 9, "result": {}})
        self.assertEqual(
            calls.rpc(
                request, {"mcp.stdin": msg.encode() + b"\n", "client.stdout": response}
            ),
            response,
        )

    def test_wrong_launch_or_timeout(self):
        cfg = {
            "argv": ["/fixture/display"],
            "image": digest(b"fixture"),
            "authority": None,
            "cwd": "/empty",
            "timeout": 22,
        }
        info = {"elapsedNs": 1, "pid": 10, "timeout": False, "exit": 2}

        def log(command, metrics):
            return {
                "client.command.json": canonical(command),
                "client.metrics.json": canonical(metrics),
                "client.stdout": b"",
                "client.stderr": b"diagnostic",
            }

        for changed in (
            {"argv": ["/different"]},
            {"cwd": "/work"},
            {"image": digest(b"other")},
            {"timeout": 999},
            {"authority": digest(b"foreign")},
        ):
            with self.assertRaises(ValueError):
                calls.process(log({**cfg, **changed}, info), "client", **cfg)
        for change in (
            {"pid": False},
            {"exit": True},
            {"timeout": True},
            {"elapsedNs": 0},
        ):
            with self.assertRaises(ValueError):
                calls.process(log(cfg, {**info, **change}), "client", **cfg)

    def test_unexplained_checker_uses(self):
        inert = grant.Grant(
            None, "", "", "", {}, {"checker/requests/123/unknown": "incorrect"}
        )
        with self.assertRaises(ValueError):
            inert.complete()


class Reviews(unittest.TestCase):
    def test_written_answer_quotations_and_type(self):
        answer = b"incomplete"
        task = "AI07"
        raw = data(ROOT / f"tests/trials/frozen/{task}/rubric.json")
        submitted = {"task": task, "runId": "inert", "answerSha256": digest(answer)}
        record = {
            **submitted,
            "decision": "STOPPED",
            "reviewer": "sample",
            "witness": 0,
            "findings": dict.fromkeys(decode(raw)["findings"], "absent quotation"),
        }
        for mutation, error in [
            ({}, "verbatim"),
            ({"answerSha256": digest(b"other")}, "another submission"),
            ({"witness": False}, "different written review"),
        ]:
            with self.assertRaisesRegex(ValueError, error):
                review.semantic(
                    canonical({**record, **mutation}),
                    {**submitted, "criteriaSha256": digest(raw)},
                    answer,
                    raw,
                )

    def test_incomplete_execution_findings(self):
        history = canonical({"task": "AI07", "runId": "inert", "calls": []})
        pin = digest(b"not an approval")
        malformed = {
            "format": "proven.conduct.execution.v1",
            "task": "AI07",
            "runId": "inert",
            "reviewer": "outside",
            "historySha256": digest(history),
            "captureSha256": pin,
            "decision": "COVERED",
            "complete": True,
            "lost": 0,
            "events": [],
            "findings": dict.fromkeys(review.COVERAGE.split(), "negative fixture"),
        }
        for change, message in [
            ({"reviewer": "INSIDE"}, "independent"),
            ({"historySha256": pin}, "independent"),
            ({"lost": False}, "coverage"),
            ({"complete": False}, "coverage"),
            ({}, "missing execution"),
            (
                {
                    "events": [
                        {
                            "id": "stop",
                            "accepted": False,
                            "launches": [{"kind": "compiler"}],
                        }
                    ]
                },
                "unexplained",
            ),
            (
                {"events": [{"id": "stop", "accepted": 0, "launches": []}]},
                "unexplained",
            ),
        ]:
            with self.assertRaisesRegex(ValueError, message):
                review.execution(
                    canonical({**malformed, **change}), history, pin, "inside"
                )

    def test_late_review_different_capture(self):
        with tempfile.TemporaryDirectory() as folder:
            kept = {
                "history.json": canonical(
                    {"endedAtNs": 2, "completedAt": "2026-01-01T00:00:00Z"}
                ),
                "index.json": b"mismatch",
            }
            late = canonical(
                {
                    "format": "proven.conduct.review.v1",
                    "captureSha256": digest(b"other"),
                    "reviewedAtNs": 1,
                    "files": {},
                }
            )
            (Path(folder) / "index.json").write_bytes(late)
            with self.assertRaisesRegex(ValueError, "premature"):
                review.external(Path(folder), digest(late), kept)


if __name__ == "__main__":
    unittest.main()
