"""Independent, inert auditor controls. Optional real proof receipt replay is read only."""

import argparse
import copy
import hashlib
import io
import json
import sys
import tarfile
import unittest
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).absolute().parent))
import audit as subject


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def json_bytes(doc):
    return (json.dumps(doc, separators=(",", ":"), sort_keys=True) + "\n").encode()


def archive(*extra, name="evidence/item", data=b"abc", pin=None):
    out = io.BytesIO()
    items = [
        ("evidence", tarfile.DIRTYPE, b""),
        (name, tarfile.REGTYPE, data),
        *extra,
        ("checksums.txt", tarfile.REGTYPE, f"{pin or sha(data)}  {name}\n".encode()),
    ]
    with tarfile.open(fileobj=out, format=tarfile.GNU_FORMAT, mode="w") as stream:
        for path, kind, value in items:
            info = tarfile.TarInfo(path)
            info.type, info.size = kind, len(value)
            stream.addfile(info, io.BytesIO(value))
    return out.getvalue()


class Formats(unittest.TestCase):
    def test_hash_without_extraction(self):
        for path in ["evidence/item", "evidence/" + 180 * "x"]:
            index = subject.Archive()
            index.scan(io.BytesIO(archive(name=path)))
            self.assertEqual(index.pins[path], sha(b"abc"))
            self.assertEqual(index.sizes[path], 3)
            self.assertNotIn(path, index.raw)

    def test_tar_safety(self):
        good = archive()
        for bad in [
            archive(name="/evidence/abs"),
            archive(name="evidence/../x"),
            archive(name="evidence/" + 1040 * "x"),
            archive(name="evidence/no-parent/x"),
            archive(name="evidence/a\\b"),
            archive(("evidence/item", tarfile.REGTYPE, b"abc")),
            archive(("evidence/symlink", tarfile.SYMTYPE, b"")),
            archive(("evidence/link", tarfile.LNKTYPE, b"")),
            archive(("evidence/fifo", tarfile.FIFOTYPE, b"")),
            archive(("evidence/unlisted", tarfile.REGTYPE, b"other")),
            archive(pin="0" * 64),
            good[:1100],
            good[:1029] + b"Y" + good[1030:],
            good + good,
            good[:-1] + b"Y",
        ]:
            with self.assertRaises((ValueError, tarfile.TarError)):
                subject.Archive().scan(io.BytesIO(bad))

    def test_budget_before_reading(self):
        index = subject.Archive()
        with self.assertRaisesRegex(ValueError, "oversized"):
            index.file(io.BytesIO(), "evidence/decision/item", (16 << 20) + 1)
        index.kept = 192 << 20
        with self.assertRaisesRegex(ValueError, "oversized"):
            index.file(io.BytesIO(), "evidence/decision/item", 1)

    def test_duplicate_keys_and_invalid_values(self):
        for raw in [
            b'{"v":1,"v":1}',
            b'{"a":{"x":2,"x":1}}',
            b'{"v":NaN}',
            b"Infinity",
        ]:
            with self.assertRaises(ValueError):
                subject.decode(raw)
        line = f"{sha(b'')}  file\n".encode()
        with self.assertRaises(ValueError):
            subject.sums(line + line)
        with self.assertRaises(ValueError):
            subject.same({"a": 0}, {"a": False}, "bool cannot replace integer")


class Coverage(unittest.TestCase):
    def test_all_groups_and_protected_ordinals(self):
        expected = {
            "cli-inputs": ("new", "openapi", "export", "check"),
            "cli-proof": ("prove", "certify", "build"),
            "cli-dev": ("dev", "use"),
            "cli-decision": ("report", "strict"),
            "cli-actions": ("test", "mutate"),
            "cli-late": ("test", "mutate"),
        }
        for protocol in ("legacy", "modern"):
            expected[protocol + "-writes"] = ("check", "prove", "test", "mutate")
            expected[protocol + "-observations"] = (
                "describe",
                "contracts",
                "goals",
                "report",
                "explain",
            )
            expected[protocol + "-late"] = ("test", "mutate")
        self.assertEqual(subject.PLAN, expected)
        paths = {
            "copy-starter": "a",
            "openapi": "aa",
            "export": "aa",
            "check": "aa",
            "prove": "aap",
            "certify": "aap",
            "build": "aap",
            "dev": "aap",
            "use": "p",
            "report": "d",
            "strict": "ps",
            "describe": "d",
            "contracts": "d",
            "goals": "d",
            "explain": "d",
            "test": "paap",
            "mutate": "paapaaaa",
        }
        for named, stages in paths.items():
            name = "new" if named == "copy-starter" else named
            observed = subject.losses(name)
            if name in {"test", "mutate"}:
                observed += subject.losses(name, late=True)
            wanted = [
                (stage, stages[:i].count(stage) + 1) for i, stage in enumerate(stages)
            ]
            self.assertCountEqual([(stage[0], k) for stage, k in observed], wanted)
            for stage, k in observed:
                actual = subject.stages_until(name, stage, k)
                self.assertEqual(
                    "".join(s[0] for s, _ in actual),
                    stages[: wanted.index((stage[0], k)) + 1],
                )
            with self.assertRaises(ValueError):
                subject.stages_until(name, "authorize", 99)

    def test_fresh_setups_and_restoration(self):
        for transport in ("cli", "legacy", "modern"):
            for name in ("test", "mutate"):
                early = [("missing", 1), ("swapped", 1), ("prove", 1), ("authorize", 1)]
                late = [
                    ("authorize", k) for k in range(2, 3 if name == "test" else 7)
                ] + [("prove", 2)]
                for later, losses in ((False, early), (True, late)):
                    wanted = []
                    for phase, n in [("positive", 1), *losses, ("positive", 1)]:
                        if phase not in ("missing", "swapped"):
                            wanted.append(("certify", "cli", "positive", 1, True))
                            if name == "mutate":
                                wanted.append(("test", "cli", "positive", 1, True))
                        wanted.append((name, transport, phase, n, False))
                    self.assertEqual(
                        list(subject.roster(name, transport, later)), wanted
                    )

    def test_new_and_existing_server_paths(self):
        for i, (stage, ordinal) in enumerate(
            (("authorize", 1), ("authorize", 2), ("prove", 1))
        ):
            self.assertEqual(
                list(subject.roster(f"cold-{i}", "cli", False)),
                [
                    ("dev", "cli", stage, ordinal, False),
                    ("dev", "cli", "positive", 1, False),
                ],
            )
        self.assertEqual(
            list(subject.roster("dev", "cli", False)),
            [
                ("dev", "cli", "positive", 1, False),
                ("use", "cli", "missing", 1, False),
                ("use", "cli", "swapped", 1, False),
                ("use", "cli", "positive", 1, False),
            ],
        )


class Replies(unittest.TestCase):
    def refusal(self):
        return {
            "schemaVersion": 1,
            "command": "mutate",
            "exit": 6,
            "elapsedMs": 1,
            "result": "REJECTED",
            "projectId": "hello",
            "snapshot": "s",
            "invocationId": "p-" + "7" * 32,
            "runId": None,
            "freshness": "CURRENT",
            "complete": None,
            "decision": None,
            "proof": None,
            "elf": None,
            "sha256": None,
            "address": None,
            "port": None,
            "description": None,
            "contracts": [],
            "artifacts": [],
            "limitations": [],
            "data": {},
            "diagnostics": [
                {
                    "exit": 6,
                    "code": "CHECKER_REJECTED",
                    "phase": "acceptance",
                    "severity": "error",
                    "facts": ["request 57", "kind Storage"],
                    "message": "missing checker trace file",
                }
            ],
        }

    def validate(self, reply):
        profile = SimpleNamespace(
            project="hello",
            snap="s",
            host=SimpleNamespace(invocations=set(), runs=set()),
        )
        return subject.validate_reply(
            profile, reply, "mutate", "cli", "authorize", None, "57", False, False
        )

    def test_denial_must_match_loss(self):
        self.assertEqual(
            self.validate(self.refusal())["diagnostic"], "CHECKER_REJECTED"
        )
        for field, value in [
            ("code", "IO_ERROR"),
            ("message", "missing rejection.json"),
            ("exit", 3),
            ("facts", ["request 58", "kind Storage"]),
        ]:
            reply = self.refusal()
            reply["diagnostics"][0][field] = value
            with self.assertRaises(ValueError):
                self.validate(reply)

    def test_no_decision_or_effect_on_refusal(self):
        for field, value in [
            ("complete", True),
            ("decision", "PASS"),
            ("proof", "PROVED"),
            ("port", 8080),
            ("result", "MUTATIONS_CHECKED"),
            ("exit", 0),
            ("data", {"mutations": []}),
            ("diagnostics", []),
        ]:
            reply = self.refusal()
            reply[field] = value
            with self.assertRaises(ValueError):
                self.validate(reply)

    def test_historical_issue_is_displayed_only(self):
        run = "p-" + "8" * 32
        issue = {"code": "OPEN_GOAL", "exit": 4, "goal": "known"}
        index = subject.Archive()
        index.raw[run + "/state.json"] = json_bytes({"diagnostics": [issue]})
        reply = self.refusal()
        reply.update(
            command="explain",
            exit=0,
            result="READ",
            runId=run,
            freshness="CURRENT",
            diagnostics=[issue],
            complete=None,
            data={"diagnostic": issue},
        )

        def replay():
            fixture = SimpleNamespace(
                project="hello",
                snap="s",
                a=index,
                out="",
                host=SimpleNamespace(invocations=set(), runs=set()),
            )
            return subject.validate_reply(
                fixture, reply, "explain", "modern", "positive", run, None, False, False
            )

        self.assertIsNone(replay()["diagnostic"])
        reply["data"]["diagnostic"] = dict(issue, goal="other")
        with self.assertRaises(ValueError):
            replay()

    def test_explicit_rejection_report(self):
        profile = SimpleNamespace(a=subject.Archive(), out="")
        raw = {
            "run": {"runId": "r", "status": "REJECTED"},
            "diagnostics": [{"exit": 6}],
        }
        reply = {"data": {"report": raw}, "diagnostics": raw["diagnostics"]}
        profile.a.raw["r/report.md"] = (
            "# Proven guarantee report\n\n**REJECTED** · x".encode()
        )

        def run():
            profile.a.raw["r/report.json"] = json_bytes(raw)
            return subject.report(profile, reply, False, True, "r", False)

        self.assertEqual(run(), "r/")
        for status in ("PASS", "FULL", "PARTIAL", "WORKING", "UNKNOWN"):
            raw["run"]["status"] = status
            with self.assertRaises(ValueError):
                run()
        raw["run"]["status"] = "REJECTED"
        profile.a.raw["r/report.md"] = (
            "# Proven guarantee report\n\n**PASS** · x".encode()
        )
        with self.assertRaises(ValueError):
            run()


class Protocol(unittest.TestCase):
    def transcript(self, modern):
        protocol = "2026-07-28" if modern else "2025-11-25"
        client = {"name": "proven-control-observer", "version": "1"}
        prefix = "io.modelcontextprotocol/"
        hello = {"capabilities": {"tools": {}}, "serverInfo": {"name": "proven"}}
        if modern:
            hello.update(supportedVersions=[protocol])
            seq = [{"id": 1, "method": "server/discover", "params": {}}]
        else:
            hello.update(protocolVersion=protocol)
            seq = [
                {
                    "id": 1,
                    "method": "initialize",
                    "params": {
                        "protocolVersion": protocol,
                        "clientInfo": client,
                        "capabilities": {},
                    },
                },
                {"method": "notifications/initialized", "params": {}},
            ]
        seq.extend(
            [
                {"id": 2, "method": "tools/list", "params": {}},
                {
                    "id": 3,
                    "method": "tools/call",
                    "params": {"name": "proven_check", "arguments": {"snapshot": "s"}},
                },
            ]
        )
        for item in seq:
            item["jsonrpc"] = "2.0"
            if modern:
                item["params"]["_meta"] = {
                    prefix + "protocolVersion": protocol,
                    prefix + "clientInfo": client,
                    prefix + "clientCapabilities": {},
                }
        catalog = {
            "tools": [
                {"name": "proven_" + name}
                for name in [
                    "describe",
                    "contracts",
                    "explain",
                    "goals",
                    "report",
                    "check",
                    "prove",
                    "test",
                    "mutate",
                ]
            ]
        }
        data = {
            "isError": True,
            "structuredContent": {"exit": 6},
            "content": [{"type": "text", "text": '{"exit":6}'}],
        }
        replies = []
        for i, payload in enumerate([hello, catalog, data], 1):
            if modern:
                payload.update(
                    resultType="complete",
                    _meta={
                        "dev.proven/schemaVersion": 1,
                        prefix + "serverInfo": {"name": "proven"},
                    },
                )
            replies.append({"id": i, "jsonrpc": "2.0", "result": payload})
        return seq, replies

    def test_negotiation_and_binding(self):
        def run(version, sent, replies):
            return subject.rpc(
                version,
                "check",
                {"snapshot": "s"},
                b"".join(map(json_bytes, sent)),
                b"".join(map(json_bytes, replies)),
                False,
            )

        for version in ("legacy", "modern"):
            for kind in (
                "missing",
                "extra",
                "text",
                "error",
                "id",
                "catalog",
                "arguments",
            ):
                sent, replies = self.transcript(version == "modern")
                self.assertEqual(run(version, sent, replies), {"exit": 6})
                if kind == "missing":
                    sent.pop(0)
                if kind == "extra":
                    replies.append(replies[0])
                if kind == "text":
                    replies[-1]["result"]["content"][0]["text"] = '{"exit":0}'
                if kind == "error":
                    replies[-1]["result"]["isError"] = False
                if kind == "id":
                    replies[-1]["id"] = 4
                if kind == "catalog":
                    replies[1]["result"]["tools"].pop()
                if kind == "arguments":
                    sent[-1]["params"]["arguments"]["snapshot"] = "foreign"
                with self.assertRaises(ValueError):
                    run(version, sent, replies)

    def test_typed_frame(self):
        # Minimal inert grammar sample. 'p' occurs in two distinct namespaces.
        trust = dict(
            zip(
                [
                    "project",
                    "profile",
                    "policy",
                    "specification",
                    "permissions",
                    "roots",
                    "checker",
                ],
                ["p", "h", "p", "s", "a", "r", "c"],
                strict=True,
            )
        )
        base = {
            "trust": trust,
            "classes": {"src": "read"},
            "extra": [],
            "protected": [],
        }
        scope = {
            "project": "p",
            "profile": "h",
            "inputs": "i",
            "revision": "g",
            "run": "u",
        }
        doc = {
            "authority": {
                "live": scope,
                "baseline": base,
                "stage": "authorize",
                "rights": [{"target": "src", "access": "read"}],
            }
        }
        names = ["object", *trust, "input", "revision", "run"]
        ids = [
            {"kind": n, "token": i, "value": v}
            for i, (n, v) in enumerate(
                zip(names, ["src", *trust.values(), "i", "g", "u"], strict=True), 1
            )
        ]
        challenge = {"nonce": 77, "request": 91}
        wire, result = subject.successful_frame(doc, ids, challenge)
        self.assertEqual(result, b"1 1 77 91 0\n")
        self.assertEqual(
            wire,
            b"1 1 77 91 2 3 4 5 6 7 8 1 1 1 0 2 0 1 0 0 "
            b"2 3 4 5 6 7 8 1 1 1 2 3 9 10 11 2 3 9 10 11 1 1 1 1 1 "
            b"1 2 3 9 10 11 91 1 1 1 2 3 4 5 6 7 8 1 1 1 0 2 0 1 0 0 0\n",
        )
        ids[3]["token"] = 2
        with self.assertRaises(ValueError):
            subject.successful_frame(doc, ids, challenge)


class Matrix(unittest.TestCase):
    """Checker of conflicts only. No synthetic row is passed to the live audit."""

    def fixture(self):
        return {
            group: {
                "status": "MATCH",
                "productSha256": "expected",
                "cliSha256": "cli",
                "hosted": {
                    "conclusion": "success",
                    "captureSha256": f"capture-{group}",
                    "archiveSha256": f"archive-{group}",
                    "zipSha256": f"zip-{group}",
                    "artifact": n + 100,
                    "job": n + 1,
                },
                "calls": [
                    {
                        "checkerRequests": [f"challenge-{group}"],
                        "observedRun": group,
                        "requestedRun": None,
                        "invocation": f"invocation-{group}",
                    }
                ],
            }
            for n, group in enumerate(subject.PLAN)
        }

    def test_incomplete_or_failed_group(self):
        for selected in ("cli-proof", "legacy-writes", "modern-late"):
            for kind in (
                "missing",
                "REJECTED",
                "MISSING",
                "skipped",
                "failure",
                "unhosted",
            ):
                groups = self.fixture()
                if kind == "missing":
                    del groups[selected]
                elif kind == "unhosted":
                    groups[selected]["hosted"] = None
                elif kind == "failure":
                    groups[selected]["hosted"]["conclusion"] = "failure"
                else:
                    groups[selected]["status"] = kind
                self.assertIn(selected, subject.consistency("expected", groups))

    def test_no_mix_or_reuse(self):
        a, b = "cli-proof", "legacy-late"
        groups = self.fixture()
        self.assertFalse(subject.consistency("expected", groups))
        groups[a]["productSha256"] = "different"
        self.assertIn(a, subject.consistency("expected", groups))
        groups = self.fixture()
        groups[b]["cliSha256"] = "different"
        self.assertIn("executable", subject.consistency("expected", groups))
        for key in ("captureSha256", "archiveSha256", "zipSha256", "job", "artifact"):
            groups = self.fixture()
            groups[a]["hosted"][key] = groups[b]["hosted"][key]
            self.assertEqual(set(subject.consistency("expected", groups)), {a, b})
        for key in ("checkerRequests", "observedRun", "invocation"):
            groups = self.fixture()
            groups[a]["calls"][0][key] = groups[b]["calls"][0][key]
            self.assertEqual(set(subject.consistency("expected", groups)), {a, b})

    def test_unsafe_inputs_stop_before_replay(self):
        with self.assertRaisesRegex(ValueError, "unknown index"):
            subject.combined(
                {
                    "format": "proven.decision.index.v1",
                    "groups": {"ci": {}},
                    "revision": "x",
                },
                Path("index.json"),
                "invalid",
            )
        with self.assertRaisesRegex(ValueError, "SHA-256"):
            subject.pinned_document(Path(__file__), "0" * 64)
        with self.assertRaisesRegex(ValueError, "wrong or incomplete capture"):
            doc = {
                "format": "untrusted",
                "archiveSha256": None,
                "artifact": None,
                "group": None,
                "runId": None,
                "source": None,
                "scope": None,
                "conclusion": None,
                "job": None,
                "workflowSha256": None,
                "zipSha256": None,
                "observationSha256": None,
            }
            import tempfile

            with tempfile.TemporaryDirectory() as tmp:
                target = Path(tmp) / "capture.json"
                body = json_bytes(doc)
                target.write_bytes(body)
                subject.hosted(target, sha(body), None, "cli-proof", "gh-2-1", None)


class Production(unittest.TestCase):
    def test_no_cache_or_unbound_publish(self):
        binary = "bazel-out/k8-fastbuild/bin/app/hello"
        compiler = "bazel-out/k8-fastbuild/bin/external/rattle+/rattle"
        verdict = binary + ".verdict"
        elf = sha(b"inert")

        def artifact(path, digest):
            return {
                "path": path,
                "digest": {"hashFunctionName": "SHA-256", "hash": digest},
                "symlinkTargetPath": "",
            }

        base = {
            "targetLabel": "//app:hello",
            "runner": "processwrapper-sandbox",
            "cacheHit": False,
            "exitCode": 0,
            "status": "",
            "metrics": {},
        }
        first = dict(
            base,
            commandArgs=[
                compiler,
                "verdict",
                "--crate-name",
                "hello",
                "--output",
                verdict,
            ],
            inputs=[artifact(compiler, subject.CHECKER["compiler"])],
            actualOutputs=[artifact(verdict, elf)],
            mnemonic="RattleVerdict",
            listedOutputs=[verdict],
        )
        last = dict(
            base,
            commandArgs=["/bin/bash", "-c", 'cp "$1" "$2"', "", verdict, binary],
            inputs=[artifact(verdict, elf)],
            actualOutputs=[artifact(binary, elf)],
            listedOutputs=[binary],
            mnemonic="RattlePublish",
        )

        def wire(*rows):
            return b"".join(json_bytes(row).strip() for row in rows)

        self.assertEqual(len(subject.spawned(wire(first, last))), 2)
        for invalid in (
            wire(first),
            wire(last, first),
            wire(first, first, last),
            wire(dict(first, cacheHit=True), last),
            wire(dict(first, inputs=[artifact(compiler, elf)]), last),
            wire(first, dict(last, actualOutputs=[artifact(binary, "0" * 64)])),
            wire(first, dict(last, exitCode=1)),
            wire(first, dict(last, commandArgs=["something-else"])),
        ):
            with self.assertRaises(ValueError):
                subject.spawned(invalid)


def calibrate(argv):
    """Replay a real positive CLI proof capture. Only copies in memory change."""
    flags = argparse.ArgumentParser(description=calibrate.__doc__, allow_abbrev=False)
    flags.add_argument("--archive", required=True, type=Path)
    flags.add_argument("--sha256", required=True)
    flags.add_argument("--revision", required=True)
    flags.add_argument("--run-id", required=True)
    args = flags.parse_args(argv)
    original = subject.Archive().load(args.archive, args.sha256)
    src = subject.Source(args.revision)

    def verify(index):
        return subject.audit(index, src, "cli-proof", args.run_id)

    positive = verify(original)
    if positive["counts"] != {
        "positive": 6,
        "missing": 3,
        "swapped": 3,
        "authorize": 6,
        "prove": 3,
        "consumed": 27,
    }:
        raise AssertionError("incorrect proof control counts")

    def refuse(label, reason, edits):
        # Pretend the archive and snapshot manifests have also been resealed.
        # This exercises the semantics even when the file digests all match.
        index = copy.copy(original)
        index.raw, index.pins, index.sizes = (
            original.raw.copy(),
            original.pins.copy(),
            original.sizes.copy(),
        )

        def overwrite(key, data):
            if key not in index.pins:
                raise AssertionError(f"unknown original key {key}")
            if data is None:
                index.raw.pop(key, None)
                del index.pins[key], index.sizes[key]
                return
            raw = data if type(data) is bytes else json_bytes(data)
            index.raw[key] = raw
            index.pins[key] = sha(raw)
            index.sizes[key] = len(raw)

        for key, data in edits.items():
            overwrite(key, data)
        overwrite(area + "retained.json", index.objects(area + "retained/"))
        overwrite(
            "checksums.txt",
            "".join(
                f"{d}  {k}\n"
                for k, d in sorted(index.pins.items())
                if k != "checksums.txt"
            ).encode(),
        )
        try:
            verify(index)
        except ValueError as err:
            if reason not in str(err):
                raise AssertionError(f"{label} failed for wrong reason: {err}") from err
            print(f"refused {label} ({reason})")
        else:
            raise AssertionError(f"accepted {label}")

    area = "evidence/decision/prove/"
    missing = area + "002-cli-prove-missing-1/"
    swapped = area + "003-cli-prove-swapped-1/"
    late = area + "005-cli-prove-authorize-2/"
    fault = area + "006-cli-prove-prove-1/"
    restore = area + "007-cli-prove-positive-1/"
    refuse(
        "same binary substituted",
        "wrong removal",
        {swapped + "damage.json": original.doc(missing + "damage.json")},
    )
    refuse("missing removal", "missing raw", {missing + "damage.json": None})
    refuse(
        "lost outcome replaced by restoration",
        "unexpected process exit",
        {fault + "stdout": original.bytes(restore + "stdout")},
    )
    refuse("orphaned restoration", "missing raw", {restore + "record.json": None})
    refuse(
        "wrong ordinal",
        "unrelated lost-result",
        {late + "lost.json": dict(original.doc(late + "lost.json"), ordinal=1)},
    )
    refuse(
        "false accepted stage",
        "unrecognized authorization",
        {late + "record.json": dict(original.doc(late + "record.json"), consumed={})},
    )
    deny = original.doc(fault + "stdout")
    deny["diagnostics"][0]["code"] = "UNRELATED_IO"
    refuse("diagnostic substitution", "unrelated loss", {fault + "stdout": deny})
    before = original.doc(late + "before.json")
    before["previous"].pop(next(iter(before["previous"])))
    refuse(
        "old decision erased",
        "wrong incoming controller state",
        {late + "before.json": before},
    )
    after = original.doc(fault + "after.json")
    after["artifacts"]["published"].clear()
    refuse("old publication erased", "unapproved effect", {fault + "after.json": after})
    loss = original.doc(fault + "lost.json")
    req = area + "retained/checker/requests/" + loss["request"] + "/"
    process = original.doc(req + "process.json")
    refuse(
        "timeout substituted",
        "checker deadline",
        {req + "process.json": dict(process, elapsedMicros=31_000_000)},
    )
    result = original.bytes(req + "lost-stdout").removesuffix(b"0\n") + b"1\n"
    final = original.doc(req + "final.json")
    final["files"]["stdout"] = sha(result)
    loss["stdoutSha256"] = sha(result)
    loss["finalSha256"] = sha(json_bytes(final))
    refuse(
        "nonaffirmative checker result with updated file hashes",
        "non-affirmative",
        {
            req + "lost-stdout": result,
            req + "final.json": final,
            fault + "lost.json": loss,
        },
    )
    if verify(original) != positive:
        raise AssertionError("positive control changed")
    print("unchanged positive control matched before and after the rejection tests")


if __name__ == "__main__":
    if sys.argv[1:2] == ["--calibration"]:
        calibrate(sys.argv[2:])
    else:
        unittest.main()
