"""Observer unit tests only. Never invoke a worker, SDK, application or verifier."""

import argparse
import copy
import hashlib
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

HERE = Path(__file__).absolute().parent
sys.path[:0] = [str(HERE), str(HERE.parents[2])]
import client
import hosted
import probe
import ticket

APP = Path("/work/guest/target")
RUN = "p-" + "0" * 32


def refusal():
    raw = dict.fromkeys(client.mcp.FIELDS)
    raw.update(
        command="describe",
        schemaVersion=1,
        exit=3,
        result="REJECTED",
        data={},
        contracts=[],
        diagnostics=[
            {
                "code": "SDK_PIN",
                "exit": 3,
                "severity": "error",
                "phase": "policy",
                "message": "SDK input changed at share/checker/program",
            }
        ],
    )
    return raw


class Offline(unittest.TestCase):
    def test_default_grant(self):
        self.assertEqual(set(client.ENV), {"HOME", "XDG_CACHE_HOME", "PATH", "LANG", "TZ"})
        self.assertEqual(
            client.invocation("new", APP, None),
            (["/sdk/bin/proven", "new", APP.name, "--json"], APP.parent),
        )
        self.assertEqual(
            client.invocation("read-report", APP, RUN), (["/sdk/bin/proven", "mcp"], APP)
        )
        for command, run in (
            ("prove", RUN),
            ("read-report", None),
            ("test", "../cross"),
            ("strict", "--foreign"),
            ("shell", None),
        ):
            with self.assertRaises(ValueError):
                client.invocation(command, APP, run)

    def test_phase_closure(self):
        self.assertEqual(set(probe.PHASES), set(probe.ROUTE))
        self.assertEqual(set(probe.PHASES), {"baseline", "missing", "swapped", "recovery"})
        self.assertEqual(
            [op for _, op, _ in probe.ROUTE["baseline"]],
            ["new", "describe", "check", "prove", "test", "mutate", "strict", "read-report"],
        )
        for name in probe.DAMAGED:
            self.assertEqual(
                probe.ROUTE[name],
                [
                    ("recovery", "new", name),
                    ("sample", "check", name),
                    ("sample", "prove", name),
                    ("sample", "strict", name),
                    ("sample", "describe", name),
                    ("sample", "read-report", name),
                ],
            )
        self.assertEqual(
            [f for _, _, f in probe.ROUTE["recovery"] if f],
            ["authorize", "prove", "strict", "display"],
        )
        self.assertEqual(probe.ROUTE["recovery"][-2:], probe.ROUTE["baseline"][-2:])

    def test_usage_is_never_an_sdk_refusal(self):
        raw = refusal()
        raw.update(
            command="usage",
            exit=2,
            artifacts=[],
            diagnostics=[
                {
                    "code": "INVALID_ARGUMENT",
                    "phase": "usage",
                    "exit": 2,
                }
            ],
        )
        client.parser_response(raw, "bad-flag")
        with self.assertRaises(ValueError):
            client.response(raw, "check", None, APP, "project", "source", "missing")
        raw.update(
            command="help",
            result="HELP",
            exit=0,
            diagnostics=[],
            data={"help": "proven check [--help]"},
        )
        client.parser_response(raw, "check-help")
        raw.update(snapshot="unexpected")
        with self.assertRaises(ValueError):
            client.parser_response(raw, "check-help")

    def test_check_only_allows_the_native_bazel_marker(self):
        with tempfile.TemporaryDirectory() as td:
            project = Path(td).resolve()
            path = project / "out" / RUN / "check/link"
            path.mkdir(parents=True)
            log = path / "attempt.log"
            reply = {
                "runId": RUN,
                "exit": 0,
                "data": {"development": {"attempts": [{"logRef": log.name}]}},
            }
            line = b"INFO: Running command line: bazel-bin/app/hello.dev\n"
            log.write_bytes(b"other\n" + line + b"stdout\n")
            self.assertEqual(client.expected_stderr(project, "check", reply), line)
            log.write_bytes(b"other " + line)
            self.assertEqual(client.expected_stderr(project, "check", reply), b"")
            reply["data"]["development"]["attempts"][0]["logRef"] = "../link/attempt.log"
            with self.assertRaises(ValueError):
                client.expected_stderr(project, "check", reply)

    def test_minimal_refusal_is_distinct(self):
        reply = refusal()
        args = ("describe", None, APP, "project", "source")
        client.response(reply, *args, "missing")
        client.response(reply, *args, "swapped")
        with self.assertRaises(ValueError):
            client.response(reply, *args, "display")
        for key, altered in (
            ("decision", "PASS"),
            ("result", "READ"),
            ("exit", 0),
            ("complete", 0),
            ("proof", "PROVED"),
            ("projectId", "other"),
            ("data", {"request": 1}),
            ("diagnostics", [{**reply["diagnostics"][0], "message": "changed install"}]),
        ):
            with self.subTest(key=key), self.assertRaises(ValueError):
                client.response({**reply, key: altered}, *args, "missing")
        with self.assertRaises(ValueError):
            client.response(
                {**reply, "command": "read-report", "runId": "foreign"},
                "read-report",
                RUN,
                APP,
                "project",
                "source",
                "swapped",
            )

    def test_storage_and_missing_are_distinct(self):
        reply = refusal()
        reply.update(
            exit=6,
            diagnostics=[
                {
                    "code": "CHECKER_REJECTED",
                    "severity": "error",
                    "exit": 6,
                    "phase": "acceptance",
                    "message": "missing checker trace file",
                    "facts": ["request 9", "kind Storage"],
                }
            ],
        )
        args = ("describe", None, APP, "project", "source")
        client.response(reply, *args, "display")
        with self.assertRaises(ValueError):
            client.response(reply, *args, "missing")
        reply["diagnostics"][0]["facts"][1] = "kind Timeout"
        with self.assertRaises(ValueError):
            client.response(reply, *args, "display")

    def test_private_views_and_no_original_edits(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            original = hosted.fresh(root / "checker")
            (original / "binding.json").write_bytes(b"fixture")
            (original / "program").write_bytes(b"original")
            substitute = root / "inert"
            substitute.write_bytes(b"\x7fELF invalid local test bytes")
            source = probe.snapshot(original)
            hashes = {"binding": source["binding.json"], "elf": source["program"]}
            with patch.dict(probe.PIN, hashes):
                area = hosted.fresh(root / "views")
                with self.assertRaises(ValueError):
                    hosted.views(original, area, substitute)
                substitute.chmod(0o500)
                observed = hosted.views(original, area, substitute)
                self.assertEqual(observed["missing"], {"binding.json": source["binding.json"]})
                self.assertEqual(observed["swapped"], {**source, "program": hosted.sha(substitute)})
                self.assertEqual(source, probe.snapshot(original))
                (original / "program").write_bytes(b"other")
                with self.assertRaises(ValueError):
                    hosted.views(original, hosted.fresh(root / "unsafe"), substitute)

    def test_no_hidden_trust_or_unobserved_loss(self):
        with tempfile.TemporaryDirectory() as td:
            project = Path(td).resolve()
            (project / "api.toml").write_bytes(b"fixture")
            (project / "out").symlink_to(project, target_is_directory=True)
            with self.assertRaises(ValueError):
                probe.inputs(project)
            with self.assertRaises(ValueError):
                probe.consumed(project, set(), {"request": "3"})

    def test_incomplete_phase_and_indirect_sdk(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            expected = {"share": {"checker/program": "inert"}}
            view = {"share": probe.key(expected["share"]), "checker": "inert"}
            hosted.write(root / "view.json", view)
            hosted.write(root / "phase.json", {"name": "baseline", "view": view, "records": []})
            with self.assertRaises(ValueError):
                hosted.check_phase("baseline", root, expected, set())
        raw = b'{"sdk":{},"sdk":{}}\n'
        with self.assertRaises(ValueError):
            ticket.descriptor(raw, ticket.digest(raw))
        with self.assertRaises(ValueError):
            ticket.descriptor(b"{}\n", "0" * 64)


def preflight(descriptor, pin, source):
    raw = descriptor.read_bytes()
    sdk = ticket.descriptor(raw, pin)
    if source:
        doc = ticket.request(source, raw, pin)
        print("Read-only controller ticket SHA-256", ticket.digest(ticket.public(doc)))
    for path, target in (
        (("signed",), False),
        (("identity", "runId"), "foreign"),
        (("identity", "attempt"), False),
        (("release", "tag"), "sdk-v1.2.3-r999"),
        (("release", "authority", "policy", "signerRevision"), "0" * 40),
        (("metadata",), {}),
    ):
        changed = copy.deepcopy(sdk)
        parent = changed
        for key in path[:-1]:
            parent = parent[key]
        parent[path[-1]] = target
        raw = ticket.public(changed)
        try:
            ticket.descriptor(raw, hashlib.sha256(raw).hexdigest())
        except ValueError:
            continue
        raise AssertionError(f"unbound descriptor field {path}")
    print("Descriptor format and denials only", sdk["release"]["tag"], pin)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--descriptor", type=Path)
    parser.add_argument("--sha256")
    parser.add_argument("--source")
    args = parser.parse_args()
    if args.descriptor or args.sha256 or args.source:
        if not (args.descriptor and args.sha256):
            parser.error("supply both reviewed descriptor and pin")
        preflight(args.descriptor, args.sha256, args.source)
    unittest.main(argv=[__file__], verbosity=2)
