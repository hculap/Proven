"""Inert negative controls only. Never invoke a compiler, server, guest or SDK."""

import os
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

HERE = Path(__file__).absolute().parent
sys.path.insert(0, str(HERE))

import audit
from authorizations import actions, step
from fixtures import installed_files, split_proof
from limits import SUITES, VIEWS, missed, outcome, uncertainty, window
from observe import Clock, Service, body, exchange, wire_bytes
from policies import expected_stages
from probes import sha
from scenarios import require_delta
from subjects import APP, GOAL, encode, files, identity, write


def key(n):
    return "p-" + format(n, "032x")


def sample(suite, elapsed):
    records = []
    for i, view in enumerate(VIEWS):
        start = 100_000_000_000 * (i + 1)
        pid = 10 + i if suite in ("endpoint", "domain") and view != "broken" else None
        digest = None if view == "broken" else str(i) * 64
        duration = 50_000_000_000 if view == "baseline" else elapsed
        records.append(
            window(
                suite,
                view,
                start,
                start + duration,
                outcome(suite, view),
                key(i),
                digest,
                pid,
                records,
            )
        )
    return records


class Limits(unittest.TestCase):
    def test_strictly_less_for_each_edit(self):
        for suite, (_, _, ceiling) in SUITES.items():
            with self.subTest(suite=suite):
                self.assertEqual(missed(suite, sample(suite, ceiling - 1)), [])
                for over in (ceiling, ceiling + 1):
                    self.assertEqual(
                        missed(suite, sample(suite, over)),
                        ["edited", "broken", "repair"],
                    )

    def test_limit_bracket_rejects_clock_head_start(self):
        row = sample("endpoint", 2_999_999_900)[1]
        self.assertTrue(uncertainty(row, row["startNs"] - 100)["ambiguous"])
        self.assertFalse(uncertainty(row, row["startNs"] - 99)["ambiguous"])
        with self.assertRaises(ValueError):
            uncertainty(row, row["startNs"] + 1)

    def test_tampering(self):
        for i, k, v in [
            (1, "view", "repair"),
            (1, "startNs", 0),
            (1, "warm", 1),
            (1, "missed", 0),
            (2, "elapsedNs", 1),
            (2, "ceilingExclusiveNs", 10_000_000_000),
            (1, "servicePid", 10),
            (2, "servicePid", 12),
            (2, "elfSha256", "4" * 64),
            (3, "runId", key(0)),
            (3, "elfSha256", "1" * 64),
            (1, "elfSha256", None),
            (3, "result", "SUPERSEDED"),
        ]:
            with self.subTest(changed=k), self.assertRaises(ValueError):
                cases = sample("endpoint", 1000)
                cases[i][k] = v
                missed("endpoint", cases)

    def test_broken_and_repair_are_mandatory(self):
        for i in range(4):
            cases = sample("build", 1)
            del cases[i]
            with self.assertRaises(ValueError):
                missed("build", cases)

    def test_background_cannot_stop_early(self):
        for status in (
            "QUEUED",
            "RUNNING",
            "CHECKED",
            "INCOMPLETE",
            "SUPERSEDED",
            "CANCELLED",
            "STALE",
            "FAILED",
        ):
            with self.subTest(status=status), self.assertRaises(ValueError):
                cases = sample("background", 1000)
                cases[-1]["result"] = status
                missed("background", cases)

    def test_equality_and_ambiguity_results(self):
        self.assertEqual(
            audit.verdict({"overBudget": ["broken"], "ambiguous": []}), "OVER_BUDGET"
        )
        self.assertEqual(
            audit.verdict({"overBudget": [], "ambiguous": ["repair"]}), "INCONCLUSIVE"
        )


class Files(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def test_single_directory_commit(self):
        old, new = self.root / "old", self.root / "staged"
        for p in (old, new):
            p.mkdir()
            for item in ("a", "b"):
                (p / item).write_text(p.name + item)
        before, after = files(old), files(new)
        obs = exchange(old, new)
        self.assertGreaterEqual(obs["atNs"], obs["startNs"])
        self.assertEqual((files(old), files(new)), (after, before))

    def test_no_prepared_executable(self):
        asset = self.root / "fake"
        for content, mode in ((b"\x7fELF", 0o600), (b"not an executable", 0o700)):
            asset.write_bytes(content)
            asset.chmod(mode)
            with self.assertRaises(ValueError):
                installed_files(self.root, files(self.root), files(self.root))
        asset.unlink()
        (self.root / "out").mkdir()
        (self.root / "out/old").write_bytes(b"old")
        with self.assertRaises(ValueError):
            installed_files(self.root, files(self.root), files(self.root))

    def test_reject_indirection(self):
        (self.root / "source").write_bytes(b"source")
        expected = files(self.root)
        (self.root / "other").symlink_to(self.root / "source")
        with self.assertRaises(ValueError):
            installed_files(self.root, expected, expected)
        (self.root / "other").unlink()
        os.link(self.root / "source", self.root / "other")
        with self.assertRaises(ValueError):
            installed_files(self.root, expected, expected)

    def test_one_term_only(self):
        # Test strings are deliberately not complete or valid proof documents.
        pre = "invalid fixture\n" + GOAL + " known = "
        source, broken = pre + "term\n", pre + "?\n"
        self.assertEqual(split_proof(broken, source), (2, len(GOAL + " known = ?")))
        for other in (
            source,
            broken + "\n",
            broken.replace("fixture", "unrelated"),
            broken.replace("?", "x"),
        ):
            with self.assertRaises(ValueError):
                split_proof(other, source)
        with self.assertRaises(ValueError):
            split_proof(broken + broken, source + source)

    def test_order_and_end_of_replay(self):
        rows = [
            {
                "index": i,
                "action": {"kind": "activation", "view": None},
                "observation": {"files": {}, "atNs": ns},
            }
            for i, ns in enumerate((55, 35))
        ]
        (self.root / "events.jsonl").write_bytes(
            b"".join(encode(r) + b"\n" for r in rows)
        )
        tape = Clock(self.root, SimpleNamespace(lock="3" * 64))
        tape.latest({})
        with self.assertRaises(ValueError):
            tape.done()
        with self.assertRaises(ValueError):
            tape.latest({})

    def test_replay_does_not_launch(self):
        row = {"index": 0, "action": {"kind": "forbidden"}, "observation": {"atNs": 30}}
        write(self.root / "events.jsonl", row)
        tape = Clock(self.root, SimpleNamespace())
        with patch("subprocess.Popen", side_effect=AssertionError("execution")):
            with self.assertRaises(ValueError):
                tape.stopped()
            tape.event(row["action"], lambda: self.fail("observing on replay"))
            self.assertEqual(tape.done(), sha(self.root / "events.jsonl"))

    def test_private_publication_drift(self):
        action = {"kind": "activation", "view": None}
        row = {"index": 0, "action": action, "observation": {"atNs": 30, "files": {}}}
        write(self.root / "events.jsonl", row)
        tape = Clock(self.root, SimpleNamespace(lock="3" * 64))
        with self.assertRaises(ValueError):
            tape.latest({"6" * 64: key(1)})

    def test_scripts_are_bound(self):
        scripts = audit.scripts()
        self.assertEqual(scripts["run.py"], sha(HERE / "run.py"))
        self.assertEqual(
            scripts["capture.py"], sha(HERE.parent / "developer/capture.py")
        )
        self.assertNotEqual(
            identity(scripts), identity({**scripts, "run.py": "0" * 64})
        )


class Wire(unittest.TestCase):
    @staticmethod
    def raw(value):
        return (
            b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: "
            + str(len(value)).encode()
            + b"\r\n\r\n"
            + value
        )

    def test_http_strict(self):
        good = self.raw(b'{"changed":false}')
        self.assertEqual(body(good, 200)[0], {"changed": False})
        for altered in (
            good + b"x",
            good.replace(b" 200 ", b" 422 "),
            good.replace(b"close", b"keep-alive"),
            good.replace(
                b"Content-Length", b"Transfer-Encoding: chunked\r\nContent-Length"
            ),
            self.raw(b'{"changed":false,"changed":true}'),
        ):
            with self.assertRaises(ValueError):
                body(altered, 200)
        with self.assertRaises(ValueError):
            wire_bytes("/foo\r\nx")

    def test_nonchanging_and_wrong_pid(self):
        sample = SimpleNamespace(
            targets=[("/hello", 200, None)],
            results={"/hello": {"status": 200, "valueSha256": "a" * 64}},
        )
        with self.assertRaises(ValueError):
            require_delta("repair", sample, sample.results)
        doc = {"sha256": "3" * 64, "elf": "out/" + key(1) + "/bin/hello"}
        with self.assertRaises(ValueError):
            Service(
                SimpleNamespace(subjects=SimpleNamespace(kind="endpoint")),
                "edited",
                doc,
                15,
                15,
            )

    def test_old_elf_and_wrong_content(self):
        with tempfile.TemporaryDirectory() as root:
            folder = Path(root) / "wire-edited/0"
            folder.mkdir(parents=True)
            (folder / "request").write_bytes(wire_bytes("/hello"))
            (folder / "response").write_bytes(self.raw(b'{"message":"Hello, Proven!"}'))
            doc = {"sha256": "3" * 64, "elf": "out/" + key(1) + "/bin/hello"}
            evidence = {
                "parent": 11,
                "session": 11,
                "pid": 15,
                "sha256": doc["sha256"],
                "path": str(APP / doc["elf"]),
                "port": 8080,
                "tracerPid": 0,
            }
            capture = {
                "before": evidence,
                "after": evidence,
                "files": files(folder),
                "atNs": 30,
                "completedNs": 20,
            }

            def event(action, observe):
                return capture

            tape = SimpleNamespace(
                root=Path(root),
                subjects=SimpleNamespace(kind="endpoint"),
                last=10,
                event=event,
            )
            service = Service(tape, "edited", doc, 15, 11)
            with self.assertRaisesRegex(ValueError, "stale HTTP"):
                service.request(0)
            capture["after"] = {**evidence, "pid": 17}
            with self.assertRaisesRegex(ValueError, "different HTTP"):
                service.request(0)


class Stages(unittest.TestCase):
    def test_same_input_replacement_does_not_authorize_another_command(self):
        fixed = {"run": key(0), "inputs": "4" * 64}
        policy = SimpleNamespace(
            scope=lambda _: fixed, cli="6" * 64, authority="7" * 64
        )
        obs = {"command": "prove", "background": None, "invocation": key(1), "exit": 0}
        expected = expected_stages(policy, fixed, obs, None)
        self.assertEqual(
            [x["step"] for x in expected],
            ["generate", "build", "publish-checked-program"],
        )
        wrong = step(policy, fixed, "build", "Build", "build", key(1))
        for changed in (
            expected[:-1],
            expected[::-1],
            [expected[0], wrong, *expected[2:]],
        ):
            with self.assertRaises(ValueError):
                actions(changed, expected, False)
        refused = expected_stages(policy, fixed, {**obs, "exit": 4}, None)
        self.assertEqual(refused, expected[:-1])


if __name__ == "__main__":
    unittest.main()
