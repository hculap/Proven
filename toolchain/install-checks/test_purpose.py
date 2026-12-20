"""Synthetic launch-index controls. No scripts, guest programs or verifier are executed."""

import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).absolute().parent))

import proofs
import purpose
from common import fresh, sha, write


class Purpose(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()

    def test_event_lineage_and_pid_reuse(self):
        def event(pid, kind, at, **kwargs):
            return {"pid": pid, "type": kind, "atNs": at, **kwargs}

        steps = [
            event(11, "fork", 1, parent=1),
            event(11, "exec", 2, comm="app"),
            event(12, "fork", 3, parent=11),
            event(12, "exec", 4, comm="tool"),
            event(12, "exec", 5, comm="helper"),
            event(13, "fork", 6, parent=12),
            event(12, "exit", 7),
            event(13, "exec", 8, comm="child"),
            event(13, "exit", 9),
            event(11, "exit", 10),
            event(11, "fork", 11, parent=1),
            event(11, "exec", 12, comm="app"),
        ]
        rows = [item for item in steps if item["type"] == "exec"]
        one = [{**item, "eventId": f"one/{n}"} for n, item in enumerate(rows[:-1])]
        two = [{**rows[-1], "eventId": "two/0"}]
        observed = purpose.ancestry(steps, {"one": one, "two": two})
        self.assertEqual(observed["one/3"], ("one/0", "one/1", "one/2"))
        self.assertEqual(observed["two/0"], ())
        with self.assertRaisesRegex(ValueError, "orphan"):
            purpose.ancestry(steps[:-1], {"one": one, "two": two})
        with self.assertRaisesRegex(ValueError, "duplicate active"):
            purpose.ancestry(steps[:1] + steps, {"one": one, "two": two})

    def test_private_paths_never_prove_an_image(self):
        key = "f" * 32
        pkg = {"installBaseKey": key, "members": {"process-wrapper": {"sha256": "a" * 64}}}
        work = "/work/private"
        tools = work + "/home/.cache/bazel/_bazel_tester/"
        path = tools + "install/" + key + "/process-wrapper"

        def find(name):
            return purpose.native_path({"exe": name}, work, pkg, "b" * 64, {})

        matched = find(path)
        self.assertEqual(matched["archiveSha256"], "a" * 64)
        self.assertNotIn("sha256", matched)
        for exposure in (
            path + "/../process-wrapper",
            path + "-copy",
            path.replace(key, "0" * 32),
            path.replace("/private", "/private/.."),
            path.replace("process-wrapper", "renamed"),
        ):
            self.assertNotIn("member", find(exposure))
        rattle = tools + "0" * 32 + "/execroot/_main/" + proofs.RATTLE
        self.assertEqual(find(rattle)["buildSha256"], "b" * 64)
        self.assertNotIn("member", find(rattle.replace("_main", "_other")))

    def test_harness_inputs_must_match(self):
        path = proofs.BIN + "app/hello_test_harness"
        target = self.root / "spawns.json"

        def row(value):
            return json.dumps(
                {
                    "mnemonic": "TestRunner",
                    "commandArgs": ["setup"],
                    "inputs": [{"path": path, "digest": {"hash": value}}],
                }
            )

        target.write_text(row("a" * 64))
        snapshot = purpose.spawns(self.root, target, "b" * 64)
        self.assertEqual(snapshot["harnessInputs"], {path: "a" * 64})
        target.write_text(row("a" * 64) + row("b" * 64))
        with self.assertRaisesRegex(ValueError, "inconsistent harness"):
            purpose.spawns(self.root, target, "b" * 64)
        runfile = proofs.BIN + "app/hello_test.sh.runfiles/_main/app/hello_test_harness"
        target.write_text(row("a" * 64) + row("b" * 64).replace(path, runfile))
        with self.assertRaisesRegex(ValueError, "different harness"):
            purpose.spawns(self.root, target, "b" * 64)

    def test_http_process_is_not_just_a_path(self):
        handle = "p-" + "7" * 32
        exe = f"/work/guest/my-api/out/{handle}/bin/hello"
        root = self.root / "exercise-state/guest/my-api/out" / handle
        root.mkdir(parents=True)
        elf = fresh(root / "bin") / "hello"
        elf.write_bytes(b"fixture")
        log = root / "tests/http/quickstart"
        log.mkdir(parents=True)
        write(elf.parent / "publication.json", {"status": "PROVED", "identity": sha(elf)})
        write(
            log / "observed.json",
            {
                "id": "quickstart",
                "runId": handle,
                "pid": 24,
                "passed": True,
                "address": "127.0.0.1:8080",
                "executedSha256": sha(elf),
            },
        )
        event = {"exe": exe, "pid": 24}
        match = purpose.http_launch(self.root, event)
        self.assertEqual(match["elf"]["sha256"], sha(elf))
        self.assertIsNone(purpose.http_launch(self.root, {**event, "exe": exe + "-copy"}))
        with self.assertRaisesRegex(ValueError, "unrelated"):
            purpose.http_launch(self.root, {**event, "pid": 25})
        elf.write_bytes(b"altered fixture")
        with self.assertRaisesRegex(ValueError, "unrelated"):
            purpose.http_launch(self.root, event)


if __name__ == "__main__":
    unittest.main()
