"""Offline T12 branch and archive controls. No CLI, grant or checker is executed."""

import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).absolute().parent))
import capture

capture.verified_review()
import attachment
import expectations
import pilots
import run
import workflow


class Attachments(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.records = self.root / "records"
        self.template = {
            "reviewed": {}, "bundleFiles": {}, "active": False,
            "cliSha256": capture.digest(b"inert"), "revision": "b" * 40,
        }
        pilot = self.pilot = pilots.Pilot(self, "json", "normal", "p-case")
        capture.save(pilot.authority, pilot.plan)
        pilot.authority_sha = capture.sha(pilot.authority)
        self.flow = workflow.Workflow.__new__(workflow.Workflow)
        self.flow.inventory = expectations.cli_inventory()
        self.flow.captured = {}
        self.flow.report_files = {}
        self.flow.logs = self.records / "cli"
        self.flow.stream = self.flow.logs / "captures.jsonl"
        self.flow.positives = {"json": pilot, "text": pilot}
        self.flow.expected = expectations.controls(
            "base", pilot.app, {"text": "p-text", "json": pilot.run_id}, "inventory"
        )

    def fixture(self, branch, *, ref=..., fault=None):
        pilot = self.pilot
        base = pilot.area / branch
        (base / "bundle").mkdir(parents=True)
        origin = base / "project/out" / pilot.run_id
        working = branch == "final"
        stage, number, request = ("display", 2, 91) if working else ("prove", 3, 92)
        path = f"acceptance/{request}/receipt.json"
        report = {
            "run": {
                "runId": pilot.run_id, "commit": pilot.plan["revision"], "profile": "base",
                "invocationId": "p-invocation", "status": "WORKING" if working else "REJECTED",
            },
            "checks": {"checkerReceipt": path if ref is ... else ref},
        }
        files = {
            "generated/Lib": capture.digest(b"generated"),
            "toolchain/cli": self.template["cliSha256"],
            "toolchain/acceptance.lock.json": capture.sha(attachment.LOCK),
        }
        report["inputs"] = {"files": files, "sha256": capture.digest(capture.compact(files))}
        capture.save(origin / "report.json", report)
        capture.put(origin / "report.md", b"fixture\n")
        capture.put(origin / "diagnostics.jsonl", b"")
        state = {
            "runId": pilot.run_id, "project": "inventory", "profile": "base",
            "sourceId": "a" * 64, "checkerReceipts": [path], "inputs": files,
            "revision": pilot.plan["revision"],
        }
        capture.save(origin / "state.json", state)
        inputs = files.copy()
        if working:
            del inputs["generated/Lib"]
            inputs["scope/generated-absent"] = capture.digest(b"source only")
        scope = {
            "project": "inventory", "profile": "base", "run": pilot.run_id,
            "revision": pilot.plan["revision"], "inputs": capture.digest(capture.compact(inputs)),
        }
        caller = capture.digest(capture.compact(["local-cli", files["toolchain/cli"], "p-invocation"]))
        challenge = {"request": request, "nonce": 77}
        lock = capture.read(attachment.LOCK)
        checker = {"binding": lock["bindingSha256"], "elf": lock["programSha256"], "compiler": lock["compilerSha256"]}
        if fault == "caller":
            caller = "d" * 64
        if fault == "scope":
            scope["run"] = "elsewhere"
        if fault == "challenge":
            challenge["request"] += 1
        if fault == "stage":
            stage = "strict"
        action = {"caller": caller}
        invocation = {
            "authority": {"live": scope, "reviewed": scope, "action": action, "stage": stage},
            "proposal": {"scope": scope, "action": action, "stage": stage},
        }
        root = (origin / path).parent
        prefix = f"1 {number} 77 {request}".encode()
        capture.put(root / "stdin", prefix + b" 1\n")
        capture.put(root / "stdout", prefix + (b" 4\n" if fault == "reply" else b" 0\n"))
        capture.put(root / "stderr", b"")
        capture.save(root / "invocation.json", invocation)
        capture.save(root / "identities.json", [])
        capture.save(root / "session.json", {"challenge": challenge, "checker": checker, "stage": stage})
        capture.save(root / "process.json", {"exit": 0, "signal": None, "sent": len(prefix) + 3, "failure": None})
        final = {
            "status": "refused" if fault == "final" else "consumed",
            "failure": None, "challenge": challenge, "files": capture.snapshot(root),
        }
        capture.save(root / "final.json", final)
        for key in capture.snapshot(root):
            capture.copy(root / key, base / "private/checker/requests" / str(request) / key)
        receipt = {
            "stage": stage, "challenge": challenge, "checker": checker["binding"],
            "record": capture.sha(root / "final.json"), "invocation": capture.sha(root / "invocation.json"),
        }
        if fault == "invocation":
            receipt["invocation"] = "a" * 64
        capture.save(origin / path, receipt)
        anchor = {
            "runId": pilot.run_id, "sourceId": state["sourceId"], "project": state["project"],
            "inputsSha256": report["inputs"]["sha256"], "files": capture.snapshot(origin),
        }
        capture.save(base / "private/records" / (pilot.run_id + ".json"), anchor)
        return path, origin

    @staticmethod
    def invoke(_pilot, command, raw, *, server):
        raw.mkdir(parents=True)
        return {"stdout": "", "status": 3 if "--strict" in command["argv"] else 0}

    def branches(self):
        with patch.object(workflow, "invoke", self.invoke), patch.object(workflow, "external_validator"):
            self.flow.branch_case("json", "report.working")
            self.assertFalse(self.pilot.root.exists())
            self.flow.subset(self.pilot)
            self.assertFalse(self.pilot.root.exists())

    def test_links_survive_branch_cleanup_and_archive_round_trip(self):
        fixtures = {name: self.fixture(branch) for name, branch in
                    (("report.working.json", "final"), ("report.subset.json", "subset"))}
        self.branches()
        archive = self.root / "workflows.tar.zst"
        run.pack(self.records, archive, required=self.flow.report_files)
        index = capture.read(self.root / "workflows.tar.zst.files.json")
        self.assertTrue(self.flow.report_files.items() <= index.items())
        data = {}
        with subprocess.Popen([run.ZSTD, "-dqc", "--", archive], stdout=subprocess.PIPE,
                              env=capture.BASE_ENV, stdin=subprocess.DEVNULL) as reader:
            with reader.stdout, tarfile.open(fileobj=reader.stdout, mode="r|") as tar:
                for member in tar:
                    with tar.extractfile(member) as stream:
                        data[member.name] = stream.read()
            self.assertEqual(reader.wait(timeout=10), 0)
        for label, (path, origin) in fixtures.items():
            root = f"cli/commands/{label}/"
            actual = capture.decode(data[root + "report.json"])["checks"]["checkerReceipt"]
            self.assertEqual(actual, path)
            self.assertEqual(data[root + actual], (origin / path).read_bytes())
            for key, pin in capture.snapshot((origin / path).parent).items():
                name = root + str(Path(path).parent / key)
                self.assertEqual(capture.digest(data[name]), pin)
                self.assertEqual(index[name], self.flow.report_files[name])

    def test_cannot_drop_or_replace_receipt_before_packing(self):
        path, _ = self.fixture("final")
        self.fixture("subset")
        self.branches()
        decision = self.flow.logs / "commands/report.working.json" / path
        for missing in (True, False):
            if missing:
                decision.unlink()
            else:
                capture.put(decision, b"{}")
            with self.subTest(missing=missing), self.assertRaisesRegex(ValueError, "changed T12"):
                run.pack(self.records, self.root / "invalid.tar.zst", required=self.flow.report_files)

    def test_malformed_or_unbound_checker_evidence(self):
        for fault in ("caller", "scope", "stage", "invocation", "challenge", "reply", "final"):
            with self.subTest(fault=fault), tempfile.TemporaryDirectory() as folder:
                self.pilot.area = Path(folder).resolve()
                _, source = self.fixture("final", fault=fault)
                with self.assertRaises(ValueError):
                    self.check(source)

    def check(self, source):
        self.pilot.selected = source
        self.pilot.private = self.pilot.area / "final/private"
        raw = self.pilot.area / "raw/report.working.json"
        capture.copy(source / "report.json", raw / "report.json")
        event = {"case": raw.name, "reportJson": (source / "report.json").read_text()}
        attachment.retain(self.pilot, source, raw, event)

    def test_only_separate_refusals_can_omit_a_receipt(self):
        pilot = self.pilot
        report = {
            "run": {"runId": pilot.run_id, "commit": pilot.plan["revision"], "status": "REJECTED"},
            "checks": {"checkerReceipt": None},
        }
        source = pilot.app / "out/refusal/out" / pilot.run_id
        capture.save(source / "report.json", report)
        capture.save(pilot.selected / "report.json", report)
        for label in ("report.escape.json", "report.mixed.json", "report.mixed.text"):
            with self.subTest(case=label):
                raw = self.flow.logs / "commands" / label
                capture.copy(source / "report.json", raw / "report.json")
                event = {"case": label, "reportJson": (source / "report.json").read_text()}
                pins = attachment.retain(pilot, source, raw, event)
                self.assertEqual(pins, {"report.json": capture.sha(source / "report.json")})
                self.assertFalse((raw / "acceptance").exists())
                with self.assertRaisesRegex(ValueError, "refusal"):
                    attachment.retain(pilot, pilot.selected, raw, event)

    def test_unsafe_and_incomplete_links(self):
        for ref in (None, 0, "", "../acceptance/91/receipt.json", "/acceptance/91/receipt.json",
                    "acceptance/91/../91/receipt.json", "acceptance/091/receipt.json", "acceptance/0/receipt.json",
                    "acceptance/18446744073709551616/receipt.json", "acceptance/91/final.json"):
            with self.subTest(ref=ref), tempfile.TemporaryDirectory() as folder:
                self.pilot.area = Path(folder).resolve()
                _, source = self.fixture("final", ref=ref)
                with self.assertRaisesRegex(ValueError, "unsafe"):
                    self.check(source)
        for change in ("missing", "extra", "hardlink", "symlink", "private", "anchor"):
            with self.subTest(change=change), tempfile.TemporaryDirectory() as folder:
                self.pilot.area = Path(folder).resolve()
                path, source = self.fixture("final")
                target = (source / path).parent / "session.json"
                if change == "missing":
                    target.unlink()
                elif change == "extra":
                    capture.put(target.parent / "other", b"x")
                elif change == "private":
                    (self.pilot.area / "final/private/checker/requests/91/session.json").write_bytes(b"{}")
                elif change == "anchor":
                    (source / "state.json").write_bytes((source / "state.json").read_bytes() + b" ")
                else:
                    other = self.pilot.area / "outside"
                    target.rename(other)
                    if change == "hardlink":
                        target.hardlink_to(other)
                    else:
                        target.symlink_to(other)
                with self.assertRaises(ValueError):
                    self.check(source)


if __name__ == "__main__":
    unittest.main()
