"""Reference-only controls. Inert data, no session or model access."""

import copy
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).absolute().parent))

import assemble
from inputs import encode, identity, linked, read, sha

SDK = identity("inert SDK")
DRIVER = identity("inert driver")


class Index(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.cfg = self.assignment("AI07-A", 31)

    @staticmethod
    def assignment(name, n):
        task, arm = name.split("-")
        return {
            "task": task,
            "arm": arm,
            "trial": f"{n:032x}",
            "sdk": {"sdkLockSha256": SDK},
        }

    def link(self, path, value, base=None):
        target = (base or self.root) / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(encode(value))
        return {"path": path, "sha256": sha(target)}

    def closed(self, name):
        self.link("session/config.json", self.cfg)
        archive = self.link(
            "archive/authenticated.json",
            {
                "format": "proven.trial.archive.v1",
                "candidate": {"trial": self.cfg["trial"]},
            },
        )
        return {
            "session": "session",
            "archive": archive,
            "assessment": None,
            "support": {
                "reviewRefusal": self.link(
                    "review.json", {"record": name, "decision": "NO"}
                )
            },
            "incident": None,
        }

    def written(self, record):
        # Shape from written/collect.py::collect. Its base is the *outer* collection.
        row = self.closed("AI07-A")
        outer = self.root / "writing/capture"

        def ref(path, value):
            return self.link("AI07-A/" + path, value, outer)

        plan = ref("sealed/conduct.json", {"inert": True})
        bundle = ref("sealed/evidence/index.json", {"observation": False})
        subject = {k: self.cfg[k] for k in ("trial", "task", "arm")}
        request = ref(
            "judge.json",
            {
                **subject,
                "driverSha256": DRIVER,
                "planSha256": plan["sha256"],
                "sdkLockSha256": SDK,
                "evidenceSha256": bundle["sha256"],
            },
        )
        receipt = ref("worker.json", {"status": "FAILED"})
        worker = ref(
            "authenticated.json",
            {
                **subject,
                "format": "proven.written.acquisition.v1",
                "status": "FAILED",
                "workerSha256": receipt["sha256"],
                "requestSha256": request["sha256"],
            },
        )
        refs = {"oracle": None, "support": {"worker": worker, "receipt": receipt}}
        if record:
            refs["oracle"] = {
                "request": request,
                "result": ref(
                    "judge/result.json",
                    {"status": "FAIL", "requestSha256": request["sha256"]},
                ),
                "plan": plan,
                "bundle": bundle,
                "reference": None,
            }
        else:
            refs["support"]["testLog"] = receipt
        row["assessment"] = {
            "index": self.link("writing/capture/AI07-A/refs.json", refs),
            "relativeTo": "writing/capture",
        }
        return row

    def native_failure(self):
        self.cfg = self.assignment("AI10-C", 11)
        row = self.closed("AI10-C")
        inventory = self.link("failure/primary/raw/checksums.txt", {"inert": True})
        worker = {
            "trial": self.cfg["trial"],
            "control": "1" * 40,
            "run": 100,
            "role": "primary",
            "checksumsSha256": inventory["sha256"],
        }
        index = {
            "format": "proven.assessment.collection.v1",
            "scope": "WORKER_EVIDENCE_ONLY",
            "control": worker["control"],
            "ticketSha256": identity("fixture"),
            "run": worker["run"],
            "trial": worker["trial"],
            "task": self.cfg["task"],
            "arm": self.cfg["arm"],
            "measurementSha256": identity("no session"),
            "planSha256": identity("no plan"),
            "support": {
                "referenceWorker": self.link(
                    "failure/primary/authenticated.json", worker
                ),
                "primaryInventory": inventory,
                "testLog": self.link("failure/primary/log", {"exit": 3}),
            },
            "stages": {"primary": {"status": "UNAVAILABLE", "conclusion": "failure"}},
            "status": "UNAVAILABLE",
            "post": None,
            "oracle": None,
        }
        row["assessment"] = {
            "index": self.link("failure/index.json", index),
            "relativeTo": ".",
        }
        return row

    def assemble_cell(self, row):
        return assemble.cell(self.root, self.cfg, DRIVER, row)

    def test_written_paths_and_negative_observation(self):
        row = self.written(True)
        out = self.assemble_cell(row)
        self.assertIsNone(out["post"])
        self.assertIsNone(out["oracle"]["reference"])
        self.assertEqual(
            out["support"]["reviewRefusal"], row["support"]["reviewRefusal"]
        )
        self.assertEqual(out["support"]["assessmentIndex"], row["assessment"]["index"])
        for key, path in (
            ("bundle", "sealed/evidence/index.json"),
            ("plan", "sealed/conduct.json"),
            ("request", "judge.json"),
            ("result", "judge/result.json"),
        ):
            self.assertEqual(
                out["oracle"][key]["path"], "writing/capture/AI07-A/" + path
            )
        self.assertEqual(linked(self.root, out["oracle"]["result"])["status"], "FAIL")

    def test_written_missing_observation_preserves_failure(self):
        out = self.assemble_cell(self.written(False))
        self.assertIsNone(out["oracle"])
        self.assertEqual(out["support"]["testLog"], out["support"]["receipt"])

    def test_written_refuses_replaced_receipt(self):
        row = self.written(False)
        self.link("writing/capture/AI07-A/worker.json", {"modified": True})
        with self.assertRaisesRegex(ValueError, "changed evidence link"):
            self.assemble_cell(row)

    def test_incomplete_paired_assessment_remains_unavailable(self):
        row = self.native_failure()
        out = self.assemble_cell(row)
        self.assertIsNone(out["oracle"])
        self.assertIsNone(out["post"])
        self.assertNotIn("worker", out["support"])
        index = linked(self.root, out["support"]["assessmentIndex"])
        self.assertEqual(index["status"], "UNAVAILABLE")
        self.assertEqual(out["support"]["testLog"], index["support"]["testLog"])

    def test_no_shadowing_or_extra_fields(self):
        for label in ("worker", "receipt", "assessmentIndex"):
            row = self.written(True)
            row["support"][label] = row["support"]["reviewRefusal"]
            with self.assertRaisesRegex(ValueError, "discard support"):
                self.assemble_cell(row)
        with self.assertRaisesRegex(ValueError, "fields"):
            self.assemble_cell({**self.written(True), "status": "PASS"})

    def test_no_rebinding_or_traversal(self):
        for changed in ("writing/capture/AI07-A", "../parent", "/tmp"):
            row = self.written(False)
            row["assessment"]["relativeTo"] = changed
            with self.assertRaises((ValueError, FileNotFoundError)):
                self.assemble_cell(row)
        row = self.written(True)
        self.cfg["trial"] = "a" * 32
        with self.assertRaisesRegex(ValueError, "unrelated session"):
            self.assemble_cell(row)

    def absent(self):
        schedule = {
            "format": "proven.study.schedule.v1",
            "group": "benchmark",
            "cells": {},
        }
        refs = {
            "format": "proven.study.references.v1",
            "driverSha256": DRIVER,
            "tickets": [],
            "cells": {},
        }
        for i, name in enumerate(sorted(assemble.CELLS), 1):
            cfg = self.assignment(name, i)
            schedule["cells"][name] = cfg
            incident = {
                "format": "proven.study.incident.v1",
                "trial": cfg["trial"],
                "cell": name,
                "assignmentSha256": identity(cfg),
                "kind": "PRESTART_UNAVAILABLE",
                "state": None,
                "exit": None,
                "reason": "inert negative control",
                "logs": {"raw": self.link(name + "/capture", {"reason": "no launch"})},
            }
            refs["cells"][name] = {
                "incident": self.link(name + "/incident.json", incident),
                "archive": None,
                "session": None,
                "assessment": None,
                "support": {},
            }
        refs["scheduleSha256"] = identity(schedule)
        args = SimpleNamespace(
            schedule=self.root / "schedule.json",
            schedule_sha256=self.link("schedule.json", schedule)["sha256"],
            references=self.root / "references.json",
            references_sha256=self.link("references.json", refs)["sha256"],
            relative_to=self.root,
            out=self.root / "ledger.json",
        )
        return args, refs

    def test_denominator_and_exclusive_output(self):
        args, refs = self.absent()
        result = assemble.assemble(args)
        self.assertEqual(result["scope"], "LINKS_ONLY")
        ledger = read(args.out, result["ledgerSha256"])
        self.assertEqual(len(ledger["cells"]), 30)
        for key, value in ledger["cells"].items():
            self.assertEqual(value["incident"], refs["cells"][key]["incident"])
            self.assertIsNone(value["post"])
            self.assertIsNone(value["oracle"])
            self.assertNotIn("status", value)
        with self.assertRaises(FileExistsError):
            assemble.assemble(args)

    def test_refuse_missing_cell_and_missing_incident(self):
        args, refs = self.absent()
        modified = copy.deepcopy(refs)
        del modified["cells"]["AI02-B"]
        for change in (modified, refs):
            change["cells"]["AI03-A"]["incident"] = None
            args.references_sha256 = self.link("references.json", change)["sha256"]
            with self.assertRaises(ValueError):
                assemble.assemble(args)
            self.assertFalse(args.out.exists())

    def test_refuse_altered_input_pin_or_raw_log(self):
        args, _ = self.absent()
        for name in ("schedule.json", "references.json", "AI07-A/capture"):
            target = self.root / name
            original = target.read_bytes()
            target.write_bytes(original + b" ")
            with self.assertRaises(ValueError):
                assemble.assemble(args)
            target.write_bytes(original)
            self.assertFalse(args.out.exists())


if __name__ == "__main__":
    unittest.main()
