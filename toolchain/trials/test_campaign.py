"""Offline pilot data only. No approvals, model starts or remote operations."""

import copy
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).absolute().parents[2]))
from toolchain.trials import campaign as study
from toolchain.trials.channel import Refusal
from toolchain.trials.files import visible


def schedule():
    hashes = study.protocol
    fixed = {name: "f" * 64 for name in hashes.FIXED}
    spec = {
        "format": 1,
        "seed": "3" * 64,
        "fixed": fixed,
        "repetitions": 1,
        "tasks": {k: {name: "c" * 64 for name in hashes.FIELDS} for k in hashes.TASKS},
        "budget": study.BUDGET,
    }
    chart = hashes.chart(spec)
    return {
        "format": study.SCHEME,
        "group": "benchmark",
        "protocol": spec,
        "chart": chart,
        "cells": {r["id"]: r["id"] for r in chart["order"]},
    }


class Safety(unittest.TestCase):
    def test_written_assessments_use_only_the_frozen_rubric(self):
        data = {"criteria.json": b"api", "evidence/rubric.json": b"written"}
        for task in study.tasks("benchmark") + study.tasks("voting"):
            key = "evidence/rubric.json" if task in ("AI03", "AI07") else "criteria.json"
            self.assertEqual(study.assessment(task, data), study.digest(data[key]))
            with self.assertRaises(Refusal):
                study.assessment(task, {k: v for k, v in data.items() if k != key})

    def test_paired_batches(self):
        record = schedule()
        order = [
            name
            for n in range(0, 30, 7)
            for name in study.selection(record, n, min(30 - n, 7))
        ]
        self.assertEqual(len(set(order)), 30)
        self.assertEqual(order, [x["id"] for x in record["chart"]["order"]])
        for offset, count in ((-1, 2), (0, 0), (0, 9), (28, 3)):
            with self.assertRaises(Refusal):
                study.selection(record, offset, count)
        for key in ("seed", "model", "arm", "order", "seconds", "task"):
            with self.subTest(key=key):
                changed = copy.deepcopy(record)
                if key == "seed":
                    changed["protocol"]["seed"] = "d" * 64
                if key == "model":
                    changed["protocol"]["fixed"]["model"] += "alternate"
                if key == "arm":
                    changed["chart"]["order"][0]["arm"] = "variant"
                if key == "order":
                    changed["chart"]["order"].reverse()
                if key == "seconds":
                    changed["protocol"]["budget"]["activeSeconds"] += 100
                if key == "task":
                    del changed["protocol"]["tasks"]["AI03"]
                with self.assertRaises(ValueError):
                    study.selection(changed, 0, 1)

    def test_no_hidden_paths(self):
        source = {"reasoning": "high"}
        materials = {
            "AGENTS.md": "common",
            "CLAUDE.md": "common",
            **{p + "a/SKILL.md": "extra" for p in study.SKILLS},
        }
        base = {**materials, "api.toml": "source"}
        docs = {"how.md": "public"}
        views = {}
        for arm in study.protocol.ARMS:
            pack, h = study.materials(source, arm, base, materials, docs, "public task")
            actual = visible(pack["application"], arm)
            self.assertEqual(
                visible(actual, "A"),
                {"AGENTS.md": "common", "CLAUDE.md": "common", "api.toml": "source"},
            )
            self.assertEqual(actual, {"api.toml": "source", **pack["instructions"]})
            self.assertEqual(pack["docs"], docs)
            self.assertEqual(h["pack"], study.identity(pack))
            views[arm] = h
        self.assertEqual(views["A"]["permissions"], views["B"]["permissions"])
        self.assertNotEqual(views["A"]["pack"], views["B"]["pack"])
        self.assertEqual(views["B"]["pack"], views["C"]["pack"])
        self.assertNotEqual(views["B"]["permissions"], views["C"]["permissions"])
        for drift in ({"AGENTS.md": "changed"}, {"hidden": "criteria"}):
            with self.assertRaises(Refusal):
                study.materials(
                    source, "A", base, dict(materials, **drift), docs, "public task"
                )

    def test_assignment_delivery(self):
        study.briefs.validate()
        for task in study.tasks("benchmark") + ["G7"]:
            for arm in study.protocol.ARMS if task != "G7" else ["G7"]:
                text = study.delivery(task, arm, study.BUDGET["activeSeconds"])
                self.assertTrue(
                    text.startswith(study.briefs.public(task, arm).decode().rstrip())
                )
                self.assertEqual(
                    "Additional standard-input exercise" in text,
                    task == "AI08" and arm == "C",
                )
                self.assertNotIn("rubric.json", text)
                self.assertNotIn("criteria.json", text)
                self.assertNotIn("tests/trials/frozen", text)

    def test_indirect_file(self):
        with tempfile.TemporaryDirectory() as work:
            folder = Path(work).resolve()
            original = folder / "original"
            original.write_bytes(b"fixed")
            (folder / "link").symlink_to(original)
            self.assertEqual(study.file(original), b"fixed")
            with self.assertRaises(Refusal):
                study.file(folder / "link")
            (folder / "second").hardlink_to(original)
            with self.assertRaises(Refusal):
                study.file(original)


if __name__ == "__main__":
    unittest.main()
