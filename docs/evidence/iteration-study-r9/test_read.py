"""Read-only controls over the pinned empty-program capture. No captured code runs."""

import importlib.util
import json
import sys
import unittest
from copy import deepcopy
from pathlib import Path
from unittest.mock import patch

spec = importlib.util.spec_from_file_location("cost_reader", Path(__file__).with_name("read.py"))
review = importlib.util.module_from_spec(spec)
spec.loader.exec_module(review)

TARGET = "//tiny:tiny"
SPAWNS = "result/tiny/spawns.json"
LABEL = "tiny-0-RattleVerdict-12"
FILE = "result/" + LABEL + "/"


def encoded(item):
    return json.dumps(item, allow_nan=False).encode()


class Observer(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        key, _, cls.f = review.unpack(probe)
        if key != "03":
            raise ValueError("use the reviewed probe 3 ZIP or directory")
        cls.build = review.command(cls.f, "tiny")
        cls.actions, cls.result = review.check_build(cls.f, "tiny", TARGET, cls.build, True)
        cls.cmd = review.command(cls.f, LABEL)

    def test_pins_before_decompression(self):
        with patch.object(review.subprocess, "run") as decoder:
            with self.assertRaisesRegex(ValueError, "unreviewed ZIP"):
                review.unpack(Path(__file__))
            decoder.assert_not_called()

    def test_duplicate_keys(self):
        with self.assertRaisesRegex(ValueError, "duplicate key"):
            review.parse(b'{"a":{"first":true,"first":false}}')

    def test_disjoint_controls(self):
        result = review.project("03", self.f)
        self.assertIs(result["releaseCredit"], False)
        comparisons = result["comparisons"]
        self.assertEqual(comparisons["tiny"]["minimumCombinedElapsedNs"], 2340010322)
        self.assertEqual(comparisons["trivial"]["minimumCombinedElapsedNs"], 4248609147)
        for label in ("tiny", "trivial"):
            self.assertEqual(len(comparisons[label]["pairedSums"]), 3)

    def test_missing_extra_or_substituted_action(self):
        rows = list(self.actions.values())
        for fault in (
            "missing",
            "duplicate",
            "hit",
            "compiler",
            "theorem",
            "source",
            "publish",
            "axioms",
            "trial",
        ):
            with self.subTest(fault=fault), self.assertRaises(ValueError):
                h = "0" * 64
                a = deepcopy(self.actions)
                if fault == "missing":
                    del a["Theorem"]
                elif fault == "duplicate":
                    a["other"] = rows[0]
                elif fault == "hit":
                    a["Verdict"]["cacheHit"] = True
                elif fault in ("compiler", "theorem", "source"):
                    step, suffix = {
                        "compiler": ("Theorem", "+/rattle"),
                        "theorem": ("Verdict", "/tiny.theorem"),
                        "source": ("Theorem", "/src/main.rt"),
                    }[fault]
                    next(x for x in a[step]["inputs"] if x["path"].endswith(suffix))["digest"][
                        "hash"
                    ] = h
                elif fault == "publish":
                    a["Publish"]["actualOutputs"][0]["digest"]["hash"] = h
                elif fault == "axioms":
                    a["Verdict"]["actualOutputs"].append({"path": "tiny.verdict.axioms"})
                else:
                    a["Theorem"]["commandArgs"].append("--trial")
                changed = {**self.f, SPAWNS: b"\n".join(map(encoded, a.values()))}
                review.check_build(changed, "tiny", TARGET, self.build, True)

    def test_fresh_output_and_argv(self):
        for fault in ("different", "extra", "argv", "diagnostic", "thread", "env"):
            with self.subTest(fault=fault), self.assertRaises(ValueError):
                files = self.f.copy()
                cmd = deepcopy(self.cmd)
                result = review.parse(files[FILE + "output.json"])
                if fault == "different":
                    result["primary"] = result["all"]["tiny.verdict"] = "0" * 64
                elif fault == "extra":
                    result["all"]["tiny.verdict.axioms"] = "1" * 64
                elif fault == "argv":
                    cmd["argv"].append("--mir")
                elif fault == "diagnostic":
                    files[FILE + "stderr"] = b"error"
                elif fault == "thread":
                    cmd["argv"][cmd["argv"].index("--threads") + 1] = "4"
                else:
                    cmd["environment"]["NEW"] = "x"
                files[FILE + "output.json"] = encoded(result)
                review.sample(
                    files,
                    LABEL,
                    cmd,
                    self.actions["Verdict"],
                    12,
                    self.result["actions"]["Verdict"],
                    False,
                )

    def test_clock_and_process(self):
        for k, v in (
            ("exit", 1),
            ("stopNs", self.cmd["startNs"]),
            ("elapsedNs", 0),
            ("userSeconds", -1),
        ):
            with self.subTest(field=k), self.assertRaisesRegex(ValueError, "process|resource"):
                review.command({FILE + "command.json": encoded({**self.cmd, k: v})}, LABEL)


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("usage: python3 -IBS test_read.py PATH_TO_PROBE_3")
    probe = Path(sys.argv.pop())
    unittest.main()
