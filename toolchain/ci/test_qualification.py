"""Exercise check and ruleset binding. Test receipts are local and never exported."""

import copy
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).absolute().parents[2]))
from toolchain.ci import qualification as observer
from toolchain.ci import test_publish


def rule():
    return dict(
        type="required_status_checks",
        ruleset_source_type="Repository",
        ruleset_source=observer.REPOSITORY,
        ruleset_id=44,
        parameters=dict(
            strict_required_status_checks_policy=True,
            do_not_enforce_on_create=False,
            required_status_checks=[
                dict(context=observer.CONTEXT, integration_id=observer.APP_ID)
            ],
        ),
    )


class QualificationTests(unittest.TestCase):
    def setUp(self):
        simulator = test_publish.PublisherTests("test_complete")
        simulator.setUp()
        simulator.test_complete()
        self.item = simulator.receipt
        env = simulator.env
        self.qual = {
            "subject": env["SUBJECT"],
            "controller": env["GITHUB_SHA"],
            "controllerRun": "gh-42-3",
            "reportSha256": env["REPORT"],
            "elf": env["ELF"],
        }
        self.pins = (env["ARCHIVE"], env["DECISION"])
        self.rules = {
            "rules/branches/main": [rule()],
            "rulesets/44": {"enforcement": "active", "bypass_actors": []},
            "branches/main": {"protected": True},
            "commits/" + env["SUBJECT"] + "/check-runs?filter=latest&per_page=100": {
                "check_runs": [self.item]
            },
            "check-runs/5": self.item,
        }

    def current(self, table=None, qual=None, pins=None):
        with patch.object(observer, "query", (table or self.rules).__getitem__):
            return observer.live(qual or self.qual, *(pins or self.pins))

    def test_exact_published_record_and_normalized_url(self):
        self.assertEqual(self.current()[0], self.item)
        self.item["details_url"] = f"https://github.com/{observer.REPOSITORY}/runs/5"
        self.assertEqual(self.current()[0], self.item)

    def test_wrong_publisher_or_stale_result(self):
        for key, value in [
            ("details_url", "https://example.invalid/5"),
            ("head_sha", "a" * 40),
            ("app", {"id": 13}),
            ("output", {"summary": "", "title": ""}),
            ("external_id", "gh-42-1:" + self.pins[1]),
            ("conclusion", "failure"),
            ("status", "queued"),
            (
                "output",
                self.item["output"] | {"summary": self.item["output"]["summary"] + "0"},
            ),
        ]:
            with self.subTest(key), self.assertRaises(ValueError):
                self.current(self.rules | {"check-runs/5": self.item | {key: value}})
        for key in ["reportSha256", "elf", "controller", "controllerRun"]:
            with self.subTest(key), self.assertRaises(ValueError):
                self.current(
                    qual=self.qual
                    | {
                        key: "gh-42-2"
                        if key == "controllerRun"
                        else "0" * len(self.qual[key])
                    }
                )
        for d in [("d" * 64, self.pins[1]), (self.pins[0], "0" * 64)]:
            with self.assertRaises(ValueError):
                self.current(pins=d)

    def test_disabled_or_bypassable_main(self):
        for path, key, value in [
            ("branches/main", "protected", False),
            ("rulesets/44", "enforcement", "evaluate"),
            ("rulesets/44", "bypass_actors", [{"id": 99}]),
        ]:
            with self.subTest(key), self.assertRaises(ValueError):
                current = copy.deepcopy(self.rules)
                current[path][key] = value
                self.current(current)
        lookup = next(url for url in self.rules if url.startswith("commits/"))
        for count in (0, 2):
            with self.assertRaises(ValueError):
                self.current(self.rules | {lookup: {"check_runs": [self.item] * count}})

    def test_wrong_check_or_enforcement(self):
        with self.assertRaises(ValueError):
            observer.enforced([])
        for key, value in [
            ("strict_required_status_checks_policy", False),
            ("do_not_enforce_on_create", True),
            (
                "required_status_checks",
                [dict(context=observer.CONTEXT, integration_id=None)],
            ),
            (
                "required_status_checks",
                [dict(context="other", integration_id=observer.APP_ID)],
            ),
        ]:
            r = rule()
            r["parameters"][key] = value
            with self.subTest(key), self.assertRaises(ValueError):
                observer.enforced([r])


if __name__ == "__main__":
    unittest.main()
