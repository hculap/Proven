"""Check the publisher trust boundary with an in-memory API double."""

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).absolute().parents[2]))
from toolchain.ci.admission import APP_ID, CONTROL, REPOSITORY, Rejected
from toolchain.ci.publish import execute


class PublisherTests(unittest.TestCase):
    def setUp(self):
        self.env = {
            "GITHUB_EVENT_NAME": "push",
            "GITHUB_REPOSITORY": REPOSITORY,
            "GITHUB_ACTOR": "hculap",
            "GITHUB_REF": CONTROL,
            "GITHUB_WORKFLOW_REF": f"{REPOSITORY}/.github/workflows/qualification.yml@{CONTROL}",
            "GITHUB_SHA": "1" * 40,
            "SUBJECT": "2" * 40,
            "DECISION": "3" * 64,
            "GITHUB_RUN_ID": "42",
            "GITHUB_RUN_ATTEMPT": "3",
            "CHECK_ID": "5",
            "REVIEWED": "true",
            "ADMISSION": "success",
            "EVALUATION": "success",
            "REPORT": "a" * 64,
            "ELF": "b" * 64,
            "ARCHIVE": "c" * 64,
        }
        self.receipt = {"id": 5, "app": {"id": APP_ID}}
        self.assertEqual(execute("begin", self.env, self.api), 5)

    def api(self, method, path, body=None):
        self.assertEqual(path, "" if method == "POST" else "/5")
        if body:
            self.receipt.update(body)
        return self.receipt.copy()

    def test_complete(self):
        self.assertEqual(execute("finish", self.env, self.api), "success")
        self.assertIn(self.env["ELF"], self.receipt["output"]["summary"])
        with self.assertRaises(Rejected):
            execute("finish", self.env, self.api)

    def test_subject_replay(self):
        for name, value in [
            ("GITHUB_REF", "main"),
            ("GITHUB_RUN_ATTEMPT", "1"),
            ("GITHUB_EVENT_NAME", "pull_request"),
            ("GITHUB_ACTOR", "other"),
            ("GITHUB_WORKFLOW_REF", ""),
            ("DECISION", "f" * 64),
            ("SUBJECT", "4" * 40),
            ("ELF", ""),
            ("ARCHIVE", "not-a-digest"),
            ("REPORT", "x" * 64),
        ]:
            with self.subTest(key=name), self.assertRaises(Rejected):
                execute("finish", self.env | {name: value}, self.api)
        self.assertEqual(self.receipt["status"], "in_progress")

    def test_wrong_issuer(self):
        self.receipt["app"]["id"] = 1
        with self.assertRaises(Rejected):
            execute("finish", self.env, self.api)

    def test_api_normalization(self):
        prefix = f"https://github.com/{REPOSITORY}/runs/"
        self.receipt["details_url"] = prefix + "7"
        with self.assertRaises(Rejected):
            execute("finish", self.env, self.api)
        self.receipt["details_url"] = prefix + "5"
        self.assertEqual(execute("finish", self.env, self.api), "success")

    def test_refusals(self):
        initial = self.receipt.copy()
        for key, value in [
            ("REVIEWED", "false"),
            ("ADMISSION", "failure"),
            ("EVALUATION", "skipped"),
            ("EVALUATION", "cancelled"),
            ("EVALUATION", "failure"),
        ]:
            with self.subTest(test=value):
                self.receipt = initial.copy()
                self.assertEqual(
                    execute("finish", self.env | {key: value}, self.api), "failure"
                )


if __name__ == "__main__":
    unittest.main()
