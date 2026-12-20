"""Observer regressions only. The positive qualification is never synthesized."""

import io
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

REPO = Path(__file__).absolute().parents[2]
sys.path.insert(0, str(REPO))

from toolchain.adjudication.transport import scan
from toolchain.ci import probe
from toolchain.ci.admission import Rejected
from toolchain.cli.prepare import checker
from toolchain.decision_ci import collect, controls, hosted, identity, publication
from toolchain.trials.judge.records import digest, read, sha


def captured():
    initial = identity.start("negative")
    return {
        "check": initial,
        "admission": initial["external_id"].split(":")[1],
        "host": {
            "artifact": {"digest": "sha256:" + identity.NEGATIVE_ZIP},
            "check": identity.observed_refusal(),
        },
    }


class Captures(unittest.TestCase):
    def test_log_formatting_stays_in_private_pipe(self):
        ansi = b"\x1b[34mtest\x1b[0m\r\n"
        refused = hosted.subprocess.CalledProcessError(
            1,
            "gh",
            stderr=b"the response contains terminal escape sequences; "
            b"pass --allow-escape-sequences to output it anyway\n",
        )
        with patch.object(
            hosted.subprocess,
            "check_output",
            side_effect=hosted.subprocess.CalledProcessError(
                1, "gh", stderr=b"not found"
            ),
        ) as call:
            with self.assertRaises(hosted.subprocess.CalledProcessError):
                hosted.log_bytes(1729)
            self.assertEqual(call.call_count, 1)
        for options, responses in (
            ([], [ansi]),
            (["--allow-escape-sequences"], [refused, ansi]),
        ):
            with patch.object(
                hosted.subprocess, "check_output", side_effect=responses
            ) as call:
                self.assertEqual(hosted.log_bytes(1729), ansi)
                self.assertEqual(
                    call.call_args.args[0],
                    [
                        "gh",
                        "api",
                        *options,
                        "repos/hculap/Proven/actions/jobs/1729/logs",
                    ],
                )
                self.assertEqual(
                    call.call_args.kwargs["stderr"], hosted.subprocess.PIPE
                )
        with self.assertRaises(Rejected):
            hosted.log_bytes("1729")

    def test_isolated_starts(self):
        positive, negative = identity.start("primary"), identity.start("negative")
        for key in ("id", "external_id", "head_sha", "details_url"):
            self.assertNotEqual(positive[key], negative[key])
        self.assertEqual(positive["head_sha"], identity.SUBJECT)
        self.assertEqual(negative["head_sha"], identity.WRONG)

    def test_observed_external_denial(self):
        verdict = publication.replay("negative", captured(), {})
        self.assertEqual(verdict["conclusion"], "failure")
        self.assertEqual(verdict["checkId"], identity.observed_refusal()["id"])
        self.assertEqual(verdict["callsObservedOnly"], ["GET", "PATCH"])

    def test_disposable_never_qualifies(self):
        with self.assertRaisesRegex(Rejected, "disposable must never"):
            publication.replay("negative", captured(), {"status": "PASS"})

    def test_reject_stale_admission(self):
        record = captured()
        record["admission"] = identity.start("primary")["external_id"].split(":")[1]
        with self.assertRaisesRegex(Rejected, "different check-run"):
            publication.replay("negative", record, {})

    def test_substituted_external_role(self):
        for key in ("id", "external_id", "head_sha", "started_at"):
            with self.subTest(key=key):
                record = captured()
                record["host"]["check"][key] = identity.start("primary")[key]
                with self.assertRaisesRegex(Rejected, "external status role"):
                    publication.replay("negative", record, {})

    def test_substituted_publisher_payload(self):
        for key in ("title", "summary"):
            with self.subTest(key=key):
                record = captured()
                record["host"]["check"]["output"][key] += " changed"
                with self.assertRaisesRegex(Rejected, "publisher differs"):
                    publication.replay("negative", record, {})

    def test_observer_has_no_publication_rights(self):
        source = (REPO / ".github/workflows/decision-ci.yml").read_text()
        self.assertNotIn(": write", source)
        self.assertNotIn("ci/proven-acceptance", source)
        self.assertNotIn("publish.py", source)
        self.assertIn("checks: read", source)
        self.assertIn("branches: [ci/proven-decision-checks]", source)
        self.assertEqual(source.count("github.token"), 1)

    def test_roster_frozen(self):
        cases = collect.expected()
        self.assertEqual(len(cases), 61)
        self.assertEqual(cases["missing-report"], "probe.review_report/report")
        self.assertEqual(list(cases.values()).count("probe.review_report/ledger"), 32)
        self.assertEqual(list(cases.values()).count("records.strict"), 16)
        self.assertEqual(list(cases.values()).count("prepare.checker"), 5)


class Custody(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.source = self.root / "file"
        self.source.write_bytes(b"fixed")
        self.saved = self.root / "held"

    def test_restoration_after_early_stop(self):
        for replacement in (None, b"different"):
            with (
                self.assertRaisesRegex(RuntimeError, "aborted"),
                controls.exchange(self.root, self.source, replacement, self.saved),
            ):
                self.assertEqual(self.source.exists(), replacement is not None)
                raise RuntimeError("aborted")
            self.assertEqual(self.source.read_bytes(), b"fixed")
            self.assertFalse(self.saved.exists())

    def test_no_alias_or_noop(self):
        for link in ("symlink_to", "hardlink_to"):
            with self.subTest(link=link):
                alternate = self.root / link
                getattr(alternate, link)(self.source)
                with (
                    self.assertRaisesRegex(ValueError, "indirect"),
                    controls.exchange(self.root, alternate, None, self.saved),
                ):
                    self.fail("alias accepted")
                alternate.unlink()
        with (
            self.assertRaisesRegex(ValueError, "ineffective control"),
            controls.exchange(self.root, self.source, b"fixed", self.saved),
        ):
            self.fail("no change")
        self.assertEqual(self.source.read_bytes(), b"fixed")

    def test_checker_actual_pin_rejects_missing_or_swapped_input(self):
        lock = read(REPO / identity.LOCK)

        def inspect():
            return checker(self.root, lock, lock["compilerSha256"])

        result = controls.refusal(inspect, self.root / "binding.json", self.root)
        self.assertEqual(result["missing"], "binding.json")
        (self.root / "binding.json").write_bytes(self.source.read_bytes())
        self.assertEqual(
            controls.refusal(inspect, controls.CHECKER, self.root)["reason"],
            "changed acceptance checker or binding",
        )

    def test_unrelated_exception_is_not_a_refusal(self):
        with self.assertRaisesRegex(Rejected, "unrelated missing"):
            controls.refusal(lambda: read(self.saved), self.root / "stdout", self.root)
        with self.assertRaisesRegex(Rejected, "unrelated failure"):
            controls.refusal(lambda: read(self.source), controls.MIXED, self.root)
        with self.assertRaisesRegex(AssertionError, "qualifying"):
            controls.refusal(lambda: sha(self.source), controls.MIXED, self.root)

    def test_missing_report_precedes_ledger_review(self):
        directory = self.root / "out" / "incomplete"
        directory.mkdir(parents=True)
        (directory / "state.json").write_bytes(b"{}")
        report = directory / "report.json"

        def inspect():
            return probe.review_report(self.root, "incomplete", None, None, None)

        result = controls.refusal(inspect, report, self.root)
        self.assertEqual(result["error"], "FileNotFoundError")
        self.assertEqual(result["missing"], "out/incomplete/report.json")
        with self.assertRaisesRegex(Rejected, "unrelated missing file"):
            controls.refusal(inspect, controls.MIXED, self.root)

    def test_archive_full_hash_even_when_unselected(self):
        for contents, error in ((b"wrong", "manifest differ"), (b"fixed", None)):
            archive = io.BytesIO()
            with tarfile.open(fileobj=archive, mode="w") as tar:
                for name, body in (
                    ("record/file", contents),
                    ("checksums.txt", (digest(b"fixed") + "  record/file\n").encode()),
                ):
                    member = tarfile.TarInfo(name)
                    member.size = len(body)
                    tar.addfile(member, io.BytesIO(body))
            destination = self.root / contents.decode()
            destination.mkdir()
            archive.seek(0)
            if error:
                with self.assertRaisesRegex(ValueError, error):
                    scan(archive, destination, {"record"}, lambda _: False)
            else:
                _, files = scan(archive, destination, {"record"}, lambda _: False)
                self.assertEqual(files["record/file"], sha(self.source))
                self.assertFalse((destination / "record/file").exists())

    def test_response_fault_changes_one_field(self):
        sample = b"1 4 987 654 0\n"
        for index in range(1, 5):
            mutation = controls.changed_response(sample, index)
            self.assertEqual(
                [
                    i
                    for i, (a, b) in enumerate(
                        zip(sample.split(), mutation.split(), strict=True)
                    )
                    if a != b
                ],
                [index],
            )


if __name__ == "__main__":
    unittest.main(verbosity=2)
