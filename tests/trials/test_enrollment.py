"""Admission regressions. Local data only, no execution or enrollment."""

import copy
import itertools
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).absolute().parents[2]
sys.path.insert(0, str(ROOT))
from toolchain.developer import permit
from toolchain.trials import enrollment as rules
from toolchain.trials.channel import Refusal, decode, identity

SOURCE = "5" * 40
SDK = decode((ROOT / "docs/evidence/sdk-r8/descriptor.json").read_bytes())
DECISION = {
    "candidate": {"sdkSha256": identity(SDK), "release": "r8"},
    "baseline": {"subjectSha256": "a" * 64},
}


def ticket(*rows):
    return {
        "format": "proven.trials.v1",
        "source": SOURCE,
        "trials": {r["trial"]: r for r in rows},
    }


class Enrollment(unittest.TestCase):
    def setUp(self):
        self.counter = itertools.count(1)

    def cell(self, task="AI05", arm="B", **parts):
        self.assertIn(arm, ["A", "B", "C", "G7", "T13"])
        return {
            "task": task,
            "arm": arm,
            "budget": {"activeSeconds": 9000, "iterations": 40, "toolCalls": 250},
            "commandSeconds": 5400,
            "sdk": SDK,
            "source": SOURCE,
            "profile": "operator",
            "trial": f"{next(self.counter):032x}",
            "format": rules.CELL,
            **parts,
        }

    def project(self, task, arm):
        return self.cell(
            task,
            arm,
            client={"pack": "d" * 64},
            protocolSha256="a" * 64,
            profile="starter" if task in ("AI03", "AI07") else "operator",
        )

    def extension(self, step):
        fields = {}
        if step != 0:
            fields.update(policySha256="1" * 64, reviewSha256="2" * 64)
        if step == 1:
            fields["client"] = {"pack": "3" * 64}
        if step == 2:
            fields.update(
                format=rules.EXERCISE,
                exercise="reproduction",
                originalSha256="4" * 64,
                exerciseInputs="5" * 64,
            )
        return self.cell(
            "T13",
            "T13",
            project="inventory",
            start="supplied",
            approvalPath="docs/trials/r8-eligibility",
            subjectSha256="a" * 64,
            profile=rules.MODES[step],
            budget={"iterations": 30, "activeSeconds": 7200, "toolCalls": 400},
            **fields,
        )

    def pilot(self, task):
        return self.cell(
            task,
            format=rules.EXERCISE,
            exercise="starter",
            budget={"activeSeconds": 15900, "iterations": 8, "toolCalls": 16},
        )

    def test_retained_actual_prerequisites_cannot_qualify_another_product(self):
        p = ROOT / "docs/evidence/qualification-r8"
        probe = {
            "controllerRun": "gh-50762063801-1",
            "revision": SDK["identity"]["revision"],
            "subjectSha256": "3965b77732bb33d4bfe88d30d33a2d74aea0415a3244cd48bfb670f3a3e942fd",
            "qualificationSha256": "6d16032ffbf12703b0223a472fc986e270dde02eca1a3f028ce1108d3f667300",
        }
        self.assertEqual(permit.baseline(p, probe, SDK)["revision"], probe["revision"])
        for key in (
            "controllerRun",
            "revision",
            "qualificationSha256",
            "subjectSha256",
        ):
            with self.subTest(key=key), self.assertRaises(ValueError):
                permit.baseline(p, probe | {key: "f" * 64}, SDK)
        different = copy.deepcopy(SDK)
        different["identity"]["revision"] = SOURCE
        with self.assertRaises(ValueError):
            permit.baseline(p, probe, different)

    def test_owner_history_and_older_speed_failure(self):
        authority = decode((permit.HERE / "transfer.json").read_bytes())
        permit.history(authority)
        with self.assertRaises(Refusal):
            permit.accepted(authority | {"decision": "HOLD"})
        with self.assertRaises(Refusal):
            permit.history(authority | {"previous": SOURCE})
        fields = {"candidate": DECISION["candidate"], "developer": {}, "baseline": {},
                  "iterationReview": {}}
        with self.assertRaisesRegex(Refusal, "ineligible release"):
            permit.accepted(authority | fields | {"decision": "ADMIT"})
        with self.assertRaisesRegex(Refusal, "warm"):
            permit.q.bind_release(
                SDK,
                decode((ROOT / "docs/evidence/sdk-r8/timings.json").read_bytes()),
                decode((ROOT / "docs/evidence/sdk-r8/qualification.json").read_bytes()),
                permit.q.collect.sha(ROOT / "docs/evidence/sdk-r8/timings.json"),
            )

    def test_previous_grant_and_relabelled_slow_sdk_do_not_qualify(self):
        authority = decode((permit.HERE / "transfer.json").read_bytes())
        old = decode((ROOT / "docs/trials/r9-admission-hold.json").read_bytes())
        with self.assertRaises(Refusal):
            permit.history(old)
        sdk = decode((ROOT / "docs/evidence/sdk-r9/descriptor.json").read_bytes())
        prior = decode((ROOT / "docs/evidence/developer-r9/eligibility.json").read_bytes())
        item = {"sdkSha256": identity(sdk), "release": "r9", "revision": sdk["identity"]["revision"]}
        doc = authority | {"decision": "ADMIT", "candidate": item, "developer": prior, "baseline": {}}
        with self.assertRaisesRegex(Refusal, "iteration"):
            permit.accepted(doc)
        with self.assertRaisesRegex(Refusal, "ineligible release"):
            permit.accepted(doc | {"iterationReview": prior})
        with self.assertRaisesRegex(Refusal, "LAT01"):
            permit.accepted(doc | {"iterationReview": prior, "candidate": item | {"release": "r10"}})
        response = {"format": "proven.study.permit.v1", "candidate": item}
        for invalid in ({}, {"iterationReview": prior}):
            with patch.object(rules.subprocess, "run") as call:
                call.return_value.returncode = 0
                call.return_value.stdout = rules.canonical(response | invalid)
                with self.assertRaises(Refusal):
                    rules.permit(sdk)

    def test_three_phase_limit_and_original_binding(self):
        freeze, live, replay = (self.extension(i) for i in range(3))
        checked = [freeze, live, replay]
        self.assertEqual(rules.audit(list(map(ticket, checked)), (), DECISION), checked)
        for group in [
            [live],
            [freeze, replay],
            [freeze, live, live],
            [freeze, freeze],
            [freeze, live, self.extension(1)],
            [*checked, self.extension(2)],
        ]:
            with (
                self.subTest(stages=[r["profile"] for r in group]),
                self.assertRaises(Refusal),
            ):
                rules.audit(list(map(ticket, group)), (), DECISION)
        for key in (
            "policySha256",
            "reviewSha256",
            "subjectSha256",
            "approvalPath",
            "budget",
            "sdk",
        ):
            wrong = replay | {
                key: "8" * 64 if key != "sdk" else SDK | {"signed": False}
            }
            with self.subTest(key=key), self.assertRaises(Refusal):
                rules.audit(list(map(ticket, [freeze, live, wrong])), (), DECISION)
        for seq in ([freeze | {"client": {}}], [freeze, live, replay | {"client": {}}]):
            with self.assertRaises(Refusal):
                rules.audit(list(map(ticket, seq)), (), DECISION)

    def test_single_campaign_and_distinct_voting(self):
        pilot = ticket(self.pilot("AI04"), self.pilot("AI05"))
        vote = self.project("G7", "G7")
        vote.update(budget={"activeSeconds": 15900, "iterations": 65, "toolCalls": 400})
        cells = [self.project(f"AI{i:02}", arm) for i in range(1, 11) for arm in "ABC"]
        blocks = [ticket(*cells[i : i + 3]) for i in range(0, len(cells), 3)]
        self.assertEqual(rules.audit([pilot, ticket(vote), *blocks], (), DECISION), [])
        for entries in [
            [pilot, pilot],
            [blocks[0]],
            [pilot, blocks[0], ticket(self.project("AI01", "A"))],
            [ticket(vote), ticket(vote | {"trial": "b" * 32})],
            [pilot, ticket(cells[0], vote)],
            [pilot, ticket(cells[0] | {"profile": "starter"})],
            [pilot, blocks[0], ticket(cells[3] | {"protocolSha256": "9" * 64})],
            [pilot, ticket(self.pilot("AI05") | {"client": {}})],
            [pilot, ticket(cells[0] | {"sdk": SDK | {"receiptSha256": "7" * 64}})],
        ]:
            with self.assertRaises(Refusal):
                rules.audit(entries, (), DECISION)
        with self.assertRaises(Refusal):
            rules.audit([ticket(vote)], {vote["trial"]}, DECISION)

    def test_wrong_local_ticket_and_stale_parent_rejected(self):
        with (
            patch.object(rules, "read_ticket", return_value=(SOURCE, {"a": "b"})),
            self.assertRaises(Refusal),
        ):
            rules.verify(SOURCE, {"a": "c"})
        with (
            patch.object(rules, "git", return_value=(SOURCE + "\n").encode()),
            self.assertRaises(Refusal),
        ):
            rules.history(SOURCE)
        with patch.object(
            rules, "git", return_value=f"{SOURCE}\t{rules.REF}\n".encode()
        ):
            rules.current(SOURCE)
            with self.assertRaises(Refusal):
                rules.current("c" * 40)

    def test_reserve_once_before_staging(self):
        cfg = self.project("AI04", "C")
        doc = {"assignment": ticket(cfg), "control": SOURCE}
        with (
            tempfile.TemporaryDirectory() as work,
            patch.object(rules, "verify"),
            patch.object(rules, "current") as current,
            patch.object(rules, "git", return_value=work.encode()),
        ):
            rules.participant(doc, cfg, True)
            current.assert_not_called()
            self.assertEqual(list(Path(work).iterdir()), [])
            rules.participant(doc, cfg, False)
            current.assert_called_once_with(SOURCE)
            with self.assertRaises(FileExistsError):
                rules.participant(doc, cfg, False)


if __name__ == "__main__":
    unittest.main()
