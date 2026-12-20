"""Inert structural and rejection controls. No program, workflow, ticket or grant is issued."""

import copy
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).absolute().parents[2]
sys.path.insert(0, str(ROOT))

from tests.decision import release_audit as audit
from toolchain.adjudication import observations
from toolchain.release_controls import collect, ticket
from toolchain.trials.channel import identity


class ScopeTests(unittest.TestCase):
    def test_exact_native_and_public_review_sets(self):
        native = ticket.roster(False)
        public = ticket.roster(True)
        self.assertEqual(len(native), 78)
        self.assertEqual(len(public), 118)
        self.assertLess(native, public)
        self.assertTrue(
            {"T13", "T14", "T14-replay", "V11", "N07", "F15", "M5", "G6"} <= native
        )
        self.assertEqual(
            {"G7", "G8", "G9", "AG05", "AIV06", "AI10", "SI05", "U04", "SDK06"}
            & native,
            set(),
        )
        self.assertTrue(
            {"G7", "G8", "G9", "AG05", "AIV06", "AI10", "SI05", "U04", "SDK06"}
            <= public
        )
        self.assertEqual(
            list(audit.vector("native")), [*range(1, 15), 114, *range(101, 107)]
        )
        self.assertEqual(
            list(audit.vector("public")),
            [
                *range(1, 15),
                114,
                *range(101, 110),
                *range(201, 207),
                *range(301, 307),
                *range(401, 406),
            ],
        )
        self.assertEqual(audit.vector("public")[305], "AG05")
        self.assertEqual(audit.vector("native")[114], "T14-replay")
        with self.assertRaises(ValueError):
            audit.vector("strict")

    def test_no_production_or_partial_release_ticket(self):
        self.assertNotEqual(ticket.BRANCH, "ci/proven-adjudication")
        self.assertNotEqual(ticket.POLICY, "policy/adjudication.json")
        self.assertNotEqual(collect.ARTIFACT, "adjudication-1")
        self.assertNotEqual(collect.MEMBER, "package.tar.zst")
        for record in (
            {"format": "proven.adjudication.ticket.v1"},
            {"prior": {}},
            {"mode": "public", "permission": {}},
            {"mode": "native", "docket": {}},
        ):
            with self.assertRaises(ValueError):
                ticket.validate(record)
        with self.assertRaises(ValueError):
            ticket.permission({"permission": {"purpose": "release"}}, {})
        with self.assertRaises(ValueError):
            ticket.artifact_source({"operator": {"id": "different"}, "audit": {}})

    def test_no_authority_can_be_inferred(self):
        for mode in ("native", "public"):
            record = {
                "format": "permission omitted",
                "purpose": "NO_AUTHORITY",
                "scope": mode,
                "reviewer": "",
                "rationale": "",
                "source": "",
                "operatorReceiptSha256": "",
                "auditReceiptSha256": "",
                "docketSha256": "",
                "ag05Sha256": None,
                "exercises": [],
            }
            with self.assertRaises(ValueError):
                ticket.permission({"permission": record, "mode": mode}, {})

    def test_guest_target_restrictions(self):
        self.assertEqual(
            tuple(ticket.EXERCISES),
            ("opening", "missing", "swapped", "lost", "restored"),
        )
        self.assertEqual(audit.PHASES, ticket.EXERCISES)
        host = {"run": 9, "pythonSha256": "a" * 64, "substituteSha256": "e" * 64}
        isolated = {
            "assignment": {
                "mode": "native",
                "docket": {"sha256": "c" * 64},
                "permission": None,
                "roles": {},
            }
        }
        requests = [audit.request_shape(isolated, host, n) for n in ticket.EXERCISES]
        self.assertEqual(len({x["id"] for x in requests}), 5)
        self.assertTrue(
            all(x["purpose"] == "DISPOSABLE_NON_RELEASE_ONLY" for x in requests)
        )
        self.assertEqual(
            [x["programs"]["/operator/checker/program"] for x in requests],
            [audit.PIN["elf"], None, "e" * 64, audit.PIN["elf"], audit.PIN["elf"]],
        )
        self.assertTrue(
            all(
                x["programs"]["/operator/adjudicate"] == ticket.PROGRAM
                for x in requests
            )
        )
        self.assertTrue(
            all(
                x["programs"]["/operator/checker/binding.json"] == audit.PIN["binding"]
                for x in requests
            )
        )

    def test_no_production_job_as_observer(self):
        with self.assertRaises(ValueError):
            collect.selected(
                9,
                "a" * 40,
                {
                    "run": {
                        "id": 9,
                        "head_sha": "a" * 40,
                        "path": ".github/workflows/adjudicate.yml",
                    }
                },
            )

    def test_only_safe_retained_members(self):
        for path in (
            "inventories/reproduction.json",
            "strict/extension.capture",
            "strict/replay.receipt",
            "reservations/requests/123/lost-stdout",
            "reservations/ids/456",
            "controls/opening/fragments/release/roles/114.json",
            "controls/missing/output.json",
            "controls/lost/log/loss.json",
            "controls/restored/views.json",
        ):
            self.assertTrue(audit.archive_member(path), path)
        for path in (
            "report.json",
            "report.md",
            "driver/adjudicate",
            "checker/program",
            "docket.json",
            "strict/base/approval.json",
            "reservations/ids/../format.json",
            "reservations/requests/3/work/input",
            "reservations/requests/51/report.md",
            "controls/opening/../report.json",
            "controls/missing/log/loss.json",
            "controls/opening/fragments/release/roles/0.json",
            "controls/opening/fragments/release/checker/record.json",
            "controls/fake/output.json",
            "controls/lost/fragments/release/runs/extension/report.json",
        ):
            self.assertFalse(audit.archive_member(path), path)

    def test_supplemental_report_roster_is_distinct_from_gates(self):
        additional = {
            f"{tag}{i:02}"
            for tag, n in audit.SUPPLEMENTS.items()
            for i in range(1, n + 1)
        }
        self.assertEqual(len(additional), 37)
        self.assertEqual(
            additional | {"G7", "G8", "G9"}, ticket.roster(True) - ticket.roster(False)
        )
        self.assertIn("U04", additional)
        self.assertNotIn("G8", additional)


class FailedJobs(unittest.TestCase):
    """Only hosted metadata. No accepted run, archive, grant or actor."""

    def setUp(self):
        self.ctrl = "1" * 40
        location = {
            "id": 123,
            "head_sha": self.ctrl,
            "head_branch": "ci/proven-release-controls",
        }
        repo = {"id": 1503483368, "full_name": "hculap/Proven"}
        actor = {"id": 2321124, "login": "hculap"}
        workflow = "Non-release decision observations"
        run = dict(
            location,
            name=workflow,
            path=".github/workflows/release-controls.yml",
            event="push",
            status="completed",
            run_attempt=1,
            conclusion="failure",
            repository=repo,
            head_repository=repo,
            actor=actor,
            triggering_actor=actor,
        )
        steps = [
            {
                "number": i,
                "name": step,
                "status": "completed",
                "conclusion": "failure" if i == 3 else "success",
            }
            for i, step in enumerate(
                (
                    "Authenticate controller and host",
                    "Acquire authenticated original records",
                    "Observe isolated non-release commands",
                    "Seal non-release records",
                    "Preserve non-release records",
                ),
                1,
            )
        ]
        self.job = {
            "id": 456,
            "name": "release-controls",
            "run_id": 123,
            "head_sha": self.ctrl,
            "steps": steps,
            "html_url": "https://github.com/hculap/Proven/actions/runs/123/job/456",
            "head_branch": location["head_branch"],
            "workflow_name": workflow,
            "runner_group_name": "GitHub Actions",
            "runner_group_id": 0,
            "labels": ["ubuntu-24.04"],
            "run_attempt": 1,
            "status": "completed",
            "conclusion": "failure",
            "started_at": "2000-01-01T10:00:00Z",
            "completed_at": "2000-01-01T10:01:00Z",
        }
        artifact = {
            "id": 789,
            "expired": False,
            "digest": "sha256:" + "2" * 64,
            "name": "non-release-observations-1",
            "size_in_bytes": 3,
            "created_at": "2000-01-01T10:00:30Z",
            "workflow_run": dict(
                location, repository_id=repo["id"], head_repository_id=repo["id"]
            ),
        }
        self.data = {
            "run": run,
            "jobs": {"total_count": 1, "jobs": [self.job]},
            "artifacts": {"total_count": 1, "artifacts": [artifact]},
        }

    def test_conflicting_runner_or_job(self):
        for field, value in (
            ("runner_group_name", "Private fleet"),
            ("runner_group_id", 3),
            ("runner_group_id", False),
            ("head_branch", "ci/proven-adjudication"),
            ("workflow_name", "Production adjudication"),
            ("run_attempt", 2),
        ):
            data = copy.deepcopy(self.data)
            data["jobs"]["jobs"][0][field] = value
            with self.subTest(field=field), self.assertRaises(ValueError):
                collect.selected(123, self.ctrl, data)
        self.data["run"]["name"] = self.job["workflow_name"] = "Production adjudication"
        with self.assertRaises(ValueError):
            collect.selected(123, self.ctrl, self.data)

    def test_disjoint_failure_points(self):
        found = collect.selected(123, self.ctrl, self.data)
        self.assertEqual(found["conclusion"], "failure")
        self.assertEqual(found["failedStep"], "Observe isolated non-release commands")
        rows = self.job["steps"]
        rows[1]["conclusion"] = "failure"
        with self.assertRaises(ValueError):
            collect.selected(123, self.ctrl, self.data)
        rows[2]["conclusion"] = "skipped"
        found = collect.selected(123, self.ctrl, self.data)
        self.assertEqual(found["conclusion"], "failure")
        self.assertEqual(found["failedStep"], "Acquire authenticated original records")
        self.job["conclusion"] = self.data["run"]["conclusion"] = "success"
        with self.assertRaises(ValueError):
            collect.selected(123, self.ctrl, self.data)


class Denials(unittest.TestCase):
    def test_real_reason_required(self):
        reasons = {
            "missing": b"checker must have a direct absolute path\n",
            "swapped": b"checker identity differs from the verified publication\n",
            "lost": b"missing checker trace file\n",
        }
        for phase, reason in reasons.items():
            self.assertIsNone(audit.exact_result(phase, 3, b"", reason))
            for exit_code, out, err in [
                (0, b"", reason),
                (3, b"{}\n", reason),
                (3, b"", b"infrastructure\n"),
                (3, b"", b""),
                (124, b"", reason),
                (3, b"", reason + b"extra"),
            ]:
                with self.assertRaises(ValueError):
                    audit.exact_result(phase, exit_code, out, err)
            for other in set(reasons) - {phase}:
                with self.assertRaises(ValueError):
                    audit.exact_result(other, 3, b"", reason)

    def test_restoration_cannot_be_a_denial_or_empty_success(self):
        for name in ("opening", "restored"):
            for code, stdout, stderr in [
                (0, b"", b""),
                (3, b"", audit.FAULTS["missing"]),
                (0, b"{}\n{}\n", b""),
                (0, b"{}\n", b"ignored"),
            ]:
                with self.assertRaises(ValueError):
                    audit.exact_result(name, code, stdout, stderr)

    def test_no_decision_after_damaged_binary(self):
        preserved = {"ids/8": "pin"}
        for phase in ("missing", "swapped"):
            self.assertEqual(
                audit.reservation(
                    None, preserved, preserved, preserved, phase, None, None, 9
                ),
                (None, 9),
            )
            for after in ({}, {"ids/8": "other"}, {"ids/8": "pin", "ids/9": "new"}):
                with self.assertRaises(ValueError):
                    audit.reservation(
                        None, preserved, after, after, phase, None, None, 9
                    )

    def test_no_missing_or_double_checker_call(self):
        for phase in ("opening", "lost", "restored"):
            for after in ({}, {"requests/1/file": "pin", "requests/2/file": "pin"}):
                with self.assertRaises(ValueError):
                    audit.reservation(None, {}, after, after, phase, None, None, 0)

    def test_wrong_report_cannot_survive_preflight_refusal(self):
        with tempfile.TemporaryDirectory() as work:
            folder = Path(work)
            (folder / "output.json").write_text('{"report.json":"' + "a" * 64 + '"}\n')
            for phase in ("missing", "swapped"):
                with self.assertRaises(ValueError):
                    audit.outputs(
                        folder, None, phase, None, None, None, None, None, None
                    )

    def test_invalid_claims_and_damaged_sources(self):
        with self.assertRaises(ValueError):
            audit.decision_fields({"checkerReceipt": None}, None, None)
        for wrong in (
            "report.json",
            "report.md",
            "bin/inventory",
            "release/runs/extension/report.json",
        ):
            with self.assertRaises(ValueError):
                observations.delta(
                    {wrong: "other"}, {wrong: ("base", wrong, "original")}, True
                )


def inert_parent():
    # A protocol fragment only. No roles, evidence, docket, approval,
    # program or acceptable invocation is supplied.
    scope = {
        "project": "inventory",
        "profile": "base",
        "inputs": "i",
        "revision": "r",
        "run": "p",
    }
    seal = {
        "elf": "e",
        "verdictBytes": "e",
        "publishedBytes": "e",
        "verdict": "v",
        "publication": "a",
    }
    bound = {"scope": scope, "seal": seal}
    trust = {
        "project": "inventory",
        "profile": "base",
        "checker": audit.PIN["binding"],
        "transport": "native",
        "scheme": "b15",
        "overlay": "frozen",
        "permissions": "p",
        "roots": "r",
        "policy": "a",
        "specification": "s",
    }
    world = {
        "classes": {"service": "execute"},
        "protected": [],
        "extra": [],
        "insertions": [],
        "trust": trust,
    }
    rights = [{"target": "service", "access": "execute"}]
    return {
        "authority": {
            "live": scope,
            "baseline": world,
            "active": True,
            "isolated": True,
            "grant": trust,
            "reviewed": scope,
            "rights": rights,
            "stage": "nativeRelease",
        },
        "proposal": {"scope": scope, "effects": rights, "measured": world},
        "trusted": {
            "proof": {"seal": seal},
            "links": {
                "subjects": {
                    "subjects": {
                        role: bound
                        for role in ("probe", "extension", "reproduction", "replay")
                    }
                },
                "transcript": "t",
                "traces": [],
            },
        },
        "observed": {"report": {"live": bound, "checks": []}},
    }


class Protocol(unittest.TestCase):
    def test_no_reused_frame_between_scopes(self):
        fixture = inert_parent()
        sample = {"nonce": 19, "request": 24}
        ids, native, _ = audit.wire(fixture, sample)
        fixture["authority"]["stage"] = "publicRelease"
        other, public, _ = audit.wire(fixture, sample)
        self.assertEqual(ids, other)
        self.assertTrue(native.startswith(b"1 5 19 24 "))
        self.assertTrue(public.startswith(b"1 6 19 24 "))
        self.assertNotEqual(native, public)
        self.assertEqual(len(ids), len({(i["kind"], i["value"]) for i in ids}))
        self.assertNotEqual(identity(fixture), identity(inert_parent()))

    def test_no_downgrade(self):
        for path, value in [
            (("grant", "scheme"), "standalone"),
            (("grant", "overlay"), "approved"),
            (("grant", "transport"), "bridge"),
            (("grant", "checker"), "foreign"),
            (("active",), False),
            (("isolated",), False),
        ]:
            artifact = inert_parent()
            target = artifact["authority"]
            for name in path[:-1]:
                target = target[name]
            target[path[-1]] = value
            with self.assertRaises(ValueError):
                audit.wire(artifact, {"nonce": 1, "request": 2})

    def test_mixed_elf_or_changed_right(self):
        for altered in ("elf", "authority"):
            sample = copy.deepcopy(inert_parent())
            if altered == "elf":
                sample["trusted"]["proof"]["seal"]["publishedBytes"] = "different"
            else:
                sample["authority"]["rights"][0]["access"] = "body"
            with self.assertRaises(ValueError):
                audit.wire(sample, {"nonce": 1, "request": 2})


if __name__ == "__main__":
    unittest.main()
