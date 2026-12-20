"""Static controller controls. No SDK, Git writes, guest, client or trial data."""

import copy
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

HERE = Path(__file__).absolute().parent
sys.path.insert(0, str(HERE.parents[1]))
from toolchain.trials import campaign, submit, warm
from toolchain.trials.channel import Refusal, canonical, digest, identity
from toolchain.trials.files import fingerprint
from toolchain.trials.score import preparation

PIN = "a" * 64
SOURCE = "b" * 40
TEMPLATE = {"api.toml": "inert fixture\n"}
SDK = {
    "format": "proven.operator.sdk.v1",
    "signed": True,
    "release": {
        "tag": "sdk-v0.1.4-r5",
        "starterSha256": identity(fingerprint(TEMPLATE)),
    },
}


def config(task="AI03", arm="A"):
    return {
        **warm.policy(),
        "format": campaign.CELL,
        "task": task,
        "arm": arm,
        "profile": "starter" if task in ("AI03", "AI07") else "operator",
        "trial": identity([task, arm])[:32],
        "source": SOURCE,
        "sdk": SDK,
    }


def schedule(group):
    protocol = campaign.protocol
    fixed = dict.fromkeys(protocol.FIXED, PIN)
    fixed["sdk"] = identity(SDK)
    spec = {
        "format": 1,
        "seed": PIN,
        "fixed": fixed,
        "repetitions": 1,
        "tasks": {
            task: dict.fromkeys(protocol.FIELDS, PIN)
            | {"cache": campaign.cache_condition(SDK)}
            for task in campaign.tasks(group)
        },
        "budget": campaign.BUDGET if group == "benchmark" else campaign.VOTING,
    }
    chart = (
        protocol.chart(spec)
        if group == "benchmark"
        else {
            "protocolSha256": identity(spec),
            "order": [{"id": "G7", "task": "G7", "arm": "G7"}],
        }
    )
    cells = {
        row["id"]: config(row["task"], row["arm"])
        | {"protocolSha256": chart["protocolSha256"]}
        for row in chart["order"]
    }
    return {
        "format": campaign.SCHEME,
        "source": SOURCE,
        "group": group,
        "protocol": spec,
        "chart": chart,
        "cells": cells,
    }


class Authorization(unittest.TestCase):
    def test_controller_marker_and_independent_cache_condition(self):
        marker = warm.controller(campaign.REPO)
        self.assertEqual(preparation.POLICY, marker)
        self.assertEqual(preparation.MARKER, warm.MARKER)
        cold = {
            "sdk": identity(SDK),
            "userCache": "empty",
            "job": "new-github-hosted-x64",
        }
        key = campaign.cache_condition(SDK)
        self.assertNotEqual(key, identity(cold))
        self.assertEqual(key, identity(cold | preparation.method(marker, SDK)))
        with self.assertRaises(ValueError):
            preparation.method(None, SDK)
        with self.assertRaises(ValueError):
            preparation.method(PIN, SDK)

    def test_full_roster_bound_before_any_batch(self):
        marker = (campaign.REPO / warm.MARKER).read_bytes()
        for group, count in (("benchmark", 30), ("voting", 1)):
            original = schedule(group)
            self.assertEqual(len(original["cells"]), count)
            with patch.object(campaign, "git", return_value=marker):
                campaign.verify_preparation(original)
                for name, cfg in original["cells"].items():
                    probe = warm.subject(cfg)
                    self.assertEqual(probe["profile"], "starter")
                    self.assertEqual(probe["task"], "calibration")
                    self.assertEqual(probe["project"], "warmup")
                    self.assertEqual(probe["commandSeconds"], 1200)
                    self.assertNotIn("client", probe)
                    wrong = copy.deepcopy(original)
                    wrong["cells"][name]["warmup"] = False
                    with self.subTest(cell=name), self.assertRaises(Refusal):
                        campaign.verify_preparation(wrong)
                wrong = copy.deepcopy(original)
                next(iter(wrong["protocol"]["tasks"].values()))["cache"] = PIN
                with self.assertRaises(Refusal):
                    campaign.verify_preparation(wrong)
            with (
                patch.object(campaign, "git", return_value=marker + b" "),
                self.assertRaises(Refusal),
            ):
                campaign.verify_preparation(original)

    def test_new_starter_but_no_assessment_or_unreviewed_preparation(self):
        starter = submit.rehearsal(SDK)
        fixture = config("AI04", "B") | {
            "format": "proven.operator.exercise.v1",
            "exercise": "starter",
        }
        for item in (starter, fixture, config(), config("G7", "G7")):
            self.assertTrue(warm.enabled(item, warm.POLICY))
            for bad in (
                {"preparationSha256": None},
                {"warmup": 1},
                {"warmup": False},
                {"sdk": SDK | {"signed": False}},
            ):
                with self.subTest(change=bad), self.assertRaises(Refusal):
                    warm.enabled(item | bad, warm.POLICY)
        for tag in ("assessment", "reproduction"):
            with self.assertRaises(Refusal):
                warm.subject(fixture | {"exercise": tag})
        with self.assertRaises(Refusal):
            warm.subject(config("AI07") | {"profile": "operator"})
        self.assertFalse(
            warm.enabled(submit.rehearsal(SDK | {"signed": False}), warm.POLICY)
        )

    def test_original_controllers_stay_separate(self):
        prior = config()
        for key in warm.policy():
            del prior[key]
        for tag in ("sdk-v0.1.1-r2", "sdk-v0.1.3-r4"):
            legacy = SDK | {"release": {"tag": tag}}
            self.assertFalse(warm.enabled(prior | {"sdk": legacy}, None))
            self.assertEqual(preparation.method(None, legacy), {})
            self.assertTrue(
                warm.enabled(
                    prior
                    | {
                        "sdk": legacy,
                        "arm": "calibration",
                        "task": "calibration",
                        "warmup": True,
                    },
                    None,
                )
            )
        for marker in (None, PIN, warm.POLICY):
            with self.assertRaises(Refusal):
                warm.enabled(prior, marker)
        for profile in ("t13", "t13-freeze", "t13-replay"):
            extension = prior | {"task": "T13", "arm": "T13", "profile": profile}
            self.assertEqual(warm.enabled(extension, warm.POLICY), profile == "t13")
            with self.assertRaises(Refusal):
                warm.enabled(extension | warm.policy(), warm.POLICY)


class Preparation(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        for path in ("state/guest/home", "state/guest/cache", "state/tmp", "evidence"):
            (self.root / path).mkdir(parents=True)
        self.sdk = self.root / "sdk"
        hello = self.sdk / "share/templates/hello"
        hello.mkdir(parents=True)
        (hello / "api.toml").write_text(TEMPLATE["api.toml"])

    def test_never_runs_on_populated_application_state_or_active_clock(self):
        dispatch = Mock()
        for path in (
            "state/guest/home/file",
            "state/guest/cache/file",
            "state/tmp/file",
            "state/guest/application",
            "evidence/started.json",
        ):
            marker = self.root / path
            marker.touch()
            with self.subTest(path=path), self.assertRaises(Refusal):
                warm.prepare(config(), self.sdk, self.root, dispatch)
            marker.unlink()
        dispatch.assert_not_called()

    def test_reject_substituted_starter(self):
        (self.sdk / "share/templates/hello/api.toml").write_text("different")
        dispatch = Mock()
        with self.assertRaises(Refusal):
            warm.prepare(config(), self.sdk, self.root, dispatch)
        dispatch.assert_not_called()

    def test_worker_stops_before_exchange_on_preparation_failure(self):
        from toolchain.trials import worker

        cfg = config("AI07", "B")
        evidence = self.root / "evidence"
        (evidence / "source.json").write_bytes(canonical({"assignment": cfg}))
        before = {"test": "inert"}
        with (
            patch.object(worker, "EVIDENCE", evidence),
            patch.object(worker, "BASE", self.root),
            patch.object(worker, "install", return_value=(self.sdk, None, before)),
            patch.object(worker.package, "inspect", return_value=before),
            patch.object(
                worker, "dispatch", side_effect=Refusal("inert stop")
            ) as dispatch,
            patch.object(worker, "exchange") as exchange,
            self.assertRaisesRegex(Refusal, "inert stop"),
        ):
            worker.run(cfg)
        dispatch.assert_called_once()
        exchange.assert_not_called()
        self.assertFalse((evidence / "started.json").exists())

    def test_abort_before_ready_with_a_dedicated_workspace(self):
        dispatch = Mock(side_effect=Refusal("inert stop"))
        with self.assertRaisesRegex(Refusal, "inert stop"):
            warm.prepare(config("G7", "G7"), self.sdk, self.root, dispatch)
        dispatch.assert_called_once()
        subject, sdk, attempt, packet, files = dispatch.call_args.args
        self.assertEqual(subject, warm.subject(config("G7", "G7")))
        self.assertEqual(sdk, self.sdk)
        self.assertEqual(attempt, 1)
        self.assertEqual(packet["request"], {"argv": ["check", "--json"]})
        self.assertEqual(files, TEMPLATE)
        output, controls, state = dispatch.call_args.kwargs["preparation"]
        self.assertTrue(controls.is_relative_to(self.root / "preparation"))
        self.assertTrue(state.is_relative_to(self.root / "preparation"))
        self.assertFalse((output / "receipt.json").exists())
        warm.empty_workspace(self.root)
        with self.assertRaises(FileExistsError):
            warm.prepare(config("G7", "G7"), self.sdk, self.root, dispatch)
        dispatch.assert_called_once()

    def test_require_both_invocations_from_separate_logs(self):
        # Only the shape of the launcher records. No proof results or binaries.
        summary = {
            "status": "PASSED",
            "phase": "trial",
            "diagnostics": [],
            "only": None,
        }
        for index, name in enumerate(("attempts", "validationAttempts")):
            prefix = "dev/" + str(index) + "/"
            target = ("//app:hello.dev", "//app:hello.tests.dev")[index]
            uid = "inert-" + str(index)
            attempt = {
                "invocationId": uid,
                "exitCode": 0,
                "diagnostics": [],
                "only": None,
                "timeout": False,
                "logRef": prefix + "launch.log",
            }
            summary[name] = [attempt]
            fake_log = b"fixture\n"
            values = {
                "attempt.json": canonical(attempt),
                "launch.metrics.json": canonical(
                    {
                        "elapsedSeconds": 1,
                        "exitCode": 0,
                        "logSha256": digest(fake_log),
                        "timeout": False,
                    }
                ),
                "launch.command.json": canonical(
                    {"argv": ["--invocation_id=" + uid, target]}
                ),
                "launch.exit": b"0\n",
                "launch.log": fake_log,
                "stdout": b"",
                "events.jsonl": b"",
                "spawns.json": b"",
            }
            folder = self.root / prefix
            folder.mkdir(parents=True)
            for path, data in values.items():
                (folder / path).write_bytes(data)
        top = self.root / "development.json"
        top.write_bytes(canonical(summary))
        recorded = warm.evidence(self.root, validation=True)
        self.assertIn("dev/1/attempt.json", recorded)
        for key, wrong in (
            ("validationAttempts", []),
            ("diagnostics", ["open"]),
            ("only", "filtered"),
        ):
            top.write_bytes(canonical(summary | {key: wrong}))
            with self.subTest(key=key), self.assertRaises(Refusal):
                warm.evidence(self.root, validation=True)
        top.write_bytes(canonical(summary))
        for filename in ("launch.exit", "launch.log", "launch.command.json"):
            path = self.root / "dev/1" / filename
            prior = path.read_bytes()
            path.write_bytes(
                prior.replace(b".tests.dev", b".dev")
                if filename.endswith(".json")
                else b"4\n"
            )
            with self.subTest(key=filename), self.assertRaises(Refusal):
                warm.evidence(self.root, validation=True)
            path.write_bytes(prior)
        del summary["validationAttempts"]
        top.write_bytes(canonical(summary))
        with self.assertRaises(Refusal):
            warm.evidence(self.root, validation=True)
        self.assertNotIn(
            "dev/1/attempt.json", warm.evidence(self.root, validation=False)
        )

    def test_independent_receipt_reconstruction(self):
        cfg = config("AI07", "C")
        template = identity(fingerprint(TEMPLATE))
        row = {
            **warm.header(cfg, template),
            "assignment": identity(cfg),
            "starter": template,
            "toolchain": identity(warm.subject(cfg)),
            "runId": "p-" + "0" * 32,
            "start": 10,
            "end": 18,
            "records": {"development.json": PIN},
            "sharedOutputs": [],
        }
        for index in ("0", "1"):
            for name in warm.LINKS[1:]:
                key = name.replace("dev/0/", f"dev/{index}/")
                row["records"][key] = (
                    digest(b"0\n") if key.endswith(".exit") else identity(key)
                )
        result = preparation.receipt(cfg, row, 19)
        self.assertEqual(result["receiptSha256"], identity(row))
        for key, value in (
            ("starter", PIN),
            ("assignment", PIN),
            ("toolchain", PIN),
            ("preparationSha256", PIN),
            ("format", "proven.warmup.v1"),
            ("targets", ["//app:hello.dev"]),
            ("userCacheAfter", "shared"),
            ("sharedOutputs", ["cache"]),
            ("start", True),
            ("end", 20),
        ):
            with self.subTest(key=key), self.assertRaises(ValueError):
                preparation.receipt(cfg, row | {key: value}, 19)
        for missing in row["records"]:
            wrong = copy.deepcopy(row)
            del wrong["records"][missing]
            with self.subTest(file=missing), self.assertRaises(ValueError):
                preparation.receipt(cfg, wrong, 19)
        for name in ("attempt.json", "launch.command.json"):
            wrong = copy.deepcopy(row)
            wrong["records"]["dev/1/" + name] = wrong["records"]["dev/0/" + name]
            with self.subTest(file=name), self.assertRaises(ValueError):
                preparation.receipt(cfg, wrong, 19)


if __name__ == "__main__":
    unittest.main()
