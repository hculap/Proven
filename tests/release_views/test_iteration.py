"""Private offline timing controls. No operator import or real measurement."""

import sys
import tempfile
import unittest
from copy import deepcopy
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).absolute().parent))

import iteration
import scope
from developer import finding_lines
from files import digest, encode, identity, parse, sub
from iteration_fixtures import REVISION, SUITES, TOOLS, Packet


class Iteration(unittest.TestCase):
    def test_conflicting_resealed_observations(self):
        from iteration_fixtures import conflicting_observations

        for name, packet in conflicting_observations():
            with self.subTest(case=name), self.assertRaises(ValueError):
                self.packet(packet)

    def setUp(self):
        cache = tempfile.TemporaryDirectory()
        self.addCleanup(cache.cleanup)
        self.root = Path(cache.name).resolve()
        fake = patch.object(iteration, "tools", return_value=TOOLS)
        fake.start()
        self.addCleanup(fake.stop)

    def packet(self, fixture):
        support = fixture.seal()
        data = {k.removeprefix("iteration/"): parse(v) for k, v in support.items() if k.endswith(".json")}
        pins = {k.removeprefix("iteration/"): digest(v) for k, v in support.items()}
        decision, observed, plan = iteration.packet(data, pins, fixture.sdk, REVISION, "sdk-r10", TOOLS)
        return decision, iteration.checked_suites(data, pins, fixture.sdk, observed, plan, TOOLS)

    def write(self, name, data):
        file = self.root / name
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_bytes(data)
        self.files[name] = digest(data)

    def populate(self, mode):
        self.mode = mode
        self.holder = "G6" if mode == "native" else "G9"
        self.files = {}
        fixture = Packet()
        decision, measured = self.packet(fixture)
        for k, value in fixture.seal().items():
            self.write(k, value)
        self.write("sdk-r10/descriptor.json", encode(fixture.sdk))
        self.approved = {
            "folder": "sdk-r10",
            "iteration": sub(self.files, "iteration/"),
            "sdk": sub(self.files, "sdk-r10/"),
        }
        self.records = {
            gate: {
                "id": gate, "status": "VERIFIED", "reviewer": "test", "reason": "inert LAT01 LAT02 LAT03 LAT04",
                "command": ["fixture"], "locations": ["tests"], "revision": REVISION,
                "runId": "base", "gaps": [], "evidence": self.files.copy() if gate == self.holder else {},
            } for gate in ("G6", self.holder)
        }
        self.machine = {
            "format": "proven.release.catalogue.v1", "scope": mode, "iterationReview": decision,
            "iteration": measured, "findings": deepcopy(self.records),
        }
        self.lines = list(iteration.section(decision, measured, self.holder))
        if mode == "public":
            self.lines.extend(["## Developer workflow", ""])
        self.lines.extend(["## Criterion findings", ""])
        self.lines.extend(finding_lines(self.records[self.holder]))
        self.lines.append("")
        self.refresh()

    def refresh(self):
        self.write("catalogue.json", encode(self.machine))
        self.write("catalogue.md", "\n".join(self.lines).encode())
        for name in ("catalogue.json", "catalogue.md"):
            self.records["G6"]["evidence"][name] = self.files[name]

    def inspect(self):
        return iteration.inspect(self.root, self.files, self.records, self.mode, REVISION, self.approved)

    def test_exact_native_and_public_direct_evidence(self):
        for mode in ("native", "public"):
            self.populate(mode)
            checked = self.inspect()
            self.assertEqual(checked["directGate"], self.holder)
            self.assertFalse(checked["releaseCredit"])
            self.assertEqual(len(checked["suites"]), 5)
            self.assertEqual(len(checked["criteria"]), 4)
            with (patch.dict(self.records[self.holder], reason="LAT01 LAT02 LAT03"),
                  self.assertRaisesRegex(ValueError, "direct iteration")):
                self.inspect()
            self.assertEqual(sum(len(s["windows"]) for s in checked["suites"].values()), 20)
            for name in checked["supportSha256"]:
                refs = self.records[self.holder]["evidence"]
                original = refs.pop(name)
                with self.subTest(mode=mode, missing=name), self.assertRaises(ValueError):
                    self.inspect()
                refs[name] = original
                self.files[name] = refs[name] = digest(b"unreviewed")
                with self.subTest(mode=mode, changed=name), self.assertRaises(ValueError):
                    self.inspect()
                self.files[name] = refs[name] = original

    def test_current_native_scope_joins_external_record_and_explicit_hold(self):
        self.populate("native")
        clock = iteration.trusted("docs/evidence/" + scope.CLOCK)
        self.write(scope.CLOCK, clock)
        values = parse(clock)
        docket = {"scope": "native", "controller": REVISION,
                  **{k: values[k] for k in ("bootstrapMs", "recheckMs")}}
        with patch.object(iteration, "approved", return_value=self.approved):
            result = scope.attachments(self.root, self.files, docket, self.records)
            self.assertEqual(result["iteration"]["directGate"], "G6")
            self.assertIsNone(result["sdk"])
            del self.files["iteration/domain/authenticated.json"]
            with self.assertRaises(ValueError):
                scope.attachments(self.root, self.files, docket, self.records)
        with patch.object(iteration, "trusted", return_value=encode({
            "format": "proven.study.admission.v1", "decision": "HOLD",
        })), self.assertRaisesRegex(ValueError, "approval"):
            iteration.approved(REVISION)

    def test_no_new_authority_for_archived_candidate(self):
        self.populate("public")
        with self.assertRaises(ValueError):
            iteration.blocked(self.root, self.files)
        for name in ("catalogue.md", "catalogue.json"):
            with self.assertRaises(ValueError):
                iteration.blocked(self.root, {name: self.files[name]})
        self.assertEqual(iteration.blocked(self.root, {})["status"], "BLOCKED")

    def test_external_approval_cannot_be_chosen_by_the_docket(self):
        fixture = Packet()
        support = fixture.seal()
        trusted = iteration.trusted
        transfer_path = "toolchain/developer/transfer.json"
        previous = parse(trusted(transfer_path))
        signed = identity(fixture.sdk)
        path = "docs/evidence/"
        fake = {path + "sdk-r10/" + k: encode({"test": k}) for k in iteration.SDK}
        fake[path + "sdk-r10/descriptor.json"] = encode(fixture.sdk)
        for key in iteration.DEV_FILES:
            target = "warm_latency.log" if key == "warm_latency.txt" else key
            fake[path + "developer-r10/" + target] = encode({"stub": key})
        for key, raw in support.items():
            fake[path + key.replace("iteration/", "iteration-r10/")] = raw
        permission = {
            "format": "proven.study.admission.v1", "decision": "ADMIT",
            "authority": previous["authority"], "previous": previous["previous"],
            "candidate": {"revision": REVISION, "release": "r10", "sdkSha256": signed},
            "baseline": {"revision": REVISION},
            "developer": {
                "revision": REVISION, "sdkSha256": signed, "releaseCredit": False,
                "reviewSha256": digest(fake[path + "developer-r10/review.json"]),
                "observationsSha256": digest(fake[path + "developer-r10/observations.json"]),
            },
            "iterationReview": fixture.approved,
        }

        def lookup(name):
            if name == transfer_path:
                return encode(permission)
            return fake[name] if name in fake else trusted(name)

        with patch.object(iteration, "trusted", side_effect=lookup):
            self.assertEqual(iteration.approved(REVISION)["iteration"]["review.json"],
                             fixture.approved["reviewSha256"])
            for name in ("iteration-r10/review.json", "sdk-r10/descriptor.json", "iteration-r10/observations.json"):
                with patch.dict(fake, {path + name: b"{}\n"}), self.assertRaises(ValueError):
                    iteration.approved(REVISION)
            with patch.dict(permission, previous="1" * 40), self.assertRaises(ValueError):
                iteration.approved(REVISION)
            with patch.dict(permission["authority"], {"other": identity("test")}), self.assertRaises(ValueError):
                iteration.approved(REVISION)
            with patch.dict(permission["candidate"], release="r9"), self.assertRaises(ValueError):
                iteration.approved(REVISION)

    def test_catalogue_rejects_recomputed_json_and_markdown_drift(self):
        for mode in ("native", "public"):
            self.populate(mode)
            for group, term, replace in (
                ("timing", "900000001", "4999999999"),
                ("outcome", "RELOAD_FAILED", "RELOADED"),
                ("limit", "3000000000", "3000000001"),
                ("review", "inert-reviewer", "unknown"),
                ("replay", "prove/replay.json", "build/replay.json"),
                ("gate", "iteration/review.json", "developer/review.json"),
                ("setup", "Setup 500", "Setup 1"),
            ):
                old = self.lines
                self.lines = [line.replace(term, replace) for line in old]
                self.assertNotEqual(old, self.lines)
                self.refresh()
                with self.subTest(mode=mode, group=group), self.assertRaisesRegex(ValueError, "Markdown"):
                    self.inspect()
                self.lines = old
            self.refresh()
            measured = self.machine["iteration"]
            for name in SUITES:
                row = measured["suites"][name]["windows"][1]
                row["elapsedNs"] += 1
                self.refresh()
                with self.subTest(mode=mode, suite=name), self.assertRaisesRegex(ValueError, "windows"):
                    self.inspect()
                row["elapsedNs"] -= 1
            self.machine["iterationReview"]["reviewSha256"] = identity("substituted")
            self.refresh()
            with self.assertRaisesRegex(ValueError, "review"):
                self.inspect()

    def test_authenticated_replay_recomputes_all_budgets(self):
        for name in SUITES:
            cap = 3_000_000_000 if name == "endpoint" else 10_000_000_000
            for index in (1, 2, 3):
                for elapsed, upper in ((cap, cap), (cap-1, cap), (cap+1, cap+2)):
                    p = Packet()
                    row = p.rows(name)[index]
                    row.update(elapsedNs=elapsed, upperNs=upper, stopNs=row["startNs"]+elapsed)
                    with self.subTest(suite=name, index=index, elapsed=elapsed), self.assertRaises(ValueError):
                        self.packet(p)

    def test_resealed_overlaps_untrusted_terminals_and_substitutions(self):
        for name, pos, key, value in (
            ("prove", 1, "verdictSha256", identity("wrong")),
            ("domain", 2, "proofSha256", identity("stale")),
            ("endpoint", 1, "servicePid", 10),
            ("endpoint", 3, "wireSha256", identity("unrelated")),
            ("build", 1, "dependenciesSha256", identity("unapproved")),
            ("background", 2, "result", "REJECTED"),
            ("background", 3, "result", "QUEUED"),
            ("background", 3, "stateSha256", None),
            ("prove", 1, "warm", 1),
        ):
            p = Packet()
            p.rows(name)[pos][key] = value
            with self.subTest(suite=name, key=key), self.assertRaises(ValueError):
                self.packet(p)
        for name in ("workerSha256", "job", "archiveSha256", "metadataSha256", "artifact", "manifestSha256"):
            p = Packet()
            p.acquisitions["domain"][name] = p.acquisitions["endpoint"][name]
            with self.subTest(field=name), self.assertRaises(ValueError):
                self.packet(p)
        for key in ("runId", "actionsSha256", "proofSha256", "stateSha256"):
            p = Packet()
            p.rows("prove")[1][key] = p.rows("build")[1][key]
            with self.subTest(key=key), self.assertRaises(ValueError):
                self.packet(p)
        p = Packet()
        row = p.rows("build")[3]
        row.update(startNs=p.rows("build")[2]["stopNs"]-1)
        row["stopNs"] = row["startNs"] + row["elapsedNs"]
        with self.assertRaisesRegex(ValueError, "clock"):
            self.packet(p)

    def test_resealed_review_exercise_and_workflow_drift(self):
        for target, key, value in (
            ("sdk", "signed", False), ("review", "independent", 1),
            ("review", "reviewer", "codex-coordinator"), ("review", "participantsExcluded", False),
            ("plan", "session", "gh-2-1"), ("plan", "projects", {}),
            ("observed", "run", True), ("observed", "releaseCredit", True),
            ("request", "workflowSha256", digest(b"edited")),
        ):
            p = Packet()
            getattr(p, target)[key] = value
            with self.subTest(target=target, key=key), self.assertRaises(ValueError):
                self.packet(p)
        p = Packet()
        p.replays["build"]["manifestSha256"] = None
        with self.assertRaises(ValueError):
            self.packet(p)
        p = Packet()
        p.acquisitions["domain"]["observerSha256"] = identity("different observer")
        with self.assertRaises(ValueError):
            self.packet(p)
        for name, count in (("endpoint", 10), ("prove", 12), ("background", 21)):
            p = Packet()
            p.acquisitions[name]["closedCheckerRecords"] = count
            p.replays[name]["suites"][name]["checkerRecords"]["count"] = count
            with self.subTest(name=name), self.assertRaises(ValueError):
                self.packet(p)


if __name__ == "__main__":
    unittest.main()
