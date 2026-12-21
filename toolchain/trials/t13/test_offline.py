"""Inert negative fixtures. No compiler, application, verifier, SDK binary or model call.

The fragments below contain holes and invalid calls. They test byte projection,
never represent an extension solution, and are never submitted for issuance.
"""

import argparse
import os
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parent))
import adapter
import admission as slots
import authority
import overlay as op
import storage

ROOT = Path(__file__).resolve().parents[3]
REPO = {p: storage.file(ROOT / p) for p in authority.REFERENCES}
REPO.update(
    {
        op.HERE + p: storage.file(ROOT / op.HERE / p)
        for p in ("Expected.antt", "Agreement.antt", "Coverage.antt", "probes.json")
    }
)
B = storage.tree(ROOT / op.BASE)
MANIFEST = op.manifest(REPO, B)
REJECT = slots.Rejection


def holes(*keys):
    return "".join(f"{slots.HEADERS[k]}\n{k} = ?\n\n" for k in keys).encode()


def inert():
    return {
        **B,
        "api.toml": MANIFEST,
        slots.MODEL: holes(*slots.MODEL_NAMES),
        slots.BODY: b"{}\n",
        slots.TEST: b"#[test]\nfn eligibility() { assert!(dispatch()); }\n",
    }


class Projection(unittest.TestCase):
    def test_exact_inputs_and_public_materials(self):
        public = authority.public(REPO)
        self.assertEqual(public["AGENTS.md"], public["CLAUDE.md"])
        self.assertEqual(public["AGENTS.md"], REPO["APPLICATION.md"])
        self.assertIn(MANIFEST[len(B["api.toml"]) :].strip(), public["TASK.md"])
        self.assertEqual(op.sha(MANIFEST), "9f35a4c99d600adcf56b6af20468bb0ef273322726d28055835f9ec1d8599780")
        self.assertNotIn(REPO[op.HERE + "Expected.antt"], public["TASK.md"])
        for k in ("trial/definition.antt", "trial/models.antt", "tests/additional/eligibility.rt"):
            self.assertIn(k.encode(), public["TASK.md"])

    def test_projection_is_lossless_and_idempotent(self):
        w = inert()
        app, record = op.project(REPO, B, w)
        self.assertEqual((app, record), op.project(REPO, B, dict(reversed(list(w.items())))))
        seen = {}
        for fragment in record["segments"]:
            path = fragment["target"]
            a, b = fragment["bytes"]
            self.assertEqual(a, seen.get(path, 0))
            self.assertEqual(fragment["line"], app[path][:a].count(b"\n") + 1)
            raw = app[path][a:b]
            self.assertEqual(op.sha(raw), fragment["sha256"])
            if fragment["origin"] == "W":
                self.assertEqual(w[fragment["file"]], raw)
            seen[path] = b
        self.assertEqual(seen, {k: len(v) for k, v in app.items()})
        for key in B:
            if not key.startswith("policy/"):
                self.assertTrue(app[key].startswith(B[key]))
        self.assertEqual(op.pins({**B, **{k: w[k] for k in record["diff"]}}), record["candidate"])
        self.assertEqual(app[slots.BODY], w[slots.BODY])
        self.assertNotIn("trial/models.antt", app)

    def test_no_mutating_the_base(self):
        for key in B:
            with self.subTest(path=key):
                w = inert()
                w[key] += b" "
                with self.assertRaises(REJECT):
                    op.project(REPO, B, w)
                del w[key]
                with self.assertRaises(REJECT):
                    op.project(REPO, B, w)
        for key in slots.REQUIRED:
            w = inert()
            del w[key]
            with self.assertRaisesRegex(REJECT, key):
                op.project(REPO, B, w)
        for key in ("trial/extra.antt", "tests/additional/extra.rt", "operator/review.json", "../policy"):
            with self.assertRaises(REJECT):
                op.project(REPO, B, {**inert(), key: b"extra"})

    def test_equivalence_is_mandatory_for_any_extra_predicate(self):
        for extra in (False, True):
            w = inert()
            if extra:
                w[slots.PREDICATE] = holes("CandidateEligibility")
            app, info = op.project(REPO, B, w)
            binding = op.load(app["policy/bindings.json"])
            prior = op.load(op.predecessor(REPO, B)[op.BINDINGS])
            for name, previous in prior["operations"].items():
                self.assertEqual(binding["operations"][name], previous)
            clauses = binding["operations"][op.OP]["clauses"]
            self.assertEqual(
                clauses[0],
                {
                    "id": "eligible",
                    "predicate": "ExpectedEligibility",
                    "args": ["s", "id", "quantity", "result"],
                    "properties": ["V11"],
                },
            )
            self.assertEqual(
                [x["predicate"] for x in clauses[1:]],
                ["EligibilityCases"] + (["EligibilityAgreement"] if extra else []),
            )
            self.assertTrue(all(x["consequence"] for x in clauses[1:]))
            self.assertEqual(info["extraPredicate"], extra)
            self.assertIn(REPO[op.HERE + "Expected.antt"], app["specs/Contract.antt"])
            self.assertEqual(REPO[op.HERE + "Agreement.antt"] in app["specs/Contract.antt"], extra)
            self.assertIn(REPO[op.HERE + "Coverage.antt"], app["specs/Witnesses.antt"])
        with self.assertRaises(REJECT):
            slots.logic(slots.WITNESSES, holes("eligibility_agreement"))

    def test_tamper_headers_and_proof_module(self):
        original = inert()[slots.MODEL]
        for edit in (
            original.replace(b"ValidStock", b"ValidNext", 1),
            original.replace(b"ValidId", b"ValidQuantity", 1),
            original.replace(b"Reply_can_reserve", b"Rule_can_reserve", 1),
            original + holes(slots.MODEL_NAMES[0]),
            original + b"\npostulate x : Unit\n",
            original.replace(b" = ?", b" = axiom", 1),
            original.replace(b" = ?", b" = ?\n  from std use Unit", 1),
            original.replace(b" = ?", b" = ?\n  hidden = ?", 1),
            original.replace(b" = ?", b" = ?\n  id = ?", 1),
            original.replace(b" = ?", b" = let ExpectedEligibility = ? in ?", 1),
            original.replace(b" = ?", b" = ?\n  -- hidden", 1),
            original + b"pub bogus : Unit\n",
            original + "\u202e".encode() + b"\n",
        ):
            with self.subTest(sha=op.sha(edit)), self.assertRaises(REJECT):
                slots.logic(slots.MODEL, edit)
        with self.assertRaises(REJECT):
            slots.logic(slots.TERMS, B["proofs/Lib.antt"])
        with self.assertRaises(REJECT):
            slots.logic(slots.TERMS, holes("eligibility_cases"))

    def test_rattle_escapes(self):
        for raw in (
            b"{}\n{}\n",
            b"{ use std; }\n",
            b"{ call(); }\n",
            b"{ s.a(); }\n",
            b"{ # }\n",
            b"{ let s = 1; }\n",
            b"{ assert!(true); }\n",
            b"{ if true { }\n",
            b"{ x::y }\n",
            b"{ x(); }\n",
            b"{ return |z| z; }\n",
            b"{ unsafe {} }\n",
            b"{ let result = true; }\n",
            b"{ /* unterminated }\n",
            b"{ loop {} }\n",
            b"{ extern }\n",
            b"{ ! }\r\n",
            b"{ let r = 1; }\n",
            b"{ let id = 1; }\n",
            b"{ let quantity = 1; }\n",
            b"{ let can_reserve = true; }\n",
            b"{ let dispatch = true; }\n",
        ):
            with self.subTest(raw=raw), self.assertRaises(REJECT):
                slots.block(slots.text(raw), False)
        for tail in (b"{}", b"{assert!(true);}", b"{ dispatch(); }", b"{ assert!(dispatch()); } fn x() {}"):
            with self.assertRaises(REJECT):
                slots.unit(slots.TEST_HEADER.encode() + tail + b"\n")

    def test_sdk_supplement(self):
        w = inert()
        app, _ = op.project(REPO, B, w)
        inspection, bundle = op.reviewed(REPO, B, w, app, {})
        rule = op.load(bundle[op.RULES])
        parent = op.load(REPO[op.INPUTS + "reviews/inventory-ci.json"])
        self.assertEqual(rule["project"], parent["project"])
        self.assertNotEqual(rule["profile"], parent["profile"])
        self.assertNotEqual(op.ID, rule["project"])
        self.assertEqual(rule["parents"], ["examples/inventory-t13-prior"])
        self.assertEqual(rule["added"], ["can_reserve"])
        self.assertFalse(rule["b15"])
        self.assertIsNone(rule["operator"])
        self.assertEqual(rule["writable"], [])
        self.assertEqual(bundle[op.MUTANTS], REPO[op.INPUTS + "mutations/inventory.json"])
        self.assertEqual(bundle[op.REFERENCE], REPO[op.INDEPENDENT])
        checks = op.load(bundle[op.CHECKS])["cases"]
        self.assertEqual(rule["required"], [r["key"] for r in checks])
        for row in checks:
            self.assertGreater(row["key"], 1000)
            self.assertTrue(row["id"].startswith("standalone_"))
        claims = op.load(bundle[op.CLAIMS])["properties"]
        self.assertEqual({p["propertyId"] for p in claims}, {f"V{i:02}" for i in range(1, 12)})
        for p in claims:
            self.assertEqual(bundle[p["source"]].decode().count(p["anchor"]), 1)
            self.assertLessEqual(set(p["tests"]), {r["id"] for r in checks})
        for name, previous in B.items():
            self.assertEqual(bundle[op.BASE + "/" + name], previous)
            self.assertNotIn(op.BASE + "/" + name, inspection)
            if name != op.BINDINGS:
                self.assertEqual(inspection[op.PRIOR + "/" + name], previous)
        for path in op.PR_FILES:
            self.assertEqual(bundle[op.ARCHIVE + path], REPO[op.INPUTS + path])
            self.assertNotIn(op.ARCHIVE + path, inspection)
        self.assertEqual(
            bundle,
            inspection
            | {op.ARCHIVE + k: REPO[op.INPUTS + k] for k in op.PR_FILES}
            | {op.BASE + "/" + k: v for k, v in B.items()},
        )
        policy = {
            "subject": {"sdkLockSha256": "a" * 64, "cliSha256": "b" * 64},
            "intentSha256": "c" * 64,
            "sdkRevision": "d" * 40,
            "image": "inert",
        }
        scope = adapter.probe_scope(policy, inspection)
        control = op.load(adapter.plan(SimpleNamespace(out=ROOT), policy, op.pins(app), bundle, False))
        self.assertEqual(scope["files"], op.pins(inspection))
        self.assertEqual(control["bundleFiles"], op.pins(bundle))
        self.assertEqual(control["rules"], scope["rules"])
        self.assertTrue(scope["files"].items() <= control["bundleFiles"].items())
        for path in (op.RULES, op.MUTANTS, op.BASE + "/api.toml", op.PRIOR + "/api.toml"):
            with self.assertRaises(REJECT):
                op.reviewed(REPO, B, w, app, {path: "a" * 64})

    def test_exact_pr_and_standalone_bindings(self):
        w = inert()
        app, _ = op.project(REPO, B, w)
        prior = op.predecessor(REPO, B)
        before = op.load(B[op.BINDINGS])
        projected = op.load(prior[op.BINDINGS])
        self.assertEqual(prior, {**B, op.BINDINGS: prior[op.BINDINGS]})
        for name, entry in before["operations"].items():
            self.assertEqual(entry["tests"], op.PR_TESTS[name])
            entry["tests"] = op.BINDING_TESTS[name]
        self.assertEqual(op.json_bytes(before), op.json_bytes(projected))
        for name in op.PR_TESTS:
            for root in (B, app):
                record = op.load(root[op.BINDINGS])
                operation = record["operations"][name]
                for tests in ([], ["unrelated"], operation["tests"] * 2):
                    operation["tests"] = tests
                    changed = root | {op.BINDINGS: op.json_bytes(record)}
                    with self.subTest(operation=name, tests=tests), self.assertRaises(REJECT):
                        if root is B:
                            op.predecessor(REPO, changed)
                        else:
                            op.reviewed(REPO, B, w, changed, {})
        for key in (op.INPUTS + "checks/inventory-ci.json", op.HERE + "probes.json"):
            data = op.load(REPO[key])
            data["cases"].pop()
            with self.assertRaisesRegex(REJECT, "roster"):
                op.predecessor(REPO | {key: op.json_bytes(data)}, B)

    def test_distinct_base_read_role(self):
        sealed = op.base_package(REPO, B, inspect_only=False)
        inspection = op.base_package(REPO, B, inspect_only=True)
        for path in B:
            self.assertEqual(sealed[op.BASE + "/" + path], inspection[op.BASE + "/" + path])
        rule = op.load(sealed["reviews/inventory-base.json"])
        self.assertEqual(rule["project"], op.load(REPO[op.INPUTS + "reviews/inventory-ci.json"])["project"])
        self.assertEqual(rule["profile"], "base")
        self.assertEqual(rule["writable"], [])
        self.assertEqual(op.load(sealed[rule["tests"]]), op.load(REPO[op.INPUTS + "checks/inventory.json"]))
        self.assertEqual(op.load(sealed[rule["claims"]]), op.load(REPO[op.INPUTS + "claims/inventory.json"]))
        self.assertEqual(
            {c["kind"] for c in op.load(inspection[rule["tests"]])["cases"]}, {"unit", "http", "mutation"}
        )


class Custody(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)

    def test_no_links_aliases_modes_or_path_traversal(self):
        p = self.root / "source"
        p.mkdir()
        (p / "a").write_bytes(b"input")
        os.link(p / "a", p / "b")
        with self.assertRaises(REJECT):
            storage.tree(p)
        (p / "b").unlink()
        (p / "b").symlink_to(self.root)
        with self.assertRaises(REJECT):
            storage.tree(p)
        (p / "b").unlink()
        (p / "a").chmod(0o700)
        with self.assertRaises(REJECT):
            storage.tree(p)
        for name in ("../escape", "/abs", "a//b", ".git/config", "locks/.bazelrc", "a/..", ".env"):
            with self.assertRaises(REJECT):
                storage.name(name)
        for name in ("locks/.bazelrc", "locks/.bazelversion"):
            self.assertEqual(storage.name(name, True), name)
        with self.assertRaises(REJECT):
            storage.name("locks/.env", True)
        with self.assertRaises(REJECT):
            storage.disjoint(p, p / "new")

    def test_reject_pin_and_scope_drift(self):
        with self.assertRaises(REJECT):
            op.manifest({**REPO, op.INDEPENDENT: b"{}"}, B)
        with self.assertRaises(REJECT):
            op.load(b'{"x":true,"x":false}')
        for raw in (b"{}", b'{"version": "unreviewed"}'):
            (self.root / "review.json").write_bytes(raw)
            for pin in (op.sha(raw), "0" * 64):
                with self.assertRaises(REJECT):
                    authority.review(self.root, pin, "1" * 64, 0)
        with self.assertRaises(REJECT):
            authority.subject({"subject.json": b"{}"}, REPO, B)

    def test_replay_rejects_mixed_and_modified_inputs(self):
        # Deliberately incomplete record tests the pure diff checker only.
        w = inert()
        _, record = op.project(REPO, B, w)
        raw = op.json_bytes(record)
        storage.put(self.root, "projection.json", raw)
        storage.write_tree(self.root / "diff", {k: w[k] for k in record["diff"]})
        receipt = op.json_bytes(
            {
                "format": "proven.t13.receipt.v1",
                "mode": "issue",
                "readOnlyBase": False,
                "trialId": "1" * 32,
                "startNs": 1,
                "reviewSha256": "a" * 64,
                "policySha256": "b" * 64,
                "projectionSha256": op.sha(raw),
            }
        )
        storage.put(self.root, "receipt.json", receipt)
        args = SimpleNamespace(
            original=self.root,
            original_sha256=op.sha(receipt),
            trial_id="2" * 32,
            review_sha256="a" * 64,
            start_ns=2,
        )
        self.assertEqual(adapter.replay_input(args, B, "b" * 64)[0], w)
        with self.assertRaises(REJECT):
            adapter.replay_input(args, B, "c" * 64)
        args.trial_id = "1" * 32
        with self.assertRaises(REJECT):
            adapter.replay_input(args, B, "b" * 64)
        args.trial_id = "2" * 32
        storage.put(self.root / "diff", "extra", b"X")
        with self.assertRaises(REJECT):
            adapter.replay_input(args, B, "b" * 64)

    def test_candidate_training_materials(self):
        public = authority.public(REPO)
        path = self.root / "W"
        storage.write_tree(path, {**B, **public})
        self.assertEqual(adapter.candidate_input(path, public), (B, op.pins(public)))
        (path / "CLAUDE.md").unlink()
        with self.assertRaises(REJECT):
            adapter.candidate_input(path, public)

    def test_denial_of_unreviewed_or_late_snapshot(self):
        # Refusal-only role evidence. No successful authorization is constructed.
        bad = {
            "format": "proven.t13.authorization.v1",
            "reviewedAtNs": 4,
            "frozenAtNs": 5,
            "policySha256": "b" * 64,
        }
        for i, key in enumerate(authority.ROLES):
            member = f"reject-{i}.txt"
            statement = (
                f"role={key}\nreviewer=synthetic-{i}\ntarget={'b' * 64}\n"
                "decision=REJECT\nstatement=Negative scanner fixture only\n"
            ).encode()
            bad[key] = {
                "reviewer": f"synthetic-{i}",
                "evidence": member,
                "sha256": storage.put(self.root, member, statement),
            }
        digest = storage.put(self.root, "review.json", op.json_bytes(bad))
        with self.assertRaisesRegex(REJECT, "chronology"):
            authority.review(self.root, digest, "b" * 64, 5)
        with self.assertRaisesRegex(REJECT, "review binding"):
            authority.review(self.root, digest, "b" * 64, 6)
        with self.assertRaisesRegex(REJECT, "unauthenticated"):
            authority.review(self.root, "e" * 64, "b" * 64, 6)
        with self.assertRaisesRegex(REJECT, "policy"):
            authority.review(self.root, digest, "f" * 64, 6)

    def test_missing_body_and_modified_source_are_refused(self):
        app = self.root / "project"
        storage.write_tree(app, B)
        adapter.checked_outputs(app, B)
        (app / "out").mkdir()
        adapter.checked_outputs(app, B, allow_output=True)
        (app / "api.toml").chmod(0o600)
        with self.assertRaisesRegex(REJECT, "permissions"):
            adapter.checked_outputs(app, B, allow_output=True)
        (app / "bodies/reserve.rt").unlink()
        with self.assertRaisesRegex(REJECT, "sealed"):
            adapter.checked_outputs(app, B, allow_output=True)

    def test_replay_preserves_all_grant_inputs_with_a_fresh_receipt(self):
        source = op.pins(B)
        policy = dict(sdkRevision="x", image="i", subject=dict(cliSha256="a" * 64))
        stable = dict(projectionSha256=op.sha(op.json_bytes(source)), grantFiles=source)
        bundle = {**B, "operator/t13-issuance.json": op.json_bytes(stable)}
        first = SimpleNamespace(out=self.root / "original", mode="issue", trial_id="d" * 32, start_ns=1)
        c1 = adapter.plan(first, policy, source, bundle, False)
        r1 = adapter.issuance(first, stable, "f" * 64, c1)
        second = SimpleNamespace(out=self.root / "second", mode="replay", trial_id="e" * 32,
                                 start_ns=2, original_sha256=op.sha(r1))
        c2 = adapter.plan(second, policy, source, bundle, False)
        r2 = adapter.issuance(second, stable, "a" * 64, c2)
        self.assertNotEqual(c1, c2)
        self.assertEqual(op.load(c1)["bundleFiles"], op.load(c2)["bundleFiles"])
        self.assertEqual(op.load(r2)["originalSha256"], op.sha(r1))
        self.assertEqual(op.load(r2)["authoritySha256"], op.sha(c2))
        self.assertNotEqual(op.load(r1)["trialId"], op.load(r2)["trialId"])
        self.assertTrue(set(stable).isdisjoint({"mode", "trialId", "startNs", "inspectionSha256"}))

    def test_observed_sdk_lock(self):
        if not ARGS.lock:
            self.skipTest("supply --lock and --assembly to validate a retained SDK identity")
        raw = ARGS.lock.read_bytes()
        data = op.load(raw)
        assembly = op.load(ARGS.assembly.read_bytes())
        self.assertEqual(op.sha(raw), assembly["sdkLockSha256"])
        self.assertEqual(data["entries"]["bin/proven-prepare"]["sha256"], assembly["operatorSha256"])
        self.assertTrue(authority.pin(assembly["cliSha256"]))
        self.assertNotIn("bin/proven", data["entries"])
        for path in data["entries"]:
            if path.startswith("share/"):
                self.assertEqual(storage.name(path[6:], True), path[6:])


ARGS = argparse.Namespace(lock=None, assembly=None)
if __name__ == "__main__":
    options = argparse.ArgumentParser(add_help=False)
    options.add_argument("--lock", type=Path)
    options.add_argument("--assembly", type=Path)
    ARGS, rest = options.parse_known_args()
    if bool(ARGS.lock) != bool(ARGS.assembly):
        options.error("supply both --lock and --assembly")
    unittest.main(argv=[sys.argv[0], *rest])
