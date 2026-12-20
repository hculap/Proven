"""Static controller admission. No participant, authority, build or launch."""

import copy
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).absolute().parents[2]
sys.path.insert(0, str(ROOT))
from toolchain.trials import limits
from toolchain.trials import predecessor as guard
from toolchain.trials.channel import Refusal, canonical, decode
from toolchain.trials.files import snapshot, visible

sys.path.insert(0, str(ROOT / "toolchain/trials/general"))
import session

START = ROOT / "tests/trials/starting"
EXTENSIONS = {"AI02": "ready-api", "AI06": "credits-api"}
SUPPLIED = {**EXTENSIONS, "AI04": "larger-api"}
INSTRUCTIONS = {
    "AGENTS.md": "common",
    "CLAUDE.md": "common",
    "skills/extension/SKILL.md": "visible only with skills",
}


def baseline(task):
    return snapshot(START / SUPPLIED[task]) | INSTRUCTIONS


def config(task, arm):
    return {
        "task": task,
        "arm": arm,
        "project": SUPPLIED[task],
        "start": "supplied",
        "profile": "operator",
        "predecessor": guard.project(baseline(task)),
    }


def invoke(current, cfg, mcp=False):
    request = {"argv": ["check", "--json"]}
    cwd = "/work/" + cfg["project"]
    if mcp:
        cwd = "/work"
        request = {
            "handshake": {
                "initialize": '{"jsonrpc":"2.0","id":1,"method":"initialize"}',
                "ready": '{"jsonrpc":"2.0","method":"notifications/initialized"}',
            },
            "mcp": '{"jsonrpc":"2.0","method":"tools/call","id":2,"params":{"name":"proven_check"}}',
        }
    return limits.instruction(
        {"id": "a" * 32, "cwd": cwd, "request": request},
        current,
        cfg,
    )


def amend(files, path, callback):
    doc = decode(files[path].encode())
    callback(doc)
    return {**files, path: canonical(doc).decode()}


def additions(files):
    """Inert non-assignment declarations to exercise the edit boundary only."""
    data = files.copy()
    data[guard.API] += (
        '\n[model.NewProbe]\nflag="bool"\n[route.extra_probe]\n'
        'get="/inert-control"\nok="NewProbe"\naccess="none"\n'
    )
    data = amend(
        data,
        guard.REGISTRY,
        lambda doc: doc["operations"].update(extra_probe={"kind": "handler"}),
    )
    data = amend(
        data,
        guard.CATALOGUE,
        lambda doc: doc["properties"].update(extra_probe=["Added"]),
    )
    data = amend(
        data, guard.DOCS, lambda doc: doc["examples"].update(NewProbe={"flag": True})
    )
    data = amend(
        data, guard.UNIT, lambda doc: next(iter(doc.values())).append("additional")
    )
    for name in sorted(guard.MODULES):
        marker = (
            "from std.Path use refl"
            if name == guard.IMPORTS
            else "pub additional : Type 0"
        )
        data[name] = data.get(name, "") + "\n" + marker + "\n"
    data["bodies/extra_probe.rt"] = "// no implementation\n"
    data[guard.TEST] += "\n#[test]\nfn new_observation() {}\n"
    data[guard.PROOFS] += "\npub additional-proof : Type 0\n"
    data[guard.WITNESSES] += "\npub additional-witness : Type 0\n"
    return data


class Admission(unittest.TestCase):
    def setUp(self):
        self.b = baseline("AI06")
        self.cfg = config("AI06", "C")

    def test_unchanged_and_additive_through_both_channels(self):
        for task in EXTENSIONS:
            pins = []
            for arm in "ABC":
                cfg = config(task, arm)
                pins.append(cfg["predecessor"])
                for current in (baseline(task), additions(baseline(task))):
                    submitted = visible(current, arm)
                    with self.subTest(task=task, arm=arm):
                        self.assertEqual(invoke(submitted, cfg), "check")
                        if arm == "C":
                            self.assertEqual(invoke(submitted, cfg, True), "check")
                self.assertNotIn("visible only with skills", str(pins[-1]))
                self.assertNotIn("ValidState Seed", str(pins[-1]))
            self.assertEqual(pins[0], pins[1])
            self.assertEqual(pins[0], pins[2])

    def test_also_allow_appended_coverage_and_proofs(self):
        for task in EXTENSIONS:
            current, cfg = additions(baseline(task)), config(task, "A")
            cur = current[guard.WITNESSES]
            cur = cur.replace(guard.COVERAGE, "pub Extra : Type 0\n\n" + guard.COVERAGE)
            cur = cur.replace(
                "\n\npub witnesses :",
                "\n  × Extra × (Extra × (Extra → Extra))\n\npub witnesses :",
            )
            current[guard.WITNESSES] = cur
            current[guard.PROOFS] = current[guard.PROOFS].replace(
                guard.GOAL, "from std.Path use sym\n\n" + guard.GOAL
            )
            self.assertEqual(invoke(visible(current, "A"), cfg), "check")

    def test_missing_forged_or_unrelated_controller_input(self):
        for replacement in [None, {}, config("AI02", "C")["predecessor"]]:
            with self.assertRaises(Refusal):
                invoke(self.b, self.cfg | {"predecessor": replacement})
        bad = copy.deepcopy(self.cfg)
        del bad["predecessor"]
        with self.assertRaises(Refusal):
            invoke(self.b, bad)
        bad = copy.deepcopy(self.cfg)
        bad["predecessor"]["files"][guard.TEST] = "0" * 64
        with self.assertRaises(Refusal):
            invoke(self.b, bad)
        for key in ["profile", "arm", "start"]:
            with self.assertRaises(Refusal):
                invoke(self.b, self.cfg | {key: "changed"})

    def test_exact_submission_checked_even_without_last_sdk_request(self):
        for task in EXTENSIONS:
            original = baseline(task)
            frozen = {k: v.encode() for k, v in original.items()}
            for arm in "ABC":
                cfg = config(task, arm)
                submitted = visible(additions(original), arm)
                session.supplied_submission(cfg, frozen, submitted)
                changed = submitted | {guard.TEST: "// removed\n"}
                with self.assertRaises(Refusal):
                    session.supplied_submission(cfg, frozen, changed)
                changed_ticket = cfg | {"predecessor": guard.project(changed)}
                with self.assertRaisesRegex(ValueError, "baseline projection"):
                    session.supplied_submission(changed_ticket, frozen, submitted)

    def test_every_protected_file_required_and_immutable(self):
        for key in self.b:
            missing = self.b.copy()
            missing.pop(key)
            for candidate in [missing, {**self.b, key: "changed\n"}]:
                with self.subTest(path=key), self.assertRaises(Refusal):
                    invoke(candidate, self.cfg)
        for key in [
            "approval.json",
            "policy/change.json",
            "bodies/extra.rt",
            "proofs/Impls.antt",
            "state/Second.rt",
            "specs/New.antt",
        ]:
            with self.subTest(path=key), self.assertRaises(Refusal):
                invoke({**self.b, key: "added\n"}, self.cfg, True)
        with self.assertRaises(Refusal):
            invoke(self.b, self.cfg | {"arm": "A"})

    def test_proof_only_preserves_every_other_byte_and_import(self):
        complete = baseline("AI04")
        proof = complete[guard.PROOFS]
        frozen = {k: v.encode() for k, v in complete.items()}
        for arm in "ABC":
            cfg = config("AI04", arm)
            current = visible(complete, arm)
            for added in (
                "",
                "-- import names in a comment have no binding\n",
                "pub inert : Type 0\n",
            ):
                edited = current | {guard.PROOFS: proof + added}
                self.assertEqual(invoke(edited, cfg, arm == "C"), "check")
                session.supplied_submission(cfg, frozen, edited)
            for key in current.keys() - {guard.PROOFS}:
                edited = current | {key: current[key] + "\n"}
                with self.subTest(path=key), self.assertRaises(Refusal):
                    invoke(edited, cfg)
            for changed in (
                proof.replace("mod proofs", "mod other"),
                proof.replace("Rattle.larger", "Rattle.other"),
                proof.replace("as specs", "as other"),
                proof.replace("as default_tactic", "as other"),
                proof.replace(guard.GOAL, "from std.Path use refl\n" + guard.GOAL),
                proof.replace(guard.GOAL, "use Rattle.other as specs\n" + guard.GOAL),
                proof + "use Rattle.other as needs\n",
                proof + "pub from std.Path use refl\n",
                proof + "pub example : Type 0\nopen extra\n",
                proof + "pub example : Type 0\nexample = let specs = other in specs\n",
                proof + "pub needs : Type 0\n",
                proof + "pub default_tactic : Type 0\n",
            ):
                self.assertNotEqual(proof, changed)
                edited = current | {guard.PROOFS: changed}
                with self.assertRaises(Refusal):
                    invoke(edited, cfg, arm == "C")
                with self.assertRaises(Refusal):
                    session.supplied_submission(cfg, frozen, edited)

    def test_existing_typed_definitions_and_dependencies_preserved(self):
        for key, transform in [
            (guard.REGISTRY, lambda d: d.update(invariant="Altered")),
            (guard.REGISTRY, lambda d: d["operations"]["spend"].update(assumptions=[])),
            (guard.REGISTRY, lambda d: d["operations"]["spend"]["clauses"].pop()),
            (
                guard.REGISTRY,
                lambda d: d["operations"]["openapi"].update(kind="handler"),
            ),
            (guard.REGISTRY, lambda d: d.update(evidenceOrder=[])),
            (guard.CATALOGUE, lambda d: d["contracts"].update(DebitOne="read")),
            (guard.CATALOGUE, lambda d: d["properties"].pop("spend")),
            (guard.CATALOGUE, lambda d: d["reserved"].pop()),
            (guard.DOCS, lambda d: d["examples"].clear()),
            (guard.UNIT, lambda d: next(iter(d.values())).clear()),
        ]:
            with self.subTest(path=key), self.assertRaises(Refusal):
                invoke(amend(self.b, key, transform), self.cfg)
        for source, target in [
            ("min = 0", "min = 1"),
            ("max = 10", "max = 9"),
            ('"/use"', '"/changed"'),
            ('state = "Credits"', 'state = "Other"'),
            ('"transition"', '"read"'),
            ('"Units"', '"u32"'),
            ("409", "404"),
        ]:
            candidate = self.b[guard.API].replace(source, target)
            self.assertNotEqual(candidate, self.b[guard.API])
            with self.assertRaises(Refusal):
                invoke(self.b | {guard.API: candidate}, self.cfg)

    def test_covered_branch_and_required_signature(self):
        data = self.b[guard.WITNESSES]
        for extra in [
            " ⊎ Extra",
            " × Extra → Extra",
            " × (Extra) ⊎ Extra",
            " × (Extra",
            " × Extra -- change",
            " × ((Extra) --)\n)",
            " × ",
            " × ()",
        ]:
            edited = data.replace("\n\npub witnesses :", extra + "\n\npub witnesses :")
            self.assertNotEqual(data, edited)
            with self.subTest(extra=extra), self.assertRaises(Refusal):
                invoke(self.b | {guard.WITNESSES: edited}, self.cfg)
        for src, dst in [
            ("ValidState Seed", "ValidState Other"),
            ("credits_at 0", "credits_at 1"),
            ("pub witnesses : Coverage", "pub witnesses : Extra → Coverage"),
        ]:
            self.assertIn(src, data)
            with self.assertRaises(Refusal):
                invoke(self.b | {guard.WITNESSES: data.replace(src, dst)}, self.cfg)
        for part in ["use Rattle.credits.specs as specs", guard.GOAL]:
            self.assertIn(part, self.b[guard.PROOFS])
            changed = self.b[guard.PROOFS].replace(part, "changed")
            with self.assertRaises(Refusal):
                invoke(self.b | {guard.PROOFS: changed}, self.cfg)

    def test_no_continuation_of_old_formula_or_ambiguous_document(self):
        for name, extra in [
            ("specs/Contract.antt", "\n  ⊎ Extra\n"),
            ("specs/Models.antt", "\n  → Extra\n"),
            (guard.TEST, "\n  unexpected\n"),
            (guard.IMPORTS, "\n  , extra\n"),
            (guard.API, '\n[route.spend]\nget="/other"\n'),
        ]:
            with self.subTest(name=name), self.assertRaises(Refusal):
                invoke(self.b | {name: self.b[name] + extra}, self.cfg)
        for bad in [
            '{"operations":{},"operations":{}}',
            "null",
            "[]",
            "{{",
            "[" * 2048,
        ]:
            with self.assertRaises(Refusal):
                invoke(self.b | {guard.REGISTRY: bad}, self.cfg)


if __name__ == "__main__":
    unittest.main()
