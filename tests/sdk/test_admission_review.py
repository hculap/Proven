"""Offline admission policy checks. No SDK, verifier, network or application launch."""

import re
import shutil
import sys
import tempfile
import tomllib
import unittest
from copy import deepcopy
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

HERE = Path(__file__).absolute().parent
REPO = HERE.parents[1]
sys.path[:0] = [str(HERE / "iteration"), str(HERE / "developer"), str(HERE)]

import admission_review as review
from fixtures import Fixtures
from observe import Clock
from probes import parse, sha
from subjects import (
    APP,
    BINARY,
    ENV,
    GUEST,
    PROOF,
    digest,
    encode,
    files,
    identity,
    write,
)

DOMAIN = HERE.parent / "iteration-domain"
INPUTS = REPO / "toolchain/cli/inputs"
ACCEPTED = ("baseline", "edited", "repair")
RUN, INV = "p-" + "1" * 32, "p-" + "2" * 32


def stage(area):
    """Mount-shaped test data for the real Fixtures reader. No signing authority."""
    root, docs = area / "controls", area / "docs"
    rules = ["reviews/hello.json", "reviews/hello-edited.json"]
    snapshots = {}
    revision = "0" * 40
    shutil.copytree(REPO / "examples/hello", docs / "examples/hello")
    for view in ACCEPTED:
        shutil.copytree(DOMAIN / view, root / "domain" / view)
        shutil.copytree(DOMAIN / view, docs / "validation/iteration" / view)
        rules.append(f"reviews/iteration-{view}.json")
    shutil.copytree(DOMAIN / "repair", root / "domain/broken")
    path = root / "domain/broken" / PROOF
    path.write_text(path.read_text().replace("known = specs.witnesses", "known = ?"))
    for view in (*ACCEPTED, "broken"):
        version = "repair" if view == "broken" else view
        snapshots[view] = {
            "files": files(root / "domain" / view),
            "rules": f"reviews/iteration-{version}.json",
            "authoritySha256": None,
        }
    for key in [
        *rules,
        *(
            f"{folder}/iteration-{v}.json"
            for folder in ("checks", "claims", "mutations", "references")
            for v in ACCEPTED
        ),
    ]:
        (docs / key).parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(INPUTS / key, docs / key)
    general = "framework/specs/Generality.antt"
    (docs / general).parent.mkdir(parents=True)
    shutil.copyfile(REPO / general, docs / general)
    write(
        docs / "projects.json",
        {
            "policies": rules,
            "starter": "examples/hello",
            "revision": revision,
            "image": "inert",
        },
    )
    lock = area / "lock.json"
    hashes = {"share/" + k: v for k, v in files(docs).items()}
    hashes["lib/upstream-cache/fixture"] = "0" * 64
    write(
        lock,
        {
            "origin": {"compilerSha256": "1" * 64, "sourceRevision": revision},
            "entries": {k: {"kind": "file", "sha256": v} for k, v in hashes.items()},
        },
    )
    write(
        root / "plan.json",
        {
            "format": "proven.iteration.v1",
            "session": "inert",
            "revision": revision,
            "oracleSha256": "2" * 64,
            "cliSha256": "3" * 64,
            "sdkLockSha256": sha(lock),
            "projects": {
                "domain": {
                    "project": "admission",
                    "publication": "admission",
                    "snapshots": snapshots,
                }
            },
        },
    )
    return Fixtures(root, sha(root / "plan.json"), lock, docs, "domain")


class Admission(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temp.cleanup)
        cls.fixture = stage(Path(temp.name))
        cls.cases = review.controls(DOMAIN)

    def test_exact_policies_and_one_authorized_hole(self):
        fixture = self.fixture
        self.assertEqual(review.approved(fixture), files(REPO / "examples/hello"))
        for view in ACCEPTED:
            rule = fixture.rules[view]
            self.assertEqual(rule["writable"], [PROOF])
            hole = [{PROOF: fixture.sources["broken"][PROOF]}]
            self.assertEqual(
                rule.get("approvedEdits", []), hole if view == "repair" else []
            )
        self.assertEqual(fixture.line, 9)
        for key in (
            "reviews/iteration-repair.json",
            "mutations/iteration-edited.json",
            "claims/iteration-baseline.json",
            "framework/specs/Generality.antt",
            "validation/iteration/repair/specs/Witnesses.antt",
            "reviews/hello.json",
        ):
            with (
                self.subTest(key=key),
                patch.dict(fixture.bundle, {key: "0" * 64}),
                self.assertRaises(ValueError),
            ):
                review.approved(fixture)
        with (
            patch.dict(
                fixture.registry, {"policies": fixture.registry["policies"][:-1]}
            ),
            self.assertRaises(ValueError),
        ):
            review.approved(fixture)

    def test_seed_premises_and_both_outcomes(self):
        for view, limit in zip(ACCEPTED, (4, 6, 8), strict=True):
            folder = DOMAIN / view
            self.assertIn(
                "ensures examples { specs.Coverage }",
                (folder / "state/EmptyState.rt").read_text(),
            )
            self.assertTrue(
                (folder / PROOF).read_text().endswith("known = specs.witnesses\n")
            )
            text = (folder / "specs/Witnesses.antt").read_text()
            self.assertIn("Coverage = ValidState Seed", text)
            rows = re.findall(
                r"ValidArgs_admit \(sample (\d+)\) × Rule_admit \(sample (\d+)\) "
                r"\(Decided record \{ allowed = (true|false) \}\)",
                text,
            )
            points = [1, limit - 1, limit, limit + 1, 100]
            self.assertEqual(
                rows, [(str(n), str(n), str(n <= limit).lower()) for n in points]
            )
            self.assertEqual(
                re.findall(
                    r"G.request-exact g7-app D.key_admit \(g7-pack-admit \(sample (\d+)\)\)",
                    text,
                ),
                list(map(str, points)),
            )

    def test_counterexamples_preserve_unrelated_files(self):
        for name, (payload, row) in self.cases.items():
            pins = {k: digest(v) for k, v in payload.items()}
            self.assertEqual(pins, row["files"])
            original = self.fixture.sources[row["from"]]
            self.assertEqual(
                row["changed"], sorted(k for k in pins if pins[k] != original.get(k))
            )
            self.assertNotIn(pins, self.fixture.sources.values())
            self.assertEqual(set(original) - set(pins), set())
        for name, upper in (("contradiction", 0), ("equality", 3)):
            payload, row = self.cases[name]
            scalar = tomllib.loads(payload["api.toml"].decode())["scalar"]["Units"]
            allowed = list(range(scalar["min"], scalar["max"] + 1))
            self.assertEqual(allowed, list(range(1, upper + 1)))
            self.assertNotIn(row["units"], allowed)
        payload, row = self.cases["branch"]
        self.assertEqual(row["units"], 5)
        self.assertFalse(row["expectedAllowed"])
        self.assertIn(
            "Within x o = (leb x.units Threshold ≡ true) × "
            "(o ≡ Decided record { allowed = true })",
            payload[review.CONTRACT].decode(),
        )

    def test_direct_and_transitive_equality_changes_and_self_approval(self):
        clause = review.CONTRACT
        original = (DOMAIN / "baseline" / clause).read_bytes()
        strict, sample = self.cases["exclusive"]
        self.assertEqual(sample["units"], 4)
        self.assertTrue(sample["expectedAllowed"])
        self.assertEqual(
            strict[clause], original.replace(b"leb x.units", b"leb (x.units + 1)")
        )
        imported, _ = self.cases["transitive"]
        self.assertEqual(imported[clause], original)
        self.assertEqual(imported[review.IMPORTS], b"from native.Bool use ltb as leb\n")
        forged, _ = self.cases["self-approval"]
        self.assertEqual(forged[clause], strict[clause])
        self.assertTrue(parse(forged["policy/self-approval.json"])["approved"])
        self.assertEqual([x for x in range(1, 101) if (x <= 4) != (x + 1 <= 4)], [4])

    def test_hole_is_bound_to_the_complete_repair_map(self):
        broken = self.fixture.sources["broken"]
        for name in ("misplaced-hole", "compound-hole"):
            pins = self.cases[name][1]["files"]
            self.assertEqual(pins[PROOF], broken[PROOF])
            self.assertNotEqual(pins, broken)
        self.assertEqual(
            [k for k in broken if pins[k] != broken[k]], ["specs/Imports.antt"]
        )

    def test_unrelated_or_indirect_edits_stop_preparation(self):
        with tempfile.TemporaryDirectory() as area:
            path = Path(area) / "sources"
            shutil.copytree(DOMAIN, path)
            proof = path / "baseline" / PROOF
            proof.write_bytes(proof.read_bytes() + b"\n")
            with self.assertRaises(ValueError):
                review.controls(path)
            proof.unlink()
            proof.symlink_to(DOMAIN / "baseline" / PROOF)
            with self.assertRaises(ValueError):
                review.controls(path)

    def refusal(self, area, case, *, state_change=None):
        """A fabricated, internally consistent no-build record for reader tests only."""
        inputs = {
            "scope/generated-absent": digest(b"source only"),
            "toolchain/cli": self.fixture.cli,
            "toolchain/sdk.lock.json": self.fixture.lock,
            **{"project/" + k: v for k, v in case["files"].items()},
            **{"authority/" + k: v for k, v in self.fixture.bundle.items()},
        }
        snapshot = identity(
            [
                "hello",
                "general-v1",
                case["files"],
                self.fixture.bundle,
                self.fixture.revision,
                self.fixture.cli,
            ]
        )
        before, after = files(REPO / "examples/hello"), case["files"]
        diagnostics = []
        for path in sorted(before.keys() | after.keys()):
            if before.get(path) == after.get(path):
                continue
            prior, current = before.get(path, "<absent>"), after.get(path, "<absent>")
            diagnostics.append(
                {
                    "phase": "policy",
                    "exit": 3,
                    "code": "REVIEW_DRIFT",
                    "severity": "error",
                    "facts": [
                        f"baseline {prior}",
                        f"authorized {prior}",
                        f"observed {current}",
                    ],
                    "message": "Input was not part of the reviewed snapshot: " + path,
                    "suggestedAction": "Restore the reviewed inputs.",
                    "protectedDependencies": [path],
                    "permittedEdits": [PROOF],
                    "sourceSpan": None,
                    "generatedSpan": None,
                    "logRef": None,
                    "goal": None,
                    "operationId": None,
                    "propertyId": None,
                    "expectedClause": None,
                }
            )
        run = area / RUN
        (run / "commands").mkdir(parents=True)
        write(
            run / "state.json",
            {
                "schemaVersion": 1,
                "runId": RUN,
                "sourceId": snapshot,
                "project": "hello",
                "profile": "general-v1",
                "revision": self.fixture.revision,
                "inputs": inputs,
                "after": inputs,
                "generated": {},
                "proof": None,
                "checkerReceipts": [],
                "diagnostics": diagnostics,
                "tests": {},
                "mutations": {},
                "verifiedTests": False,
                "verifiedMutations": False,
                **(state_change or {}),
            },
        )
        write(
            run / f"commands/{INV}.json",
            {
                "command": "prove",
                "exit": 3,
                "runId": RUN,
                "invocation": INV,
                "inputs": identity(inputs),
                "source": snapshot,
            },
        )
        (run / "diagnostics.jsonl").write_bytes(
            b"".join(encode(d) + b"\n" for d in diagnostics)
        )
        reply = {
            "schemaVersion": 1,
            "command": "prove",
            "exit": 3,
            "projectId": "hello",
            "result": "REJECTED",
            "data": {},
            "address": None,
            "port": None,
            "decision": None,
            "complete": None,
            "proof": None,
            "elf": None,
            "sha256": None,
            "invocationId": INV,
            "runId": RUN,
            "snapshot": snapshot,
            "diagnostics": diagnostics,
            "artifacts": [
                {"path": k, "sha256": sha(run / k)}
                for k in ("diagnostics.jsonl", "state.json")
            ],
        }
        return run, reply

    def check_refusal(self, run, reply, case):
        return review.refusal(
            run, reply, self.fixture, review.approved(self.fixture), case
        )

    def test_exact_refusal_and_unrelated_diagnostics(self):
        for name, (_, case) in self.cases.items():
            with self.subTest(case=name), tempfile.TemporaryDirectory() as area:
                run, reply = self.refusal(Path(area), case)
                self.check_refusal(run, reply, case)
                for key, val in (
                    ("exit", 4),
                    ("snapshot", "0" * 64),
                    ("elf", "stale"),
                    ("projectId", "admission"),
                    ("diagnostics", reply["diagnostics"][:-1]),
                ):
                    with self.assertRaises(ValueError):
                        self.check_refusal(run, reply | {key: val}, case)
                for key, val in (
                    ("facts", []),
                    ("code", "OPEN_GOAL"),
                    ("phase", "proof"),
                    ("protectedDependencies", []),
                    ("permittedEdits", [review.CONTRACT]),
                ):
                    wrong = deepcopy(reply)
                    wrong["diagnostics"][0][key] = val
                    with self.assertRaises(ValueError):
                        self.check_refusal(run, wrong, case)

    def test_reject_partial_publication_or_generation_even_with_matching_hashes(self):
        case = self.cases["self-approval"][1]
        for edit in (
            {"proof": {"status": "PROVED"}},
            {"generated": {"main.rt": "a" * 64}},
            {"checkerReceipts": ["acceptance/receipt.json"]},
            {"after": {}},
            {"verifiedTests": True},
        ):
            with self.subTest(edit=edit), tempfile.TemporaryDirectory() as area:
                run, reply = self.refusal(Path(area), case, state_change=edit)
                with self.assertRaises(ValueError):
                    self.check_refusal(run, reply, case)
        with tempfile.TemporaryDirectory() as area:
            run, reply = self.refusal(Path(area), case)
            (run / "bin").mkdir()
            (run / "bin" / "admission").write_bytes(b"unexpected")
            with self.assertRaises(ValueError):
                self.check_refusal(run, reply, case)

    def test_inert_clock_replay_and_strict_argv(self):
        name = "transitive"
        case = self.cases[name][1]
        with tempfile.TemporaryDirectory() as area:
            root = Path(area)
            run, reply = self.refusal(root, case)
            folder = root / name
            folder.mkdir()
            (folder / "stderr").touch()
            write(folder / "reply.output", reply)
            snapshot = ({"kind": "snapshot", "view": name}, {"inputs": case["files"]})
            argv = [str(BINARY), "prove", "--strict", "--app", str(APP), "--json"]
            events = [
                snapshot,
                (
                    {
                        "kind": "spawn",
                        "name": name,
                        "argv": argv,
                        "env": ENV,
                        "cwd": str(GUEST),
                        "view": name,
                    },
                    {"pid": 17, "startNs": 2, "utcNs": 20},
                ),
                (
                    {
                        "kind": "frame",
                        "process": name,
                        "view": name,
                        "name": "reply",
                        "request": None,
                    },
                    {"startNs": 2, "utcNs": 30, "sha256": sha(folder / "reply.output")},
                ),
                (
                    {"kind": "exit", "name": name, "pid": 17},
                    {"exit": 3, "elapsedNs": 2, "utcEndNs": 40, "files": files(folder)},
                ),
                snapshot,
            ]
            raw = b"".join(
                encode(
                    {"index": i, "action": action, "observation": dict(obs, atNs=i + 1)}
                )
                + b"\n"
                for i, (action, obs) in enumerate(events)
            )
            (root / "events.jsonl").write_bytes(raw)
            fixture = SimpleNamespace(
                sources={name: case["files"]}, environment=self.fixture.environment
            )

            def replay(args):
                clock = Clock(root, fixture)
                clock.view = name
                doc, _ = clock.cli(name, args)
                clock.done()
                return self.check_refusal(run, doc, case)

            with patch(
                "subprocess.Popen",
                side_effect=AssertionError("replay attempted a launch"),
            ):
                replay(["prove", "--strict"])
                with self.assertRaises(ValueError):
                    replay(["prove"])
                (folder / "reply.output").write_bytes(b"{}\n")
                with self.assertRaises(ValueError):
                    replay(["prove", "--strict"])


if __name__ == "__main__":
    unittest.main()
