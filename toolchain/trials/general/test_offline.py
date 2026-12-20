"""Static review and refusal tests only. No issuance, candidate execution or measured attempt."""

import sys
import tempfile
import time
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import expectations
import session
import starter
import subject
from sealed import Rejection, digest, encode, parse, pins, separate, sub, tree, write

ROOT = HERE.parents[2]
PROFILE = "unit-fixture"
BASE = ROOT / "toolchain/cli/inputs"
TARGET = ROOT / "docs/operator/targets/gh-50572984497-1"


def controls():
    app = tree(ROOT / "examples/hello")
    app.update(
        {
            "AGENTS.md": (ROOT / "APPLICATION.md").read_bytes(),
            "CLAUDE.md": (ROOT / "APPLICATION.md").read_bytes(),
            "skills/proven-debug/SKILL.md": (ROOT / "skills/proven-debug/SKILL.md").read_bytes(),
        }
    )
    files = {
        f"{kind}/hello.json": (BASE / kind / "hello.json").read_bytes()
        for kind in ("reviews", "references", "claims", "checks", "mutations")
    }
    files["clauses/hello.txt"] = (BASE / "clauses/hello.txt").read_bytes()
    files.update(subject.directory("examples/hello", app))
    # A local data fixture for parsing, never an SDK identity.
    selected = {
        "entries": {
            "share/" + k: {"kind": "file", "sha256": v, "executable": False}
            for k, v in pins(files).items()
        }
    }
    definitions = starter.definitions(files, selected, PROFILE)
    criteria = {
        "format": "proven.judging.criteria.v1",
        "task": "AI08",
        "project": PROFILE,
        "timeoutSeconds": 300,
        "writable": [],
        "operations": {
            "hello": {
                "method": "GET",
                "template": "/hello",
                "access": "none",
                "decisions": {"success": "quickstart:0"},
                "boundaries": ["quickstart:0"],
            }
        },
    }
    inputs = {
        "brief.md": b"Static parser fixture only.\n",
        "criteria.json": encode(criteria),
        "checks.json": files["checks/hello.json"],
        "sdk.json": (TARGET / "sdk.json").read_bytes(),
        "intent.md": (ROOT / "docs/reviews/intent-v1.md").read_bytes(),
        "owner.txt": (ROOT / "docs/operator/owner-intent.txt").read_bytes(),
        **subject.directory("base", app),
        **subject.directory("definitions", definitions),
    }
    return inputs


def freeze(inputs):
    marker = encode(session.freeze(inputs, time.time_ns()))
    return {"freeze.json": marker, **subject.directory("inputs", inputs)}, digest(marker)


def stage(frozen, mode="supplied", **kwargs):
    return subject.proposal(*frozen, mode, time.time_ns(), name="sample", **kwargs)


def edited(data, name, patch):
    x = parse(data[name])
    patch(x)
    return {**data, name: encode(x)}


class Review(unittest.TestCase):
    def setUp(self):
        self.data = controls()
        self.frozen = freeze(self.data)

    def test_isolated_scope(self):
        staged = stage(self.frozen)
        result = parse(staged["proposal.json"])
        self.assertEqual(result["review"]["shared"], ["U01", "U02", "U03"])
        self.assertEqual(result["changes"], "exact")
        self.assertEqual(result["status"], "UNREVIEWED")
        self.assertIsNone(result["grant"])
        self.assertEqual(sub(staged, "project/"), sub(self.data, "base/"))
        self.assertEqual(
            parse(staged["scope/scope.json"])["files"], pins(sub(staged, "scope/bundle/"))
        )
        self.assertEqual(
            subject.verify_stage(staged, digest(staged["proposal.json"]), *self.frozen), result
        )
        with self.assertRaises(Rejection):
            stage(self.frozen, mcp=True)
        with self.assertRaises(Rejection):
            stage(self.frozen, mode="development")

    def test_diagnostics_only(self):
        doc = edited(self.data, "criteria.json", lambda x: x.update(task="AI01"))
        files = {k: v for k, v in doc.items() if not k.startswith(("base/", "definitions/"))}
        for path, raw in sub(doc, "base/").items():
            if path in ("AGENTS.md", "CLAUDE.md") or path.startswith("skills/"):
                files["training/" + path] = raw
        prepared = freeze(files)
        trial = stage(prepared, "development", mcp=True)
        data = parse(trial["scope/scope.json"])
        self.assertEqual(data["kind"], "development")
        self.assertEqual(data["files"], {})
        self.assertEqual(data["mcp"], ["check"])
        self.assertFalse(any(k.startswith(("scope/bundle", "project/")) for k in trial))
        self.assertNotIn("proofs/Impls.antt", data["editable"])
        self.assertNotIn("approval.json", data["editable"])
        with self.assertRaises(Rejection):
            stage(prepared)

    def test_supplied_proof_window(self):
        inputs = edited(
            self.data,
            "criteria.json",
            lambda x: x.update(task="AI04", writable=["proofs/Lib.antt"]),
        )
        staged = stage(freeze(inputs), mcp=True)
        scope = parse(staged["scope/scope.json"])
        self.assertEqual(scope["editable"], ["proofs/Lib.antt"])
        self.assertEqual(set(scope["mcp"]), set(subject.COMMANDS))
        self.assertEqual(parse(staged["proposal.json"])["changes"], "bounded")
        for denied in [
            "specs/Witnesses.antt",
            "proofs/Impls.antt",
            "tests/caller.rt",
            "approval.json",
        ]:
            with self.subTest(path=denied), self.assertRaises(Rejection):
                freeze(
                    edited(
                        inputs,
                        "criteria.json",
                        lambda x, denied=denied: x.update(writable=[denied]),
                    )
                )

    def test_unrelated_or_local_decisions(self):
        staged = stage(self.frozen)
        expected = digest(staged["proposal.json"])
        unrelated = {
            k: (TARGET / "starter" / k).read_bytes() for k in ("execution.txt", "verification.txt")
        }
        for votes in (unrelated, {}, {"owner.txt": self.data["owner.txt"]}):
            with self.assertRaises(Rejection):
                subject.seal(
                    staged,
                    expected,
                    *self.frozen,
                    votes,
                    digest(encode(pins(votes))),
                    time.time_ns(),
                )
        for p in ("scope/scope.json", "owner.txt", "project/specs/Contract.antt", "approval.json"):
            with self.subTest(path=p), self.assertRaises((ValueError, KeyError)):
                subject.verify_stage({**staged, p: b"{}\n"}, expected, *self.frozen)

    def test_private_oracle_and_substitution(self):
        altered = [
            ("sdk.json", lambda d: d.update(intentSha256="0" * 64)),
            ("sdk.json", lambda d: d.update(format="unknown")),
            (
                "definitions/mapping.json",
                lambda d: d.update(initial={"file": "proofs/Lib.antt", "anchor": "pub"}),
            ),
            ("definitions/claims.json", lambda d: d.update(properties=[])),
            ("definitions/claims.json", lambda d: d["properties"][0].update(tests=["response"])),
            ("definitions/reference.json", lambda d: d.update(paths={})),
            (
                "checks.json",
                lambda d: d["cases"][1]["probes"][0].update(body={"message": "changed"}),
            ),
            ("checks.json", lambda d: d["cases"].pop(0)),
            ("definitions/mutations.json", lambda d: d["cases"].pop(0)),
        ]
        for path, transform in altered:
            with self.subTest(path=path), self.assertRaises((ValueError, KeyError)):
                stage(freeze(edited(self.data, path, transform)))
        for p in (
            "base/approval.json",
            "base/tests/caller.rt",
            "base/specs/Witnesses.antt",
            "owner.txt",
        ):
            with self.subTest(path=p), self.assertRaises((ValueError, KeyError)):
                stage(freeze({**self.data, p: b"untrusted\n"}))
        frozen, key = self.frozen
        for p in ("inputs/checks.json", "inputs/sdk.json", "inputs/owner.txt", "untrusted.txt"):
            with self.subTest(path=p), self.assertRaises((ValueError, KeyError)):
                session.frozen({**frozen, p: b"{}\n"}, key)

    def test_structural_refusals(self):
        for raw in [b'{"v":1,"v":2}', b"0.0", b"18446744073709551616", b"NaN", b'"\\ud800"']:
            with self.assertRaises(ValueError):
                parse(raw)
        with self.assertRaises(Rejection):
            expectations.line(b"decision=one\ndecision=two\n", "decision")
        with tempfile.TemporaryDirectory() as d:
            base = Path(d).resolve()
            inputs = base / "input"
            write(inputs, {"role.txt": b"static\n"})
            with self.assertRaises(FileExistsError):
                write(inputs, {"role.txt": b"other\n"})
            with self.assertRaises(Rejection):
                separate(inputs, inputs / "out")
            (inputs / "alias").symlink_to(inputs / "role.txt")
            with self.assertRaises(Rejection):
                tree(inputs)

    def test_receipt_must_be_present(self):
        raw, meta = session.frozen(*self.frozen)
        for data in ({}, {"receipt.json": b"{}\n"}):
            with self.assertRaises(Rejection):
                session.submit(data, meta, raw, digest(b""), digest(encode(pins(data))))


if __name__ == "__main__":
    unittest.main()
