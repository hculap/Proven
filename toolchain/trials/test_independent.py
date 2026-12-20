"""Inert custody controls. No SDK call, participant, positive proof or real grant."""

import sys
import tempfile
import tomllib
import unittest
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).absolute().parents[2]))
from toolchain.trials import independent as trial
from toolchain.trials.channel import decode, digest, identity, public

BASE = trial.tree(trial.REPO / trial.BASE)
REFERENCES = {
    key: trial.campaign.file(trial.REPO / key) for key in trial.auth.REFERENCES
}
BRIEF = trial.auth.public(REFERENCES)
TARGET = "e" * 64
PRIOR = {
    "profile": "t13",
    "trial": "1" * 32,
    "policySha256": TARGET,
    "reviewSha256": "f" * 64,
    "subjectSha256": "0" * 64,
    "approvalPath": "docs/trials/test",
    "sdk": {"fixture": True},
    "budget": trial.LIMITS,
}
REPLAY = {**PRIOR, "trial": "2" * 32, "profile": "t13-replay"}


class Controls(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()

    def test_namespace_and_budget(self):
        self.assertEqual(
            trial.LIMITS, {"iterations": 30, "activeSeconds": 7200, "toolCalls": 400}
        )
        self.assertEqual(
            trial.endpoint.READS,
            {"describe", "contracts", "goals", "read-report", "explain"},
        )
        self.assertEqual(
            trial.endpoint.OPERATIONS - trial.endpoint.READS,
            {"check", "prove", "test", "mutate", "report", "openapi"},
        )
        brief = BRIEF["TASK.md"].decode()
        for item in trial.endpoint.OPERATIONS:
            self.assertIn(item, brief)
        self.assertIn("400 mediated requests", brief)
        self.assertIn("120", brief)
        self.assertIn("30 combined", brief)
        self.assertIn(
            trial.manifest(REFERENCES, BASE)[len(BASE["api.toml"]) :].strip(),
            BRIEF["TASK.md"],
        )

    def test_private_projection_excluded(self):
        client = {"reasoning": "high"}
        pack, session = trial.materials(client, BASE, BRIEF)
        self.assertEqual(identity(pack), session["pack"])
        self.assertEqual(decode(public(pack)), pack)
        self.assertEqual(pack["prompt"].encode(), BRIEF["TASK.md"])
        self.assertEqual(pack["docs"], {})
        self.assertEqual(set(pack["instructions"]), BRIEF.keys() - {"TASK.md"})
        self.assertEqual(trial.fingerprint(pack["application"]), trial.pins(BASE))
        self.assertEqual(trial.sha_inputs(BASE), identity(pack["application"]))
        self.assertNotEqual(trial.sha_inputs(BASE), identity(trial.pins(BASE)))
        self.assertFalse(any("trial/" in name for name in BASE))
        manifest = tomllib.loads(pack["application"]["api.toml"])
        self.assertEqual(set(manifest["route"]), {"health", "get_inventory", "reserve"})
        self.assertEqual(manifest["openapi"], "/openapi.json")
        for path in (
            "operator/policy.json",
            "docs/private.txt",
            "tests/wire/cases.json",
        ):
            with self.subTest(path=path), self.assertRaises(ValueError):
                trial.materials(client, BASE, {**BRIEF, path: b"test data"})

    def test_public_obligation_signatures(self):
        task = BRIEF["TASK.md"]
        for filename in ("Expected.antt", "Coverage.antt", "Agreement.antt"):
            raw = (trial.HERE / "t13" / filename).read_bytes()
            self.assertIn(
                b"\n".join(
                    row for row in raw.splitlines() if not row.startswith(b"--")
                ),
                task,
            )
        for signature in trial.auth.HEADERS.values():
            self.assertEqual(task.count(signature.encode()), 1)

    def test_one_attempt_including_interrupted(self):
        freeze = {**PRIOR, "profile": "t13-freeze"}
        trial.unique([freeze], PRIOR)
        trial.unique([freeze, PRIOR], REPLAY)
        for calls, cfg in (
            ([PRIOR], PRIOR),
            ([freeze, PRIOR], freeze),
            ([], REPLAY),
            ([freeze], REPLAY),
            ([PRIOR, PRIOR], REPLAY),
        ):
            with self.assertRaises(ValueError):
                trial.unique(calls, cfg)
        for key in PRIOR.keys() - {"trial", "profile"}:
            with self.subTest(key=key), self.assertRaises(ValueError):
                trial.unique([PRIOR], {**REPLAY, key: None})

    def test_retained_snapshot(self):
        # Only the custody layer is exercised. This text can never be issued
        # as an application, and there is no extension solution in this test.
        d = self.root / "original"
        diff = {"inert.txt": b"not an application\n"}
        original = {"base.txt": b"original\n"}
        projection = trial.json_bytes(
            {
                "candidate": trial.pins(original | diff),
                "diff": trial.pins(diff),
                "base": trial.pins(original),
            }
        )
        row = {
            "format": "proven.t13.receipt.v1",
            "mode": "issue",
            "trialId": PRIOR["trial"],
            "readOnlyBase": False,
            "training": {},
            "policySha256": PRIOR["policySha256"],
            "reviewSha256": PRIOR["reviewSha256"],
            "projectionSha256": digest(projection),
        }
        trial.write_once(d / "diff/inert.txt", diff["inert.txt"])
        trial.write_once(d / "projection.json", projection)
        receipt = trial.json_bytes(row)
        trial.write_once(d / "receipt.json", receipt)

        receipt_pin = digest(receipt)

        def read(pin=receipt_pin):
            return trial.original(self.root, REPLAY, original, pin, [PRIOR])

        self.assertEqual(
            read(), {"base.txt": "original\n", "inert.txt": "not an application\n"}
        )
        for key, value in (
            ("readOnlyBase", True),
            ("policySha256", "a" * 64),
            ("trialId", REPLAY["trial"]),
            ("reviewSha256", "b" * 64),
            ("mode", "replay"),
            ("training", {"x": "y"}),
        ):
            altered = trial.json_bytes({**row, key: value})
            (d / "receipt.json").write_bytes(altered)
            with self.subTest(key=key), self.assertRaises(ValueError):
                read(digest(altered))
        (d / "receipt.json").write_bytes(receipt)
        with self.assertRaises(ValueError):
            read("0" * 64)
        (d / "diff/inert.txt").write_bytes(b"edited\n")
        with self.assertRaises(ValueError):
            read()
        (d / "diff/inert.txt").write_bytes(diff["inert.txt"])
        (d / "unlisted").touch()
        with self.assertRaises(ValueError):
            read()

    def test_no_vote_laundering(self):
        kwargs = {"out": self.root / "review", "policy_sha256": TARGET}
        for role in ("owner", "execution", "verification"):
            path = self.root / (role + ".txt")
            raw = b"reviewer=synthetic-control\ndecision=REFUSE\n"
            trial.write_once(path, raw)
            kwargs[role] = path
            kwargs[role + "_sha256"] = digest(raw)
        with self.assertRaises(ValueError):
            trial.seal(SimpleNamespace(**kwargs))
        kwargs["verification_sha256"] = "0" * 64
        with self.assertRaises(ValueError):
            trial.seal(SimpleNamespace(**kwargs))
        self.assertFalse(kwargs["out"].exists())

    def test_evidence_not_a_directory_claim(self):
        self.assertRaises(
            (ValueError, FileNotFoundError), trial.baseline, self.root, {}, TARGET
        )
        path = self.root / "input"
        raw = public({"scope": "inert"})
        trial.write_once(path, raw)
        self.assertEqual(trial.recorded(path, digest(raw)), {"scope": "inert"})
        path.write_bytes(raw + b" ")
        with self.assertRaises(ValueError):
            trial.recorded(path, digest(raw))
        link = self.root / "indirect"
        link.symlink_to(path)
        with self.assertRaises(ValueError):
            trial.recorded(link, digest(path.read_bytes()))


if __name__ == "__main__":
    unittest.main()
