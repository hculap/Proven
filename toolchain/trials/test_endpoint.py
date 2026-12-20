"""T13 flow controls. No executable application, SDK, model, or positive grant."""

import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).absolute().parents[2]
sys.path.insert(0, str(ROOT))

from toolchain.trials import endpoint, worker
from toolchain.trials.channel import Refusal, digest
from toolchain.trials.limits import WORDS

sys.path.insert(0, str(ROOT / "toolchain/trials/t13"))
import authority
import storage

sys.path.pop(0)


class Control(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        root = Path(scratch.name)
        self.target = root / "docs/trials/fixture"
        fake = {}
        for file in (
            "prerequisites/subject.json",
            "policy/policy.json",
            "review/review.json",
        ):
            path = self.target / file
            path.parent.mkdir(parents=True)
            data = ("unapproved " + file).encode()
            path.write_bytes(data)
            fake[path.stem + "Sha256"] = digest(data)
        self.conf = {
            "arm": "T13",
            "task": "T13",
            "project": "inventory",
            "profile": "t13",
            "start": "supplied",
            "budget": {"iterations": 30, "activeSeconds": 7200},
            "approvalPath": str(self.target.relative_to(root)),
            **fake,
        }
        self.enterContext(patch.object(endpoint, "ROOT", root))

    def test_exact_input(self):
        self.assertEqual(self.target, endpoint.fixed(self.conf))
        for key in (
            "subjectSha256",
            "policySha256",
            "reviewSha256",
            "project",
            "task",
            "arm",
            "profile",
            "start",
        ):
            with self.subTest(key), self.assertRaises(Refusal):
                endpoint.fixed(self.conf | {key: "0" * 64})
        for limit in ("iterations", "activeSeconds"):
            with self.subTest(limit), self.assertRaises(Refusal):
                endpoint.fixed(
                    self.conf | {"budget": self.conf["budget"] | {limit: 7777}}
                )

    def test_refuse_mutated_review(self):
        (self.target / "review/review.json").write_bytes(b"other")
        with self.assertRaises(Refusal):
            endpoint.fixed(self.conf)
        # Freeze is deliberately incapable of providing any grant.
        self.assertEqual(
            endpoint.fixed(self.conf | {"profile": "t13-freeze"}), self.target
        )

    def test_refuse_foreign_files(self):
        bad = self.target.with_name("elsewhere")
        bad.symlink_to(self.target)
        for path in (
            str(self.target),
            "docs/trials/elsewhere",
            "docs/trials/../trials/fixture",
            "docs//trials/fixture",
        ):
            with self.subTest(path=path), self.assertRaises(Refusal):
                endpoint.fixed(self.conf | {"approvalPath": path})

    def stage(self):
        # Public controller files only. The approval fixture is deliberately
        # unusable for either policy freeze or command issuance.
        root = endpoint.ROOT
        for k in (endpoint.BASE, *authority.CHECKERS, "toolchain/trials/t13"):
            shutil.copytree(
                ROOT / k,
                root / k,
                symlinks=True,
                ignore=shutil.ignore_patterns("__pycache__"),
            )
        for k in authority.REFERENCES:
            path = root / k
            if not path.exists():
                path.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(ROOT / k, path)
        for k in worker.GUEST:
            shutil.copyfile(worker.HERE / k, root / "toolchain/trials" / k)
        first = self.target / "original/receipt.json"
        first.parent.mkdir()
        first.write_bytes(b"unapproved receipt")
        self.conf["originalSha256"] = digest(first.read_bytes())

    def workspace(self, name):
        base = endpoint.ROOT / "out" / name
        for k in worker.GUEST:
            storage.put(
                base / "readonly",
                "toolchain/trials/" + k,
                (worker.HERE / k).read_bytes(),
            )
        for k in ("versions", "issued"):
            (base / "state/operator" / k).mkdir(parents=True)
        return base, base / "state"

    def test_provision_actual_public_inputs_once(self):
        self.stage()
        refs = {k: (ROOT / k).read_bytes() for k in authority.REFERENCES}
        trees = {
            f"{k}/{p}": data
            for k in (endpoint.BASE, *authority.CHECKERS, "toolchain/trials/t13")
            for p, data in storage.tree(endpoint.ROOT / k).items()
        }
        self.assertEqual(
            refs.keys() & trees.keys(),
            {
                "tests/contract/reference/base.openapi.json",
                "tests/contract/reference/extension.openapi.json",
            },
        )
        for profile, extra in (
            ("t13-freeze", []),
            ("t13", ["policy", "review"]),
            ("t13-replay", ["policy", "review", "original"]),
        ):
            with self.subTest(profile=profile):
                base = endpoint.ROOT / "out" / profile
                base.mkdir(parents=True)
                state = base / "state"
                public, op = base / "readonly", state / "operator"
                before = {
                    "toolchain/trials/" + k: (worker.HERE / k).read_bytes()
                    for k in worker.GUEST
                }
                conf = self.conf | {"profile": profile}
                with patch.multiple(
                    worker, BASE=base, STATE=state, CONTROLS=base / "controls"
                ):
                    worker.control(conf)
                self.assertEqual(storage.tree(public), before | refs | trees)
                for k in refs.keys() | trees.keys():
                    self.assertEqual((public / k).stat().st_mode & 0o777, 0o400)
                self.assertEqual(
                    storage.tree(op / "base"), storage.tree(ROOT / endpoint.BASE)
                )
                self.assertEqual(
                    {p.name for p in op.iterdir()},
                    {"issued", "versions", "base", "prerequisites", *extra},
                )
                for key in ["prerequisites", *extra]:
                    self.assertEqual(
                        storage.tree(op / key), storage.tree(self.target / key)
                    )
                with self.assertRaises(Refusal):
                    endpoint.provision(conf, base, state)

    def test_refuse_drift_or_unexpected_overlap(self):
        self.stage()
        root = endpoint.ROOT
        real = storage.file

        def changed(path, *args, **kwargs):
            data = real(path, *args, **kwargs)
            if path == root / "tests/contract/reference/base.openapi.json":
                return data + b" "
            return data

        with (
            patch.object(storage, "file", changed),
            self.assertRaisesRegex(Refusal, "overlap"),
        ):
            endpoint.provision(self.conf, *self.workspace("changed"))
        with (
            patch.object(
                authority, "REFERENCES", authority.REFERENCES | {"tests/wire/README.md"}
            ),
            self.assertRaisesRegex(Refusal, "overlap"),
        ):
            endpoint.provision(self.conf, *self.workspace("overlap"))
        with (
            patch.object(
                authority, "CHECKERS", (*authority.CHECKERS, "tests/contract/reference")
            ),
            self.assertRaisesRegex(ValueError, "overlapping"),
        ):
            endpoint.provision(self.conf, *self.workspace("nested"))
        (root / "tests/contract/reference/extension.openapi.json").write_bytes(b"wrong")
        with self.assertRaisesRegex(Refusal, "reference drift"):
            endpoint.provision(self.conf, *self.workspace("drift"))

    def test_refuse_aliases_and_indirect_destinations(self):
        self.stage()
        root = endpoint.ROOT
        base, state = self.workspace("target")
        (base / "readonly/tests").symlink_to(root / "tests")
        with self.assertRaises(ValueError):
            endpoint.provision(self.conf, base, state)
        extra = root / "tests/contract/alias"
        extra.symlink_to(root / "tests/contract/README.md")
        with self.assertRaises(ValueError):
            endpoint.provision(self.conf, *self.workspace("symlink"))
        extra.unlink()
        os.link(root / "tests/contract/README.md", extra)
        with self.assertRaises(ValueError):
            endpoint.provision(self.conf, *self.workspace("hardlink"))
        extra.unlink()
        (self.target / "prerequisites/alias").symlink_to(root / "APPLICATION.md")
        with self.assertRaises(ValueError):
            endpoint.provision(self.conf, *self.workspace("private"))

    def test_refuse_preexisting_approval_or_guest_drift(self):
        self.stage()
        base, state = self.workspace("private")
        (state / "operator/review").symlink_to(self.target / "review")
        with self.assertRaisesRegex(Refusal, "occupied private destination"):
            endpoint.provision(self.conf, base, state)
        (self.target / "original/receipt.json").write_bytes(b"other")
        with self.assertRaisesRegex(Refusal, "private input drift"):
            endpoint.provision(
                self.conf | {"profile": "t13-replay"}, *self.workspace("other")
            )
        (endpoint.ROOT / "toolchain/trials/channel.py").write_bytes(b"changed")
        with self.assertRaisesRegex(Refusal, "unexpected files"):
            endpoint.provision(self.conf, *self.workspace("guest"))

    def test_unchanged_application(self):
        for op in WORDS:
            packet = {"request": {"argv": [op, "--json"]}}
            if op in ("describe", "contracts", "goals", "read-report", "explain"):
                endpoint.permit(packet, op, True)
            else:
                with self.subTest(op), self.assertRaises(Refusal):
                    endpoint.permit(packet, op, True)
            if op in ("new", "dev", "build"):
                with self.subTest(op), self.assertRaises(Refusal):
                    endpoint.permit(packet, op, False)
            else:
                endpoint.permit(packet, op, False)

    def test_no_alternate_endpoint(self):
        for base in (True, False):
            with self.assertRaises(Refusal):
                endpoint.permit({"request": {"mcp": "{}"}}, "describe", base)


if __name__ == "__main__":
    unittest.main()
