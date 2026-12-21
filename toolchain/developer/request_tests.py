"""Admission and retention tests. No SDK, verifier, network or CI dispatch."""

import hashlib
import subprocess
import sys
import tempfile
import unittest
from copy import deepcopy
from pathlib import Path
from unittest.mock import patch

HERE = Path(__file__).absolute().parent
sys.path.insert(0, str(HERE))
import assignment as a
import hosted_signed as h

from toolchain.trials.channel import Refusal


class Tests(unittest.TestCase):
    def setUp(self):
        self.raw = (a.REPO / "docs/evidence/sdk-r8/descriptor.json").read_bytes()
        self.pin = "eaafe72ff54eca6f9be726e9ef308f1774b134fa1ce623493ba1dd6025c60704"
        self.sdk = a.installed.descriptor(self.raw, self.pin)
        self.revision = self.sdk["identity"]["revision"]
        self.source = "7" * 40
        self.entries = dict.fromkeys(a.INPUTS, ("100644", "a" * 40))
        self.entries.update({tree + "source": ("100644", "a" * 40) for tree in a.TREES})
        self.published = deepcopy(self.entries)

    def simulate(self):
        with (
            patch.object(a.installed, "request", return_value={"sdk": self.sdk}),
            patch.object(a, "inventory", side_effect=[self.entries, self.published]),
            patch.object(a, "git", return_value=b"workflow"),
        ):
            return a.request(self.source, self.raw, self.pin)

    def test_denies_pre_workflow_sdk_or_changed_descriptor(self):
        for raw in (self.raw, self.raw + b" "):
            with self.assertRaises((Refusal, KeyError)):
                a.request(self.revision, raw, self.pin)

    def test_complete_table_and_frozen_files(self):
        original = self.simulate()
        self.assertEqual(original["suites"], ["checks", "dev", "background", "strict"])
        self.assertEqual(
            original["workflowSha256"], hashlib.sha256(b"workflow").hexdigest()
        )
        for name in self.entries:
            with (
                self.subTest(name=name),
                patch.dict(self.published, {name: ("100644", "8" * 40)}),
                self.assertRaises(Refusal),
            ):
                self.simulate()
        with (
            patch.dict(self.entries, {a.POLICY: ("100644", "a" * 40)}),
            self.assertRaises(Refusal),
        ):
            self.simulate()

    def test_never_select_a_subset_or_mixed_scope(self):
        doc = self.simulate()
        for key in ("suites", "source", "workflowSha256", "format", "sdkSha256"):
            altered = deepcopy(doc)
            altered[key] = doc[key][1:] if key == "suites" else "0" * len(doc[key])
            parent = altered["source"]
            with (
                self.subTest(key=key),
                patch.object(
                    a,
                    "git",
                    side_effect=[
                        parent.encode() + b"\n",
                        ("A\t" + a.POLICY + "\n").encode(),
                        a.public(altered),
                    ],
                ),
                patch.object(
                    a, "inventory", return_value={a.POLICY: ("100644", "a" * 40)}
                ),
                patch.object(a, "request", return_value=doc),
                self.assertRaises(Refusal),
            ):
                a.check("3" * 40, altered)

    def test_signed_audit_uses_external_manifest(self):
        doc = self.simulate()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            evidence = root / "evidence"
            (evidence / "controls").mkdir(parents=True)
            plan = evidence / "controls/plan.json"
            plan.write_bytes(b"{}\n")
            args = h.audit_argv(doc, "checks", evidence, root / "state")
            self.assertEqual(
                args[args.index("--manifest-sha256") + 1],
                self.sdk["release"]["manifestSha256"],
            )
            self.assertEqual(args[args.index("--plan-sha256") + 1], h.sha(plan))

    def test_archive_has_only_observations(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            out = root / "out"
            include = (
                "developer/evidence/inputs.sha256",
                "developer/state/controller/development/id/seal.json",
                "developer/state/controller/checker/requests/123/final.json",
                "developer/state/controller/background/p-" + "0" * 32 + ".json",
                "developer/state/guest/my-api/out/p-01/state.json",
            )
            for name in (
                *include,
                "developer/download/assets/archive",
                "developer/state/tmp/test",
                "developer/state/guest/home/log",
                "developer/state/controller/issue",
                "developer/state/controller/checker/requests/124/final.json",
                "developer/state/controller/background/p-" + "f" * 32 + ".json",
                "developer/state/guest/cache/proven/key/background/temp",
            ):
                path = out / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(b"test")
            (out / include[2]).write_text(
                '{"status":"consumed","challenge":{"request":123},"files":{}}'
            )
            (out / include[3]).write_text(
                '{"jobId":"'
                + Path(include[3]).stem
                + '","phase":"DONE","challenge":null}'
            )
            pending = out / (
                "developer/state/controller/background/p-" + "f" * 32 + ".json"
            )
            pending.write_text(
                '{"jobId":"'
                + pending.stem
                + '","phase":"QUEUED","challenge":"pending"}'
            )
            subprocess.run(
                ["bash", HERE / "seal.sh"], cwd=root, stdout=subprocess.PIPE, check=True
            )
            paths = (
                subprocess.check_output(["tar", "-tf", out / "developer.tar.zst"])
                .decode()
                .splitlines()
            )
            self.assertEqual(paths, [*sorted(include), "developer.sha256"])


if __name__ == "__main__":
    unittest.main()
