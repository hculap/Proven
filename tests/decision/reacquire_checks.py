"""Exercise selection and replay checks on a freshly verified local capture."""

import argparse
import copy
import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).absolute().parent))
import reacquire


def edit(data, path):
    key, *rest = path.split(".")
    index = int(key) if isinstance(data, list) else key
    if rest:
        edit(data[index], ".".join(rest))
    else:
        original = data[index]
        data[index] = "changed" if original != "changed" else "unexpected"


class Reread(unittest.TestCase):
    def test_release_separation(self):
        fixed = reacquire.load_selection(self.release)
        doc = json.loads(self.report.read_bytes())
        index = reacquire.digest(self.directory / "index.json")
        for release in reacquire.RELEASES:
            if release != self.release:
                other = reacquire.load_selection(release)
                self.assertNotEqual(other["target"], fixed["target"])
                with self.assertRaises(ValueError):
                    reacquire.compare(other, doc, index)
        with self.assertRaises(ValueError):
            reacquire.load_selection("../controls-r6")

    def test_controls(self):
        fixed = reacquire.load_selection(self.release)
        index = reacquire.digest(self.directory / "index.json")
        doc = json.loads(self.report.read_bytes())
        reacquire.compare(fixed, doc, index)
        for key in (
            "revision",
            "status",
            "scope",
            "auditorSha256",
            "indexSha256",
            "conflicts",
            "differences",
            "productSha256",
        ):
            with self.subTest(field=key), self.assertRaises(ValueError):
                altered = copy.deepcopy(doc)
                edit(altered, key)
                reacquire.compare(fixed, altered, index)
        for name in fixed["groups"]:
            with self.subTest(group=name), self.assertRaises(ValueError):
                incomplete = copy.deepcopy(doc)
                del incomplete["groups"][name]
                reacquire.compare(fixed, incomplete, index)
            for key in (
                "hosted.job",
                "hosted.zipSha256",
                "hosted.captureSha256",
                "hosted.observationSha256",
                "calls.0.exit",
                "calls.0.fault",
                "calls.0.consumed",
                "calls.0.recordSha256",
                "checker.elf",
                "cliSha256",
                "guest",
                "productSha256",
                "revision",
                "archiveSha256",
                "manifestSha256",
                "runId",
                "coverage",
                "counts",
            ):
                with self.subTest(group=name, field=key), self.assertRaises(ValueError):
                    altered = copy.deepcopy(doc)
                    edit(altered["groups"][name], key)
                    reacquire.compare(fixed, altered, index)

    def test_capture_identity(self):
        fixed = reacquire.load_selection(self.release)
        for name, row in fixed["groups"].items():
            with self.subTest(group=name):
                actual = reacquire.capture(self.directory, name, row, False)
                self.assertEqual(
                    actual["archiveSha256"], row["hosted"]["archiveSha256"]
                )
                for key in (
                    "artifact",
                    "workflowSha256",
                    "source",
                    "archiveSha256",
                    "zipSha256",
                    "conclusion",
                ):
                    with self.subTest(field=key), self.assertRaises(ValueError):
                        altered = copy.deepcopy(row)
                        edit(altered["hosted"], key)
                        reacquire.capture(self.directory, name, altered, False)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(add_help=False)
    cli.add_argument("directory", type=Path)
    cli.add_argument("report", type=Path)
    cli.add_argument("--release", choices=reacquire.RELEASES, default="r6")
    args, other = cli.parse_known_args()
    Reread.directory = args.directory.absolute()
    Reread.report = args.report.absolute()
    Reread.release = args.release
    unittest.main(argv=[sys.argv[0], *other])
