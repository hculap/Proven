"""Inert filesystem cases for the separate, exact Bazel runfiles roster."""

import hashlib
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

HERE = Path(__file__).absolute().parent
sys.path[:0] = [str(HERE), str(HERE.parent / "driver/operator")]
import actions
import runfiles as rf


def manifests(root):
    return {
        "hello.repo_mapping": b",proven,_main\n",
        "hello.runfiles_manifest": (
            f"_main/app/hello {root}/hello\n"
            f"_repo_mapping {root}/hello.repo_mapping\n"
        ).encode(),
    }


def hashes(root):
    return {k: (hashlib.sha256(v).hexdigest(), len(v)) for k, v in manifests(root).items()}


class Runfiles(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.root.chmod(0o700)
        for k in sorted(rf.DIRS):
            (self.root / k).mkdir(mode=0o700)
        for k, value in manifests(self.root).items():
            (self.root / k).write_bytes(value)
            (self.root / k).chmod(0o555)
        for k, target in rf.LINKS.items():
            (self.root / k).symlink_to(self.root / target)
        (self.root / "hello").write_bytes(b"fixture")

    def read(self, failed=False):
        with patch.object(rf, "APP", self.root), patch.object(rf, "FILES", hashes(self.root)):
            return rf.check(self.root, actions.read, failed, actions.collect)

    def test_exact_mappings_and_no_duplicate_product(self):
        self.assertEqual(hashes(rf.APP), rf.FILES)
        actual, meta = self.read()
        self.assertEqual(set(actual), {"hello"})
        self.assertEqual(set(meta), rf.DIRS | rf.FILES.keys() | rf.LINKS.keys())
        self.assertRaises(ValueError, actions.collect, self.root)

    def test_link_is_never_publication(self):
        (self.root / "hello").unlink()
        self.assertEqual(self.read(True)[0], {})
        (self.root / "hello").symlink_to(self.root / "hello.repo_mapping")
        self.assertRaises(ValueError, self.read, True)

    def test_foreign_target_or_path(self):
        item = self.root / "hello.runfiles/_main/app/hello"
        item.unlink()
        item.symlink_to(self.root / "hello.repo_mapping")
        self.assertRaises(ValueError, self.read)
        self.assertRaises(ValueError, self.read, True)
        item.unlink()
        self.assertRaises(ValueError, self.read)
        item.with_name("unexpected").write_bytes(b"")
        self.assertRaises(ValueError, self.read, True)

    def test_wrong_mapping_and_extra_cache_link(self):
        item = self.root / "hello.repo_mapping"
        item.chmod(0o600)
        item.write_bytes(b",forged,_main\n")
        item.chmod(0o555)
        self.assertRaises(ValueError, self.read)
        item.chmod(0o600)
        item.write_bytes(manifests(self.root)[item.name])
        item.chmod(0o555)
        cache = self.root / "hello.verdict.cache"
        cache.mkdir()
        (cache / "link").symlink_to(item)
        self.assertRaises(ValueError, self.read)


if __name__ == "__main__":
    unittest.main()
