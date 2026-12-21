"""Inert controls for the optional appliance. No guest, mounts or SDK commands."""

import os
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).absolute().parent))
import enter
import guard
import inventory as sdk


class Fixture(unittest.TestCase):
    def setUp(self):
        private = tempfile.TemporaryDirectory()
        self.addCleanup(private.cleanup)
        store = Path(private.name).resolve()
        self.source = store / "source"
        self.copy = store / "copy"
        self.plan = store / "plan.json"
        self.copy.mkdir()
        files = {
            "bin/bazel": b"data only",
            "lib/upstream/rattle/build/rattle": b"not a program",
            "share/data": b"value" * 981,
            "share/zero": b"",
            "bin/proven": b"never executed",
        }
        entries = {}
        for name, raw in files.items():
            path = self.source / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(raw)
            executable = not name.startswith("share/")
            path.chmod(0o555 if executable else 0o444)
            entries[name] = {
                "kind": "file",
                "sha256": sdk.digest(raw),
                "executable": executable,
            }
        for path in self.source.rglob("*"):
            if path.is_dir():
                entries[str(path.relative_to(self.source))] = {"kind": "directory"}
                path.chmod(0o755)
        for name, target in (("bin/link", "../share/data"), ("bin/chain", "link")):
            (self.source / name).symlink_to(target)
            entries[name] = {"kind": "link", "target": target}
        self.plan_doc = {
            "format": "proven.iteration.v1",
            "cliSha256": entries.pop("bin/proven")["sha256"],
            "revision": "1" * 40,
        }
        self.lock = {
            "format": 1,
            "origin": {
                "sourceRevision": self.plan_doc["revision"],
                "bazelSha256": sdk.digest(files["bin/bazel"]),
                "compilerSha256": sdk.digest(files["lib/upstream/rattle/build/rattle"]),
            },
            "target": "x86_64-linux-v3",
            "entries": entries,
        }
        raw = sdk.encode(self.lock) + b"\n"
        self.plan_doc["sdkLockSha256"] = sdk.digest(raw)
        (self.source / "sdk.lock.json").write_bytes(raw)
        (self.source / "sdk.lock.json").chmod(0o444)
        self.plan.write_bytes(sdk.encode(self.plan_doc))
        self.pin = sdk.digest(self.plan.read_bytes())

    def read(self, root=None, **options):
        return sdk.inventory(root or self.source, self.plan, self.pin, **options)

    def test_complete_copy_with_links_empty_file_and_external_pins(self):
        before = self.read(measure_only=True)
        self.assertEqual(self.read(copy_to=self.copy), before)
        self.assertEqual(before["members"], len(self.lock["entries"]) + 2)
        self.assertEqual(before["links"], 2)
        self.assertGreater(before["pageBytes"], before["fileBytes"])
        self.assertEqual(self.read(self.copy), before)
        (self.source / "share/data").unlink()
        self.assertEqual(self.read(self.copy), before)
        (self.copy / "bin/proven").unlink()
        (self.copy / "bin/proven").write_bytes(b"other")
        (self.copy / "bin/proven").chmod(0o555)
        with self.assertRaisesRegex(ValueError, "sealed SDK bytes"):
            self.read(self.copy)

    def test_independent_byte_check_after_same_length_change(self):
        member = self.source / "share/data"
        member.chmod(0o644)
        member.write_bytes(b"other" * 981)
        member.chmod(0o444)
        self.read(copy_to=self.copy)
        with self.assertRaisesRegex(ValueError, "sealed SDK bytes"):
            self.read(self.copy)

    def test_reject_omission_extra_hardlink_mode_and_special_file(self):
        member = self.source / "share/zero"
        extra = self.source / "unexpected"
        extra.touch()
        with self.assertRaises(ValueError):
            self.read()
        extra.unlink()
        outside = self.source.parent / "other"
        outside.hardlink_to(member)
        with self.assertRaises(ValueError):
            self.read()
        outside.unlink()
        member.chmod(0o644)
        with self.assertRaises(ValueError):
            self.read()
        member.unlink()
        with self.assertRaises(ValueError):
            self.read()
        os.mkfifo(member)
        with self.assertRaises(ValueError):
            self.read()

    def test_reject_pin_drift_and_cyclic_identity(self):
        with self.assertRaises(ValueError):
            sdk.inventory(self.source, self.plan, "0" * 64)
        self.plan.write_bytes(self.plan.read_bytes() + b"\n")
        with self.assertRaises(ValueError):
            self.read()
        self.lock["entries"]["bin/proven"] = {}
        with self.assertRaises(ValueError):
            sdk.expected(self.plan_doc, self.lock)
        with self.assertRaises(ValueError):
            sdk.decode(b'{"x":0,"x":1}')

    def test_escaped_dangling_and_cyclic_links(self):
        entries = self.lock["entries"]
        for target in (
            "../../source/share/data",
            "/share/data",
            "../share/missing",
            "link/../link",
        ):
            with self.assertRaises(ValueError):
                sdk.confined("bin/link", target, entries)
        link = self.source / "bin/link"
        link.unlink()
        link.symlink_to("chain")
        entries["bin/link"]["target"] = "chain"
        with self.assertRaises((RuntimeError, OSError)):
            sdk.inspect(self.source, sdk.expected(self.plan_doc, self.lock))


class Profile(unittest.TestCase):
    def test_applicable_superblock_and_descriptor(self):
        root = Path("/sdk")
        row = "50 1 0:33 / /sdk ro,nosuid,nodev,relatime unbindable - tmpfs tmpfs ro,size=1g"
        self.assertEqual(guard.mount_row(row, root, 50, sealed=True), row)
        for broken in (
            row.replace("tmpfs ro,", "tmpfs rw,"),
            row.replace("/sdk ro,", "/sdk rw,"),
            row.replace("unbindable", "shared:7"),
            row.replace("relatime", "noexec"),
            row.replace("nosuid", "suid"),
            row.replace("nodev", "dev"),
            row.replace(" / /sdk ", " /sub /sdk "),
            row.replace("tmpfs tmpfs", "overlay overlay"),
            row + "\n51 1 0:33 / /alias ro - tmpfs tmpfs ro",
            row + "\n51 1 0:77 / /sdk/bin ro - tmpfs tmpfs ro",
            row + "\n51 1 0:77 / /sdk ro - tmpfs tmpfs ro",
        ):
            with self.assertRaises(ValueError):
                guard.mount_row(broken, root, 50, sealed=True)
        with self.assertRaises(ValueError):
            guard.mount_row(row, root, 51, sealed=True)

    def test_capability_loss_is_mandatory(self):
        status = "Uid: 5 5 5 5\nGid: 6 6 6 6\nTracerPid: 0\nNoNewPrivs: 1\n"
        status += "".join(k + ": " + guard.ZERO + "\n" for k in guard.CAPS)
        self.assertEqual(guard.process(status, 5, 6)["uid"], 5)
        for key in (*guard.CAPS, "NoNewPrivs", "TracerPid", "Uid", "Gid"):
            with self.assertRaises(ValueError):
                guard.process(status.replace(key + ": ", key + ": 2"), 5, 6)

    def test_physical_swap_and_work_reserves(self):
        g = enter.GIB
        image = {"members": 110_000, "pageBytes": 9 * g}
        for ram, swap, work, result, fits in (
            (14, 0, 4, 1, True),
            (7, 8, 4, 1, True),
            (7, 5, 4, 1, False),
            (4, 12, 4, 1, False),
            (14, 8, 1, 1, False),
            (14, 8, 4, 0, False),
        ):
            limit = enter.budget(image, ram * g, swap * g, work * g, result * g, False)
            self.assertIs(limit["fits"], fits)
        self.assertFalse(enter.budget(image, 14 * g, 0, 3 * g, 3 * g, True)["fits"])

    def test_limit_by_parent_and_current_cgroup(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            child = root / "child"
            child.mkdir()
            for path, key, maximum, current in (
                (child, "memory", "max", "3"),
                (child, "memory.swap", "4", "1"),
                (root, "memory", "10", "2"),
                (root, "memory.swap", "8", "2"),
            ):
                (path / (key + ".max")).write_text(maximum)
                (path / (key + ".current")).write_text(current)
            data = {"MemAvailable": 16, "SwapFree": 8}
            self.assertEqual(enter.constrained(root, "child", data), (8, 3))

    def test_closed_launch_surface(self):
        pin = "f" * 64
        self.assertEqual(guard.command("domain", pin), ["/operator/tools/run.py", "domain", pin])
        self.assertEqual(
            guard.command("admission", pin, "engineering", pin, pin),
            ["/operator/tools/admission_guest.py", "engineering", pin, pin, pin],
        )
        for argv in (("all", pin), ("endpoint", "bad"), ("domain", pin, "--help"), ("sh", pin)):
            with self.assertRaises(ValueError):
                guard.command(*argv)


if __name__ == "__main__":
    unittest.main()
