"""Inert filesystem tests for loss.py. No checker or application execution.

Run under a non-root offline Linux bwrap guest with a clean environment.
These fixture records are never eligible as consumer evidence.
"""

import hashlib
import json
import os
import socket
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).absolute().parent))
import loss


def digest(value):
    return hashlib.sha256(value).hexdigest()


def save(path, data):
    if not isinstance(data, bytes):
        data = (json.dumps(data, separators=(",", ":")) + "\n").encode()
    with os.fdopen(
        os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o400), "wb"
    ) as file:
        file.write(data)
        file.flush()
        os.fsync(file.fileno())
    return digest(data)


def initialize(root):
    for sub in ("ids", "requests"):
        (root / sub).mkdir(0o700)
    save(root / "format.json", "proven.checker.v1")


def issue(
    root,
    request,
    stage="prove",
    *,
    reason=0,
    nonce=None,
    pin=None,
    signal=None,
    preexisting=False,
    missing=False,
):
    """Write a small serialized fixture with an explicit post-write window."""
    if nonce is None:
        nonce = request + 10000
    pair = {"nonce": nonce, "request": request}
    for key in pair.values():
        save(root / "ids" / str(key), pair)
    folder = root / "requests" / str(request)
    folder.mkdir(0o700)
    (folder / "work").mkdir(0o700)
    files = {}

    def item(name, data):
        files[name] = save(folder / name, data)

    item(
        "session.json",
        {
            "version": 1,
            "challenge": pair,
            "stage": stage,
            "checker": pin if pin is not None else loss.PIN,
            "operatorUnixMicros": time.time_ns() // 1000,
            "timeoutMicros": 30000000,
        },
    )
    item("invocation.json", {"test": "inert"})
    item("identities.json", {})
    phases = {
        "authorize": 1,
        "display": 2,
        "prove": 3,
        "strict": 4,
        "nativeRelease": 5,
        "publicRelease": 6,
    }
    header = f"1 {phases[stage]} {nonce} {request} ".encode()
    stdin = header + b"0 1 1\n"
    item("stdin", stdin)
    time.sleep(0.006)
    if preexisting:
        save(folder / "lost-stdout", b"earlier content\n")
    item("stdout", header + str(reason).encode() + b"\n")
    item("stderr", b"")
    item(
        "process.json",
        {
            "sent": len(stdin),
            "exit": 0,
            "signal": signal,
            "failure": None,
        },
    )
    time.sleep(0.006)
    failure = None
    if not (folder / "stdout").exists():
        failure = {
            "kind": {"cause": "storage"},
            "message": "missing checker trace file",
            "request": request,
        }
    if missing:
        files.pop("stdout")
    save(
        folder / "final.json",
        {
            "challenge": pair,
            "files": files,
            "failure": failure,
            "status": "refused" if failure else "consumed",
        },
    )
    return folder


@unittest.skipUnless(
    sys.platform == "linux"
    and os.getuid() != 0
    and [name for _, name in socket.if_nameindex()] == ["lo"],
    "isolate with bwrap --unshare-all --clearenv",
)
class LossTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.home = Path(temporary.name)
        self.root = self.home / "state"
        self.root.mkdir(0o700)
        self.marker = self.home / ".proven-negative-loss"
        save(self.marker, b"proven.checker-loss.test.v1\n")
        # A non-program with a test-only identity. Never executed.
        self.checker = self.home / "inert"
        payload = b"unit fixture, not executable\n"
        self.checker.write_bytes(payload)
        self.checker.chmod(0o500)
        self.digest = digest(payload)
        self.enterContext(mock.patch.dict(loss.PIN, {"elf": self.digest}))

    def target(self, stage="prove", ordinal=1):
        return loss.Loss(self.root, self.checker, self.digest, stage, ordinal)

    def test_six_stage_names_with_serial_history(self):
        for i, stage in enumerate(
            (
                "authorize",
                "display",
                "prove",
                "strict",
                "nativeRelease",
                "publicRelease",
            ),
            1,
        ):
            with self.subTest(stage=stage), self.target(stage) as observer:
                if i == 1:
                    initialize(self.root)
                folder = issue(self.root, i, stage)
                evidence = observer.finish()
                self.assertEqual(evidence["event"], "archive-result-loss")
                self.assertEqual(evidence["stage"], stage)
                self.assertEqual(evidence["previousCount"], i - 1)
                self.assertEqual(evidence["request"], str(i))
                self.assertEqual(evidence["checkerSha256"], self.digest)
                self.assertEqual(evidence["failure"]["kind"], {"cause": "storage"})
                retained = self.root / evidence["retained"]
                self.assertEqual(retained, folder / "lost-stdout")
                self.assertEqual(
                    retained.read_bytes(), f"1 {i} {i + 10000} {i} 0\n".encode()
                )
                self.assertEqual(
                    digest(retained.read_bytes()), evidence["stdoutSha256"]
                )
                self.assertFalse((folder / "stdout").exists())
                self.assertLessEqual(evidence["startNs"], evidence["lostNs"])
                self.assertLessEqual(evidence["lostNs"], evidence["stopNs"])

    def test_preexisting_request_and_correct_new_ordinal(self):
        initialize(self.root)
        old = issue(self.root, 15)
        with self.target("prove", 2) as observer:
            peer = issue(self.root, 17)
            other = issue(self.root, 29, "display")
            wanted = issue(self.root, 3)
            following = issue(self.root, 2)
            evidence = observer.finish()
        for path in (old, peer, other, following):
            self.assertTrue((path / "stdout").exists())
        self.assertEqual(evidence["previousCount"], 1)
        self.assertEqual(evidence["request"], wanted.name)

    def test_unused_or_unreached_target_is_a_failure(self):
        initialize(self.root)
        with (
            self.assertRaisesRegex(ValueError, "did not reach"),
            self.target("prove", 2),
        ):
            folder = issue(self.root, 5)
        self.assertTrue((folder / "stdout").exists())

    def test_late_observation_cannot_modify_consumed_request(self):
        initialize(self.root)
        observer = self.target()
        original = observer._lose

        def late(*args):
            time.sleep(0.03)
            original(*args)

        with (
            mock.patch.object(observer, "_lose", late),
            self.assertRaisesRegex(ValueError, "already finalized"),
            observer,
        ):
            folder = issue(self.root, 4)
        self.assertTrue((folder / "stdout").exists())

    def test_cannot_overwrite_old_retained_result(self):
        initialize(self.root)
        with self.assertRaises(FileExistsError), self.target():
            folder = issue(self.root, 4, preexisting=True)
        self.assertEqual((folder / "lost-stdout").read_bytes(), b"earlier content\n")
        self.assertTrue((folder / "stdout").exists())

    def test_bad_process_or_missing_record_is_not_lost_result_evidence(self):
        initialize(self.root)
        with (
            self.assertRaisesRegex(ValueError, "clean checker exchange"),
            self.target(),
        ):
            issue(self.root, 4, signal=9)
        with (
            self.assertRaisesRegex(ValueError, "missing checker trace refusal"),
            self.target(),
        ):
            issue(self.root, 5, missing=True)

    def test_wrong_session_and_ordinary_checker_refusal_remain_untouched(self):
        initialize(self.root)
        with self.assertRaisesRegex(ValueError, "wrong checker"), self.target():
            first = issue(self.root, 5, pin={**loss.PIN, "elf": "0" * 64})
        with self.assertRaisesRegex(ValueError, "genuine positive"), self.target():
            second = issue(self.root, 7, reason=1)
        for folder in (first, second):
            self.assertTrue((folder / "stdout").exists())

    def test_changed_previous_record_invalidates_observation(self):
        initialize(self.root)
        old = issue(self.root, 1)
        with (
            self.assertRaisesRegex(ValueError, "previous request changed"),
            self.target(),
        ):
            issue(self.root, 5)
            save(old / "extra.json", {})

    def test_incomplete_history_is_not_a_valid_start(self):
        initialize(self.root)
        (self.root / "requests/1").mkdir(0o700)
        with self.assertRaises(FileNotFoundError), self.target():
            self.fail("admitted unfinished history")

    def test_requires_offline_guest_and_private_opt_in(self):
        with (
            mock.patch.object(
                socket, "if_nameindex", return_value=[(1, "lo"), (2, "eth0")]
            ),
            self.assertRaisesRegex(ValueError, "offline"),
            self.target(),
        ):
            self.fail("admitted network")
        with (
            mock.patch.dict(os.environ, {"FAKE_API_KEY": "test fixture"}),
            self.assertRaisesRegex(ValueError, "environment"),
            self.target(),
        ):
            self.fail("admitted credentials")
        self.root.chmod(0o755)
        with self.assertRaisesRegex(ValueError, "private"), self.target():
            self.fail("admitted shared state")
        self.root.chmod(0o700)
        self.marker.rename(self.home / "disabled")
        with self.assertRaises(FileNotFoundError), self.target():
            self.fail("missing explicit agreement")

    def test_rejects_mismatched_executable_and_aliases(self):
        alias = self.home / "alias"
        alias.symlink_to(self.checker)
        with (
            self.assertRaisesRegex(ValueError, "pinned"),
            loss.Loss(self.root, alias, self.digest, "prove"),
        ):
            self.fail("executable alias")
        self.checker.chmod(0o700)
        self.checker.write_bytes(b"other")
        with self.assertRaisesRegex(ValueError, "wrong checker"), self.target():
            self.fail("executable substitution")

    def test_only_exact_stage_and_positive_ordinal(self):
        for values in (
            ("prove", 0),
            ("prove", True),
            ("../../outside", 1),
            ("report", 1),
        ):
            with self.assertRaises(ValueError):
                self.target(*values)


if __name__ == "__main__":
    unittest.main()
