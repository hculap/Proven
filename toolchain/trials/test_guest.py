"""Offline denial controls only. Never invoke a worker, issuer, SDK or application.

Run with python3 -IB toolchain/trials/test_guest.py -v on Linux with unprivileged
bubblewrap. The files named after SDK executables contain inert text. The
inactive, incomplete plan only exercises the mount boundary. No stored results.
"""

import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

HERE = Path(__file__).absolute().parent
sys.path.insert(0, str(HERE.parents[1]))
from toolchain.trials import execute
from toolchain.trials.channel import Refusal, canonical, decode, digest, identity
from toolchain.trials.files import fingerprint


def call(args):
    return {
        "id": "0" * 32,
        "cwd": "/work" if args[0] == "new" else "/work/demo",
        "request": {"argv": args},
    }


def setup(root, mode, *, replay=False):
    """Make isolated text fixtures. All files are non-executable."""
    config = {
        "project": "demo",
        "arm": "calibration",
        "task": "calibration",
        "start": "empty" if mode == "new" else "supplied",
        "profile": "operator" if mode in ("plain", "new") else mode,
        "sdk": {"sdkLockSha256": digest(b"uninstalled")},
    }
    active = mode not in ("plain", "new")
    supplied = {"api.toml": "inert\n"} if active else {}
    files = fingerprint(supplied)
    source = identity(files) if active else None
    operator = mode in ("operator", "t13", "base")
    projected = mode in ("t13", "base")
    if projected:
        config.update(profile="t13-replay" if replay else "t13", arm="T13", task="T13")

    def put(path, content=b"inert"):
        target = root / path.lstrip("/")
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(content)

    def directory(path):
        (root / path.lstrip("/")).mkdir(parents=True, exist_ok=True, mode=0o700)

    put("/operator/controls/config.json", canonical(config))
    put("/sdk/sdk.lock.json", b"uninstalled")
    for item in ("proven", "proven-prepare"):
        put("/sdk/bin/" + item)
    directory("/work/operator")
    for p in ("/work/guest/home", "/work/guest/cache"):
        directory(p)
    workspace = (
        ["/work/guest"] if mode == "new" else ["/work/guest/home", "/work/guest/cache"]
    )
    app = "/work/guest/demo"
    pin = None
    if operator:
        grant = "/work/operator/issued/" + source
        if projected:
            app = grant + "/project"
            put(grant + "/receipt.json", canonical({"readOnlyBase": mode == "base"}))
            directory(grant + "/scope")
            directory("/work/operator/review")
            directory("/work/operator/policy")
            grant += "/grant"
        else:
            directory("/operator/controls/scope")
            directory("/operator/controls/review")
        key = "operator/" + ("t13-" if projected else "") + "issuance.json"
        put(grant + "/bundle/" + key)
        directory(grant + "/private")
        workspace.append(grant + "/private")
        raw = canonical(
            {
                "schemaVersion": 0,
                "active": False,
                "application": app,
                "private": grant + "/private",
                "bundle": grant + "/bundle",
                "bundleFiles": {key: digest(b"inert")},
                "reviewed": files,
            }
        )
        pin = digest(raw)
        put(grant + "/authority.json", raw)
        put(grant + "/authority.sha256", (pin + "\n").encode())
        for part in ("command.json", "metrics.json", "stdout", "stderr"):
            put("/result/issue." + part)
    if active:
        put(app + "/api.toml", supplied["api.toml"].encode())
        if mode != "base":
            directory(app + "/out")
            workspace.append(app + "/out")
    packet = call({"new": ["new", "demo"], "plain": ["--help"]}.get(mode, ["describe"]))
    envelope = {"configSha256": identity(config), "call": packet, "files": supplied}
    put("/result/message.json", canonical(envelope))
    put(
        "/result/handoff.json",
        canonical(
            {
                "messageSha256": identity(envelope),
                "mode": mode,
                "source": source,
                "applicationSha256": source,
                "authoritySha256": pin,
            }
        ),
    )
    put("/result/mounts", execute.selection(mode, "demo", source))
    return workspace


class Controls(unittest.TestCase):
    def test_exact_client_arguments(self):
        class BeforeLaunch(Exception):
            pass

        config = {"project": "demo", "arm": "C", "commandSeconds": 90}
        stage = {
            "source": "a" * 64,
            "application": "/work/guest/demo",
            "authority": "/work/operator/issued/" + "a" * 64 + "/authority.json",
            "authoritySha256": "b" * 64,
        }
        requests = [
            {"argv": ["describe", "--json"]},
            {
                "mcp": '{"jsonrpc":"2.0","method":"initialize","id":9}',
                "handshake": {},
            },
        ]
        for request in requests:
            with (
                self.subTest(request=request),
                patch.object(execute, "launch", side_effect=BeforeLaunch) as attempt,
            ):
                envelope = {"call": {"request": request}}
                with self.assertRaises(BeforeLaunch):
                    execute.client(config, envelope, stage)
                attempt.assert_called_once_with(
                    "client",
                    [Path("/sdk/bin/proven"), *request.get("argv", ["mcp"])],
                    Path(stage["application"]),
                    dict(
                        execute.ENV,
                        PROVEN_AUTHORITY=stage["authority"],
                        PROVEN_AUTHORITY_SHA256=stage["authoritySha256"],
                    ),
                    90,
                    request=request if "mcp" in request else None,
                )

    def test_preparation_does_not_launch(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "sdk/share/templates/hello").mkdir(parents=True)
            (root / "guest").mkdir()
            (root / "sdk/share/templates/hello/api.toml").write_text(
                "only static input"
            )
            config = {
                "project": "demo",
                "task": "calibration",
                "arm": "C",
                "profile": "starter",
            }
            packet = call(["describe", "--json"])
            envelope = {"call": packet, "files": {"api.toml": "only static input"}}
            with (
                patch.multiple(execute, SDK=root / "sdk", DATA=root, OUT=root),
                patch.object(execute, "launch", side_effect=AssertionError),
            ):
                with self.assertRaises(Refusal):
                    execute.prepare(
                        config, dict(envelope, files={"api.toml": "wrong input"})
                    )
                self.assertFalse((root / "mounts").exists())
                self.assertIsNone(execute.prepare(config, envelope))
                self.assertTrue((root / "guest/demo/out").is_dir())
                pin = identity(fingerprint(envelope["files"]))
                self.assertEqual(
                    (root / "mounts").read_text(), f"starter\ndemo\n{pin}\n"
                )
                self.assertEqual(
                    execute.read(root / "handoff.json")["messageSha256"],
                    identity(envelope),
                )

    def test_shell_syntax(self):
        subprocess.run(["bash", "-n", HERE / "guest.sh"], check=True)

    def test_modes_are_insufficient(self):
        with tempfile.TemporaryDirectory() as tmp:
            probe = Path(tmp) / "input"
            probe.write_text("unchanged")
            probe.chmod(0o400)
            with self.assertRaises(Refusal):
                execute.denied(probe)
            self.assertEqual(probe.read_text(), "unchanged")


@unittest.skipUnless(
    shutil.which("bwrap") and os.geteuid(), "requires non-root bubblewrap"
)
class Kernel(unittest.TestCase):
    def inspect(self, mode, *, replay=False, missing=None, exposed=None, changed=None):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            writable = setup(root, mode, replay=replay)
            if changed:
                (root / changed).write_bytes(b"changed")
            argv = [
                "bwrap",
                "--unshare-all",
                "--new-session",
                "--die-with-parent",
                "--clearenv",
                "--ro-bind",
                "/usr",
                "/usr",
                "--symlink",
                "usr/lib",
                "/lib",
                "--symlink",
                "usr/bin",
                "/bin",
                "--dev",
                "/dev",
                "--proc",
                "/proc",
                "--tmpfs",
                "/tmp",
            ]
            if Path("/usr/lib64").is_dir():
                argv += ["--symlink", "usr/lib64", "/lib64"]
            trusted = root / "trusted/toolchain/trials"
            trusted.mkdir(parents=True)
            for name in ("execute", "files", "channel", "limits", "test_guest"):
                shutil.copyfile(HERE / (name + ".py"), trusted / (name + ".py"))
            for name in ("sdk", "work", "operator", "result", "trusted"):
                argv += ["--ro-bind", root / name, "/" + name]
            for path in writable + ([exposed] if exposed else []):
                if not missing or not path.endswith(missing):
                    argv += ["--bind", root / path.lstrip("/"), path]
            result = subprocess.run(
                [
                    *argv,
                    "/usr/bin/python3",
                    "-IBS",
                    "/trusted/toolchain/trials/test_guest.py",
                    "--probe",
                ],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                timeout=15,
                check=False,
            )
            self.assertEqual(result.returncode, 0, result.stderr.decode())
            return decode(result.stdout)

    def test_protected_and_writable(self):
        for mode, replay in [
            ("plain", False),
            ("new", False),
            ("starter", False),
            ("operator", False),
            ("base", False),
            ("t13", False),
            ("t13", True),
        ]:
            with self.subTest(mode=mode, replay=replay):
                result = self.inspect(mode, replay=replay)
                self.assertNotIn("refused", result)
                self.assertEqual(result["mode"], mode)
                self.assertGreater(result["uid"], 0)
                self.assertIn("/work/operator", result["denied"])
                self.assertIn("/sdk/bin/proven", result["denied"])
                self.assertTrue(set(result["denied"].values()) <= {"EROFS", "EACCES"})
                self.assertIn("EROFS", result["denied"].values())
                if result["application"]:
                    app = result["application"]
                    self.assertIn(app + "/api.toml", result["denied"])
                    self.assertEqual(app + "/out" in result["writable"], mode != "base")
                if result["authority"]:
                    self.assertIn(result["authority"], result["denied"])
                    self.assertIn(
                        str(Path(result["authority"]).parent / "private"),
                        result["writable"],
                    )

    def test_reject_drift(self):
        source = identity(fingerprint({"api.toml": "inert\n"}))
        root = "/work/operator/issued/" + source
        for expected, changes in (
            ("writable mount", {"missing": "/private"}),
            ("writable mount", {"missing": "/out"}),
            ("read-only mount", {"exposed": "/work/guest/demo/api.toml"}),
            ("read-only mount", {"exposed": root + "/authority.json"}),
            ("read-only mount", {"exposed": root + "/bundle/operator/issuance.json"}),
            ("read-only mount", {"exposed": "/operator/controls/review"}),
            ("mount handoff", {"changed": "result/mounts"}),
            ("approved source", {"changed": "work/guest/demo/api.toml"}),
            ("mounted authority", {"changed": root.lstrip("/") + "/authority.sha256"}),
        ):
            with self.subTest(changes=changes):
                self.assertIn(expected, self.inspect("operator", **changes)["refused"])


if __name__ == "__main__":
    if sys.argv[1:] == ["--probe"]:
        try:
            result = execute.isolation(
                execute.read(execute.FIXED / "config.json"),
                execute.read(execute.OUT / "message.json"),
            )
        except Refusal as error:
            result = {"refused": str(error)}
        sys.stdout.buffer.write(canonical(result))
    else:
        unittest.main()
