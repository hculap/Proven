"""Offline reader controls with synthetic package metadata and real reviewed data files."""

import ast
import re
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

HERE = Path(__file__).absolute().parent
sys.path.insert(0, str(HERE))

import audit
from admission_inputs import COMPILER, FLAGS, TARGET, bind, inspect, origin, retained
from probes import sha
from subjects import APP, encode, files, identity, read, write
from test_admission_review import INPUTS, REPO, stage


def put(root, key, data):
    path = root / key
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    return path


def hello(share, controls):
    edits = read(REPO / "toolchain/cli/hello-control.json")
    original, edited = share / "examples/hello", share / "examples/hello-edited"
    shutil.copytree(original, share / "templates/hello")
    shutil.copytree(original, edited)
    for k, item in edits["edit"].items():
        (edited / k).write_text(item["text"])
    for k in ("hello", "hello-edited"):
        for prefix, ext in (
            ("claims", "json"),
            ("references", "json"),
            ("clauses", "txt"),
        ):
            key = f"{prefix}/{k}.{ext}"
            put(share, key, (INPUTS / key).read_bytes())
    views = {}
    for view in ("baseline", "edited", "broken", "repair"):
        folder = controls / "endpoint" / view
        rule = "hello" if view == "edited" else "hello-edited"
        shutil.copytree(share / "examples" / rule, folder)
        if view == "broken":
            for k, item in edits["broken"].items():
                (folder / k).write_text(item["text"])
        views[view] = {
            "files": files(folder),
            "rules": f"reviews/{rule}.json",
            "authoritySha256": None,
        }
    return {"project": "hello", "publication": "hello", "snapshots": views}


def payload(area, mode):
    """Assemble data only. CLI and compiler entries are inert text placeholders."""
    stage(area)
    controls, sdk = area / "controls", area / "sdk"
    sdk.mkdir()
    share = sdk / "share"
    (area / "docs").rename(share)
    plan = read(controls / "plan.json")
    plan["projects"]["endpoint"] = hello(share, controls)
    for k in ("bin/proven", COMPILER, "lib/upstream-cache/fixture"):
        put(sdk, k, b"inert record " + k.encode())
    entries = {}
    for path in sdk.rglob("*"):
        k = path.relative_to(sdk).as_posix()
        if path.is_dir():
            path.chmod(0o755)
            entries[k] = {"kind": "directory"}
        else:
            executable = k in ("bin/proven", COMPILER)
            path.chmod(0o555 if executable else 0o444)
            entries[k] = {"kind": "file", "sha256": sha(path), "executable": executable}
    cli = entries.pop("bin/proven")["sha256"]
    source = {
        "repository": "hculap/Proven",
        "run": 71,
        "attempt": 1,
        "revision": plan["revision"],
        "ref": "refs/heads/test",
    }
    metadata = {
        "version": "0.0.1",
        "sourceRevision": source["revision"],
        "rattleRevision": "1" * 40,
        "compilerSha256": sha(sdk / COMPILER),
    }
    lock = sdk / "sdk.lock.json"
    write(lock, {"format": 1, "target": TARGET, "entries": entries, "origin": metadata})
    lock.chmod(0o444)
    plan.update(
        cliSha256=cli,
        sdkLockSha256=sha(lock),
        oracleSha256=identity(audit.scripts()),
        session="gh-72-1",
    )
    pin = sha(put(controls, "plan.json", encode(plan) + b"\n"))
    stem = "proven-0.0.1+build.71-" + TARGET
    extra = {"format": "proven.preflight.v1"}
    if mode == "installed":
        stem = "proven-0.0.1-r1-" + TARGET
        source.update(
            ref="refs/tags/sdk-v0.0.1-r1",
            workflow="hculap/Proven/.github/workflows/release.yml",
        )
        extra = {"format": "proven.release.v1", "sequence": 1}
    manifest = area / "manifest.json"
    write(
        manifest,
        {
            **extra,
            "origin": metadata,
            "source": source,
            "package": stem,
            "sdkLockSha256": sha(lock),
            "cliSha256": cli,
            "starter": "share/templates/hello",
            "runtime": "share/runtime",
            "compatibility": {
                "proven": "0.0.1",
                "anttRevision": "1" * 40,
                "rattleRevision": "1" * 40,
                "target": TARGET,
                "sdkFormat": 1,
            },
            "archive": {
                "file": stem + ".tar.zst",
                "members": len(entries) + 2,
                "sha256": "9" * 64,
            },
            "sbom": {"file": stem + ".sbom.json", "sha256": "8" * 64},
        },
    )
    return {
        "mode": mode,
        "controls": controls,
        "plan_pin": pin,
        "manifest": manifest,
        "manifest_pin": sha(manifest),
        "lock": lock,
        "lock_pin": sha(lock),
        "modules": audit.scripts(),
        "documents": share,
        "sdk": sdk,
    }


class Controls(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.block = patch(
            "subprocess.Popen", side_effect=AssertionError("unexpected child")
        )
        self.block.start()
        self.addCleanup(self.block.stop)

    def test_guest_underlying_isolation(self):
        text = (HERE / "guest.sh").read_text()
        original = (audit.TESTS / "iteration/guest.sh").read_text()
        for section in (text, original):
            self.assertIn(
                "--mount --pid --fork --kill-child --mount-proc --net --propagation private",
                section,
            )
            self.assertIn("--no-new-privs", section)

        def isolation(raw):
            return raw[
                raw.index("umask 022") : raw.index('mkdir -p "$root/operator/tools"')
            ]

        self.assertEqual(isolation(text), isolation(original))
        modules = re.findall(
            r'for module in (.+?); do\n    install -m444 "\$tests/([a-z/]*)\$module.py"',
            text,
        )
        self.assertEqual(len(modules), 3)
        paths = [
            audit.TESTS / folder / (name + ".py")
            for names, folder in modules
            for name in names.split()
        ]
        self.assertIn(
            'install -m444 "$here/guest.sh" "$here/admission_inputs.py" "$root/operator/tools/"',
            text,
        )
        paths.extend([HERE / "guest.sh", HERE / "admission_inputs.py"])
        self.assertEqual({f.name: sha(f) for f in paths}, audit.scripts())
        self.assertEqual(len(paths), len(audit.scripts()))
        for path in (
            HERE / "admission_inputs.py",
            HERE / "audit.py",
            audit.TESTS / "admission_guest.py",
        ):
            ast.parse(path.read_bytes())

    def test_both_manifests_and_controls(self):
        for mode, other in (("engineering", "installed"), ("installed", "engineering")):
            args = payload(self.root / mode, mode)
            fixture, before = bind(**args)
            self.assertEqual(before["session"], "gh-72-1")
            self.assertEqual(before["oracleSha256"], fixture.oracle)
            self.assertEqual(before["controls"], files(args["controls"]))
            self.assertIn("reviews/hello-edited.json", before["documents"])
            self.assertIn("reviews/iteration-repair.json", before["documents"])
            _, after = bind(**args)
            self.assertEqual(before, after)
            with self.assertRaises(ValueError):
                bind(**(args | {"mode": other}))

    def test_all_pins_mandatory(self):
        args = payload(self.root, "engineering")
        for key in ("manifest_pin", "lock_pin", "plan_pin", "modules"):
            bad = {} if key == "modules" else "f" * 64
            with self.subTest(key=key), self.assertRaises(ValueError):
                bind(**(args | {key: bad}))

    def test_control_and_grant_tamper(self):
        args = payload(self.root, "engineering")
        for project in ("endpoint", "domain"):
            path = args["controls"] / project / "broken/proofs/Lib.antt"
            data = path.read_bytes()
            path.write_bytes(data + b"\n")
            with self.assertRaises(ValueError):
                bind(**args)
            path.write_bytes(data)
        path = args["controls"] / "plan.json"
        plan = read(path)
        plan["projects"]["domain"]["snapshots"]["broken"]["authoritySha256"] = "7" * 64
        path.write_bytes(encode(plan) + b"\n")
        with self.assertRaises(ValueError):
            bind(**(args | {"plan_pin": sha(path)}))

    def test_inventory_and_link_scope(self):
        args = payload(self.root, "engineering")
        entries = origin(
            "engineering", read(args["manifest"]), read(args["lock"]), args["lock_pin"]
        )
        sdk = args["sdk"]
        path = sdk / "bin/proven"
        path.chmod(0o755)
        with self.assertRaises(ValueError):
            inspect(sdk, entries)
        path.chmod(0o555)
        path = sdk / "pointer"
        path.symlink_to("bin/proven")
        entries["pointer"] = {"kind": "link", "target": "bin/proven"}
        inspect(sdk, entries)
        path.unlink()
        path.symlink_to("../manifest.json")
        entries["pointer"]["target"] = "../manifest.json"
        with self.assertRaises(ValueError):
            inspect(sdk, entries)
        path.unlink()
        del entries["pointer"]
        (sdk / "bin/proven").unlink()
        put(sdk, "bin/proven", b"different").chmod(0o555)
        with self.assertRaises(ValueError):
            inspect(sdk, entries)

    def test_retention_rejects_unclosed_private_requests(self):
        fixture = SimpleNamespace(lock="a" * 64)
        guest = self.root / "guest"
        private = guest / "cache/proven" / identity([str(APP), fixture.lock])
        for path in ("my-api", "previous", "admission-controls"):
            put(guest, path + "/item", b"fixture")
        for path in ("records", "latest"):
            put(private, path + "/item", b"fixture")
        request = private / "checker/requests/123"
        data = put(request, "stdin", b"synthetic")
        record = {
            "status": "consumed",
            "challenge": {"request": 123},
            "failure": None,
            "files": {"stdin": sha(data)},
        }
        write(request / "final.json", record)
        original = retained(self.root, fixture)
        put(guest, "my-api/item", b"changed")
        self.assertNotEqual(original, retained(self.root, fixture))
        put(request, "final.json", encode(record | {"status": "open"}))
        with self.assertRaises(ValueError):
            retained(self.root, fixture)
        put(request, "final.json", encode(record))
        put(self.root, "controller/authority", b"unapproved")
        with self.assertRaises(ValueError):
            retained(self.root, fixture)

    def test_session_needs_unchanged_inputs_and_captured_status(self):
        raw = self.root
        docs = {"claim": sha(put(raw, "documents/claim", b"synthetic"))}
        observed = {
            "session": "gh-75-1",
            "planSha256": "a" * 64,
            "manifestSha256": "b" * 64,
            "sdkLockSha256": "c" * 64,
            "mode": "engineering",
            "documents": docs,
        }
        for name in ("before", "after"):
            write(raw / (name + ".json"), observed)
        session = {
            **observed,
            "format": "proven.admission.observation.v1",
            "releaseCredit": False,
            "initial": {"controller": {}, "guest": {}},
            "status": "CAPTURED",
            "startedNs": 1,
            "finishedNs": 2,
            "startedUtcNs": 3,
            "finishedUtcNs": 4,
            "beforeSha256": sha(raw / "before.json"),
            "afterSha256": sha(raw / "after.json"),
            "eventsSha256": sha(put(raw, "events.jsonl", b"synthetic\n")),
            "host": {
                "machine": ["Linux", "", "", "", "x86_64"],
                "clock": "CLOCK_MONOTONIC",
                "networkNamespace": "net:[1]",
                "interfaces": [[1, "lo"]],
                "tracerPid": 0,
                "flags": " ".join(FLAGS),
            },
        }
        audit.context(raw, session, observed)
        for change in (
            {"status": "FAILED"},
            {"releaseCredit": True},
            {"session": "gh-74-1"},
            {"host": session["host"] | {"interfaces": [[1, "lo"], [2, "eth0"]]}},
        ):
            with self.assertRaises(ValueError):
                audit.context(raw, session | change, observed)
        put(raw, "after.json", b"changed")
        with self.assertRaises(ValueError):
            audit.context(raw, session, observed)


if __name__ == "__main__":
    unittest.main()
