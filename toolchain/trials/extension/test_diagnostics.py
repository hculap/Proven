"""Synthetic, inert evidence exercises. These fixtures do not establish an SDK verdict."""

import sys
import tempfile
import unittest
from pathlib import Path

if not __package__:
    sys.path.insert(0, str(Path(__file__).absolute().parents[3]))

from toolchain.trials.extension import diagnostics as d
from toolchain.trials.judge.records import encode, read, sha


def run(n):
    return f"p-{n:032x}"


def save(path, doc):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(encode(doc) + b"\n")


class DiagnosticTests(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.slot = Path(scratch.name)
        remote = "/work/operator/issued/" + d.pin("issued")
        self.grant = {
            "application": remote + "/project",
            "private": remote + "/grant/private",
            "bundleFiles": {"runtime/a.rt": d.pin("runtime")},
            "revision": "1" * 40,
            "cliSha256": d.pin("cli"),
        }
        self.sdk = {
            "cliSha256": d.pin("cli"),
            "sdkLockSha256": d.pin("sdk"),
            "compilerSha256": d.pin("compiler"),
        }
        self.inputs = {
            "generated/app/" + f: d.pin(f)
            for f in (
                "BUILD.bazel",
                "src/main.rt",
                "src/witnesses.rt",
                "proofs/Example.antt",
            )
        }
        self.strict = self.slot / "project/out" / run(0)
        save(self.strict / "inputs.json", {"files": self.inputs})
        save(self.strict / "build/request.json", {"cache": d.pin("upstream")})
        self.source = d.pin("snapshot")
        self.history = d.History(
            self.grant, self.sdk, self.source, self.inputs, d.pin("upstream"), {}, {}
        )

    def sample(self, n, origins=(None, None), only=None):
        h = self.history
        rid = run(n)
        root = self.strict.parent / rid
        private = self.grant["private"]
        worker = private + "/" + run(100 + n)
        common = {"runId": rid, "source": h.workspace}
        save(
            root / "check/request.json",
            {
                **common,
                "revision": self.grant["revision"],
                "name": "inventory",
                "project": "inventory",
                "profile": "extension",
                "compiler": self.sdk["compilerSha256"],
                "cache": h.cache,
                "source": h.workspace,
                "before": d.pin(self.inputs),
                "generated": d.pin(h.generated),
                "root": worker + "/module",
                "link": self.grant["application"] + f"/out/{rid}/check/link",
            },
        )
        save(root / "check/after.json", {**common, "inputs": d.pin(self.inputs)})
        state = {
            "runId": rid,
            "project": "inventory",
            "profile": "extension",
            "revision": self.grant["revision"],
            "proof": None,
            "verifiedTests": False,
            "verifiedMutations": False,
            "sourceId": self.source,
            "diagnostics": [],
            "inputs": self.inputs,
            "after": self.inputs,
            "generated": h.generated,
        }
        warm = origins[0] is not None
        summary = {
            "only": only,
            "status": "PASSED",
            "phase": "trial",
            "diagnostics": [],
            "recovered": 0,
        }
        units = []
        for i, origin in enumerate(origins):
            name = (
                "inventory.tests.dev"
                if only and only.startswith("witnesses-")
                else d.TARGETS[i]
            )
            rel = f"dev/{i}/"
            folder = root / "check/link" / rel
            folder.mkdir(parents=True)
            goal = f", given --only {only}" if only else ""
            (folder / "stdout").write_text(
                f"inventory passes its trial{goal}. Only a build checks the rest, and gives a verdict.\n"
            )
            (folder / "launch.exit").write_text("0\n")
            (folder / "launch.log").write_bytes(b"")
            uid = f"01020304-1234-4567-abcd-{2 * n + i:012x}"
            attempt = {
                "only": only,
                "invocationId": uid,
                "reported": 0,
                "emitted": 0,
                "timeout": False,
                "exitCode": 0,
                "diagnostics": [],
                "truncated": False,
                "logRef": rel + "launch.log",
                "stdoutRef": rel + "stdout",
            }
            summary[("attempts", "validationAttempts")[i]] = [attempt]
            save(folder / "attempt.json", attempt)
            save(
                folder / "launch.metrics.json",
                {
                    "exitCode": 0,
                    "timeout": False,
                    "elapsedSeconds": 0.1,
                    "logSha256": sha(folder / "launch.log"),
                    "stdoutSha256": sha(folder / "stdout"),
                },
            )
            if warm:
                unit = f"{private}/development/{h.key}/data/{name}"
                cmd = {
                    "executable": "/bin/bash",
                    "argv": ["/bin/bash", unit + "/" + name]
                    + (["--only", only] if only else []),
                    "cwd": f"{unit}/{name}.runfiles/_main",
                    "timeoutSeconds": 5400,
                    "stdinSha256": None,
                    "environment": {
                        "HOME": worker + "/home",
                        "PATH": "/usr/bin:/bin",
                        "LANG": "C.UTF-8",
                        "LC_ALL": "C.UTF-8",
                        "TZ": "UTC",
                        "RATTLE_DEV_STATE": unit + "/state",
                        "ANTT_CACHE_DEBUG": "1",
                    },
                }
                save(folder / "antt.json", [])
            else:
                cmd = {
                    "executable": "/sdk/bin/bazel",
                    "argv": ["bazel", "run", "--invocation_id=" + uid, "//app:" + name],
                }
                if only:
                    cmd["argv"].extend(["--", "--only", only])
                (folder / "events.jsonl").write_text("{}\n")
                (folder / "spawns.json").write_bytes(b"")
            save(folder / "launch.command.json", cmd)
            runfiles = {"_main/" + k: v for k, v in h.generated.items()}
            runfiles.update(
                {"_main/app/" + name: d.pin(name), "rattle+/rattle": d.pin("compiler")}
            )
            cache = {"Example.oantt": d.pin("same bytes")}
            units.append(
                {
                    "target": "//app:" + name,
                    "originRunId": origin,
                    "launcherSha256": d.pin(name),
                    "inputs": h.generated,
                    "runfiles": runfiles,
                    "before": cache if warm else {},
                    "after": cache,
                    "commands": ["check/link/" + rel + "launch.command.json"],
                }
            )
        save(root / "check/link/development.json", summary)
        receipt = {
            "units": units,
            "mode": "WARM" if warm else "COLD",
            "missReason": None if warm else "EMPTY",
            "format": d.FORMAT,
            "sourceSha256": self.source,
            "sdkSha256": d.pin("sdk"),
            "compilerSha256": d.pin("compiler"),
            "cliSha256": d.pin("cli"),
            "runId": rid,
            "cacheKey": h.key,
            "originRunId": origins[0],
            "complete": False,
            "strict": False,
        }
        self.bind(root, receipt)
        reply = {
            "result": "CHECKED",
            "freshness": "CURRENT",
            "proof": None,
            "elf": None,
            "decision": None,
            "sha256": None,
            "complete": False,
            "data": {"development": summary},
        }
        return root, state, {"elapsedMs": 300}, only, reply

    def bind(self, root, receipt):
        path = root / "check/incremental.json"
        save(path, receipt)
        self.history.indexed[root.name + "/check/incremental.json"] = sha(path)

    def seal(self):
        h = self.history
        files = {}
        origins = {}
        for name, (rid, unit) in h.last.items():
            origins[name] = rid
            files[name + "/" + name] = unit["launcherSha256"]
            for prefix, rows in (
                (name + ".runfiles/", unit["runfiles"]),
                ("state/theorem.cache/", unit["after"]),
            ):
                files.update({name + "/" + prefix + k: v for k, v in rows.items()})
        path = self.slot / "grant/private/development" / h.key / "seal.json"
        save(path, {"key": h.key, "files": files, "origins": origins})
        h.private[h.key + "/seal.json"] = sha(path)
        h.private.update({h.key + "/data/" + k: v for k, v in files.items()})

    def test_legacy_and_indexed_records(self):
        def open_history(index):
            return d.history(self.grant, self.sdk, self.source, self.strict, index)

        self.assertIsNone(open_history({}))
        sample = self.sample(1)
        prefix = "state/operator/issued/" + d.pin("issued") + "/project/out/"
        history = open_history({prefix + k: v for k, v in self.history.indexed.items()})
        _, trial = history.observe(*sample)
        self.assertEqual(trial["mode"], "COLD")

    def test_two_units_and_filtered_origin(self):
        h = self.history
        self.assertEqual(d.filtered(["check", "--only", "f", "--json"]), "f")
        self.assertIsNone(d.filtered(["check", "--json"]))
        h.observe(*self.sample(1))
        h.observe(*self.sample(2, (run(1),), "f"))
        files, trial = h.observe(*self.sample(3, (run(2), run(1))))
        self.assertEqual(
            trial["origins"],
            {"//app:inventory.dev": run(2), "//app:inventory.tests.dev": run(1)},
        )
        self.assertIn("dev/1/antt.json", files)
        self.assertNotIn("dev/0/events.jsonl", files)
        self.seal()
        h.finish(self.slot)
        h.private[h.key + "/data/inventory.dev/inventory.dev"] = d.pin("other")
        with self.assertRaises(ValueError):
            h.finish(self.slot)

    def test_absent_origin(self):
        with self.assertRaisesRegex(ValueError, "origin"):
            self.history.observe(*self.sample(1, (run(5), run(5))))

    def test_witness_only_origin(self):
        h = self.history
        h.observe(*self.sample(1))
        h.observe(*self.sample(2, (run(1),), "witnesses-prefix"))
        _, trial = h.observe(*self.sample(3, (run(1), run(2))))
        self.assertEqual(
            trial["origins"],
            {"//app:inventory.dev": run(1), "//app:inventory.tests.dev": run(2)},
        )

    def test_rehash_index_never_authorizes_a_missing_seal(self):
        h = self.history
        h.observe(*self.sample(1))
        self.seal()
        h.private[h.key + "/immutable.json"] = d.pin("ignored")
        h.finish(self.slot)
        path = self.slot / "grant/private/development" / h.key
        (path / "seal.json").rename(path / "immutable.json")
        with self.assertRaises(FileNotFoundError):
            h.finish(self.slot)

    def test_partial_cold_needs_both_targets_on_first_full_check(self):
        h = self.history
        h.observe(*self.sample(1, (None,), "f"))
        with self.assertRaisesRegex(ValueError, "origin"):
            h.observe(*self.sample(2, (run(1), run(1))))
        full = self.sample(3)
        doc = read(full[0] / "check/incremental.json")
        self.bind(full[0], doc | {"missReason": "MISSING_UNIT"})
        pins, trial = h.observe(*full)
        self.assertIn("dev/1/events.jsonl", pins)
        self.assertEqual(trial["mode"], "COLD")
        h.observe(*self.sample(4, (run(3), run(3))))

    def test_absent_direct_request_or_forged_cache_key(self):
        h = self.history
        h.observe(*self.sample(1))
        sample = self.sample(2, (run(1), run(1)))
        receipt = read(sample[0] / "check/incremental.json")
        self.bind(sample[0], receipt | {"cacheKey": d.pin("other")})
        with self.assertRaisesRegex(ValueError, "unrelated"):
            h.observe(*sample)
        self.bind(sample[0], receipt)
        (sample[0] / "check/request.json").unlink()
        with self.assertRaises(FileNotFoundError):
            h.observe(*sample)

    def test_older_identical_cache_is_not_latest(self):
        h = self.history
        h.observe(*self.sample(1))
        h.observe(*self.sample(2, (run(1), run(1))))
        with self.assertRaisesRegex(ValueError, "origin"):
            h.observe(*self.sample(3, (run(2), run(1))))

    def test_wrong_unit_and_stale_inputs(self):
        h = self.history
        h.observe(*self.sample(1))
        for i, patch in enumerate(
            (
                {"target": "//app:hello.tests.dev"},
                {"target": "//app:inventory.dev"},
                {"originRunId": None},
                {"inputs": {}},
                {"before": {"Example.oantt": d.pin("other")}},
                {"commands": ["check/link/dev/0/launch.command.json"]},
            ),
            2,
        ):
            with self.subTest(patch=patch):
                sample = self.sample(i, (run(1), run(1)))
                doc = read(sample[0] / "check/incremental.json")
                doc["units"][1].update(patch)
                self.bind(sample[0], doc)
                with self.assertRaises(ValueError):
                    h.observe(*sample)
                self.assertEqual(h.runs, {run(1)})
                self.assertEqual({rid for rid, _ in h.last.values()}, {run(1)})

    def test_unrelated_native_launch_or_reused_invocation(self):
        h = self.history
        first = self.sample(1)
        h.observe(*first)
        sample = self.sample(2, (run(1), run(1)))
        path = sample[0] / "check/link/dev/0/launch.command.json"
        cmd = read(path)
        cmd["argv"][1] = cmd["argv"][1].replace("inventory.dev", "hello.dev")
        save(path, cmd)
        with self.assertRaisesRegex(ValueError, "mixed"):
            h.observe(*sample)
        sample = self.sample(3, (run(1), run(1)))
        summary = sample[-1]["data"]["development"]
        summary["attempts"][0]["invocationId"] = first[-1]["data"]["development"][
            "attempts"
        ][0]["invocationId"]
        save(sample[0] / "check/link/dev/0/attempt.json", summary["attempts"][0])
        save(sample[0] / "check/link/development.json", summary)
        with self.assertRaisesRegex(ValueError, "reused"):
            h.observe(*sample)

    def test_mixed_launch(self):
        h = self.history
        h.observe(*self.sample(1))
        sample = self.sample(2, (run(1), run(1)))
        (sample[0] / "check/link/dev/1/events.jsonl").write_text("{}\n")
        with self.assertRaisesRegex(ValueError, "mixed"):
            h.observe(*sample)

    def test_no_stale_or_verdict_credit(self):
        h = self.history
        h.observe(*self.sample(1))
        sample = self.sample(2, (run(1), run(1)))
        sample[-1]["freshness"] = "STALE"
        with self.assertRaisesRegex(ValueError, "public"):
            h.observe(*sample)
        sample = self.sample(3, (run(1), run(1)))
        sample[1]["verifiedTests"] = True
        with self.assertRaisesRegex(ValueError, "verdict"):
            h.observe(*sample)

    def test_nested_response_and_missing_action(self):
        h = self.history
        h.observe(*self.sample(1))
        sample = self.sample(2, (run(1), run(1)))
        sample[-1]["data"]["development"]["validationAttempts"] = []
        with self.assertRaisesRegex(ValueError, "public"):
            h.observe(*sample)
        sample = self.sample(3, (run(1), run(1)))
        (sample[0] / "check/link/dev/1/launch.command.json").unlink()
        with self.assertRaises(FileNotFoundError):
            h.observe(*sample)


if __name__ == "__main__":
    unittest.main()
