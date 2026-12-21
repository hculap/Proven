"""Inert negative cases only. No worker, SDK, app, CI API or approval is issued."""

import io
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).absolute().parent
if not __package__:
    sys.path.insert(0, str(HERE.parents[2]))
    __package__ = "toolchain.trials.extension"

from toolchain.trials.channel import digest, identity
from toolchain.trials.judge.records import decode, encode, sha, sub, tree, write

from . import collect, generation, guest, inputs, queue, records, session, variants


def marker(i):
    return digest(f"inert-fixture-{i}".encode())


def trial(i):
    return marker(i)[:32]


def run(i):
    return "p-" + trial(i)


def subject(i):
    return {
        "profile": "t13" if i == 0 else "t13-replay",
        "snapshot": marker("fixture"),
        "runId": run(i),
        "projectionSha256": marker("projection"),
        **{
            name + "Sha256": marker(name + str(i))
            for name in (
                "receipt",
                "authenticated",
                "report",
                "strictRecord",
                "elf",
                "authority",
            )
        },
    }


def registration():
    assignments = {trial(i): subject(i) for i in [0, 1]}
    return {
        "format": "proven.extension.approval.v1",
        "sdkSha256": marker("sdk"),
        "policySha256": marker("policy"),
        "reviewSha256": marker("review"),
        "original": {
            "trial": trial(0),
            **{
                k: subject(0)[k] for k in ("receiptSha256", "projectionSha256", "runId")
            },
        },
        "trials": assignments,
    }


def archive(folder, members):
    body = io.BytesIO()
    checks = b"".join((digest(v) + "  " + k + "\n").encode() for k, v in members)
    with tarfile.open(fileobj=body, mode="w") as tar:
        for name, value in [*members, ("checksums.txt", checks)]:
            row = tarfile.TarInfo(name)
            row.size = len(value)
            tar.addfile(row, io.BytesIO(value))
    path = folder / "inert.tar.zst"
    path.write_bytes(subprocess.check_output(["zstd", "-qc"], input=body.getvalue()))
    return path, {
        "manifest": digest(checks),
        "files": len(members),
        "archiveSha256": sha(path),
    }


class Isolated(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()

    def historical_files(self):
        # Metadata only. There is no extension source, approval or valid grant.
        op = inputs.overlay
        base = inputs.adapter.tree(inputs.REPO / inputs.BASE)
        paths = inputs.adapter.auth.REFERENCES | {op.HERE + "probes.json"}
        repo = {k: (inputs.REPO / k).read_bytes() for k in paths}
        app = op.policies(base, False)
        inspected, files = op.reviewed(repo, base, {}, app, {})
        self.assertEqual(sub(inspected, inputs.ACTIVE + "/"), app)
        prior = sub(inspected, inputs.PRIOR + "/")
        frozen = {k: digest(v) for k, v in prior.items()}
        inputs.verify_history(files, base, frozen)
        return base, files, frozen

    def test_exact_predecessors_and_archived_records(self):
        base, files, frozen = self.historical_files()
        for path in (
            inputs.BASE + "/api.toml",
            inputs.BASE + "/policy/bindings.json",
            inputs.PRIOR + "/policy/bindings.json",
            inputs.PRIOR + "/tests/caller.rt",
            "operator/t13-pr/checks/inventory-ci.json",
            "operator/t13-pr/checks/inventory.json",
            "operator/t13-pr/claims/inventory.json",
            "checks/inventory-t13.json",
        ):
            with self.subTest(path=path), self.assertRaises(ValueError):
                inputs.verify_history(files | {path: files[path] + b" "}, base, frozen)
        with self.assertRaises(ValueError):
            inputs.verify_history(files, base, {k: digest(v) for k, v in base.items()})

    def test_matching_unapproved_edits_are_rejected(self):
        base, files, frozen = self.historical_files()
        key = "policy/bindings.json"
        for edit in (
            {"tests": ["T06"]},
            {"tests": ["standalone_base"]},
            {"tests": ["standalone_schema", "standalone_schema"]},
            {"extra": True},
            {"assumptions": []},
        ):
            changed = files.copy()
            for root in (inputs.PRIOR, inputs.ACTIVE):
                path = root + "/" + key
                data = decode(files[path])
                data["operations"]["openapi"].update(edit)
                changed[path] = encode(data)
            # Matching forged pins and two equally changed copies cannot supplant B.
            pins = frozen | {key: digest(changed[inputs.PRIOR + "/" + key])}
            with self.subTest(edit=edit), self.assertRaisesRegex(ValueError, "binding"):
                inputs.verify_history(changed, base, pins)
        path = "claims/inventory-t13.json"
        for edit in (
            {"source": "other"},
            {"extra": False},
            {"tests": ["standalone_unit"]},
        ):
            data = decode(files[path])
            data["properties"][0].update(edit)
            with self.subTest(edit=edit), self.assertRaisesRegex(ValueError, "claim"):
                inputs.verify_history(files | {path: encode(data)}, base, frozen)

    def test_binding_receipt_covers_all_historical_operations(self):
        base, files, _ = self.historical_files()
        prior = sub(files, inputs.PRIOR + "/")
        for k in ("api.toml", "policy/bindings.json", "policy/catalogue.json"):
            path = self.root / inputs.PRIOR / k
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(prior[k])
        earlier = records.routes(
            self.root / inputs.PRIOR, records.ROUTES - {"can_reserve"}
        )
        rows = {"can_reserve": {"binding": {}}, **earlier}
        operations = [{"operationId": k} for k in rows]
        stage = {
            "inserted": "can_reserve",
            "operations": list(earlier),
            "declaration": marker(1),
            "bindings": marker(2),
        }
        (self.root / "source").mkdir()
        (self.root / "source/api.toml").write_bytes(b"inert")
        write(self.root / "ir.json", {"operations": operations})
        write(
            self.root / "instance.json",
            {
                "shared": ["U01", "U02", "U03", "U04"],
                "predecessors": [stage],
            },
        )
        generated = {
            "app/specs/G7Prior0Declaration.antt": marker(1),
            "app/specs/G7Prior0.antt": marker(2),
            "instance.json": sha(self.root / "instance.json"),
            "ir.json": sha(self.root / "ir.json"),
        }
        projection = {
            op["operationId"]: digest(encode([op, rows[op["operationId"]]["binding"]]))
            for op in operations
        }
        binding = {
            "declarationSha256": digest(b"inert"),
            "instanceSha256": generated["instance.json"],
            "routesSha256": records.H(list(rows.values())),
            "files": generated,
            "predecessors": [stage],
            "projections": projection,
        }

        def verify(change):
            records.history(self.root, self.root, rows, binding | change, generated)

        verify({})
        old = decode(base["policy/bindings.json"])["operations"]
        for op in operations[1:]:
            key = op["operationId"]
            original = digest(encode([op, old[key]]))
            with (
                self.subTest(key=key),
                self.assertRaisesRegex(ValueError, "binding digest"),
            ):
                verify({"projections": projection | {key: original}})
        with self.assertRaisesRegex(ValueError, "extension history"):
            verify({"predecessors": [stage | {"bindings": marker(3)}]})

    def test_receipt_mixing(self):
        # Shape checks do not establish worker provenance.
        inputs.validate_review(registration())
        for field in (
            "runId",
            "profile",
            "receiptSha256",
            "authenticatedSha256",
            "reportSha256",
            "strictRecordSha256",
        ):
            broken = registration()
            broken["trials"][trial(1)][field] = subject(0)[field]
            with self.subTest(field=field), self.assertRaises(ValueError):
                inputs.validate_review(broken)

    def test_foreign_reproduction(self):
        for field, value in (
            ("projectionSha256", marker("foreign")),
            ("snapshot", "../other"),
            ("runId", "wrong"),
            ("reviewer", True),
        ):
            broken = registration()
            broken["trials"][trial(1)][field] = value
            with self.subTest(field=field), self.assertRaises(ValueError):
                inputs.validate_review(broken)

    def test_archived_identity(self):
        auth = {
            "format": "proven.trial.archive.v1",
            "candidate": {"trial": trial(0), "state": "timeout"},
            "acquisition": {"worker": {"name": "different"}, "artifact": {}},
        }
        write(self.root / "authenticated.json", auth)
        with self.assertRaises(ValueError):
            queue.local(self.root, marker("replaced"))
        with self.assertRaises(ValueError):
            queue.local(self.root, identity(auth))

    def test_excessive_or_partial_history(self):
        deadline = 7200 * 10**9
        meta = {
            "run": 1,
            "control": "1" * 40,
            "job": 2,
            "archiveSha256": marker("archive"),
            "files": 9,
            "artifact": {
                "id": 3,
                "name": f"trial-{trial(0)}-1",
                "size_in_bytes": 6,
                "digest": "sha256:" + marker("zip"),
            },
            "manifest": marker("man"),
            "assignment": marker("assn"),
            "warmupSha256": None,
            "clientSha256": None,
        }
        summary = {
            "trial": trial(0),
            "state": "submitted",
            "clock": {"start": 1, "deadline": deadline + 1},
            "end": 5,
            "elapsedNs": 4,
            "calls": 36,
            "iterations": 30,
            "frames": 78,
            "source": marker("input"),
            "receipt": marker("receipt"),
            "observations": marker("observations"),
        }
        for key, bad in (
            ("iterations", 31),
            ("elapsedNs", deadline + 1),
            ("frames", 77),
            ("state", "interrupted"),
        ):
            with (
                self.subTest(key=key),
                self.assertRaisesRegex(ValueError, "session clock or count"),
            ):
                inputs.validate_acquisition(
                    trial(0), meta | {"candidate": summary | {key: bad}}
                )

    def test_unsafe_archive(self):
        with self.assertRaises(ValueError):
            inputs.locations(self.root, subject(0) | {"runId": "../other"})
        with self.assertRaises(ValueError):
            inputs.locations(self.root, subject(0) | {"snapshot": "../other"})
        for items in (
            [("state/../../outside", b"data")],
            [("evidence/x", b"a"), ("evidence/x", b"b")],
        ):
            path, meta = archive(self.root, items)
            with self.assertRaises(ValueError):
                inputs.unpack(
                    path, self.root / marker(items), marker("fixture"), run(0), meta
                )
        self.assertFalse((self.root / "outside").exists())

    def test_select_whole_one_run(self):
        prefix = f"state/operator/issued/{marker('fixture')}/"
        chosen = prefix + "project/out/" + run(0) + "/"
        other = prefix + "project/out/" + run(1) + "/"
        included = [
            "evidence/frames/one.json",
            prefix + "grant/authority.json",
            chosen + "a.txt",
            other + "commands/command.json",
            other + "check/link/dev/0/launch.log",
        ]
        omitted = [other + "build/link/do-not-retain", prefix + "grant/private/cache"]
        items = [(k, b"inert") for k in included + omitted]
        path, meta = archive(self.root, items)
        inputs.unpack(path, self.root / "selected", marker("fixture"), run(0), meta)
        self.assertEqual(
            set(tree(self.root / "selected")), {"checksums.txt", *included}
        )
        with self.assertRaises(ValueError):
            inputs.unpack(
                path,
                self.root / "altered",
                marker("fixture"),
                run(0),
                meta | {"manifest": marker(1)},
            )

    def test_no_partial_or_interchanged_command(self):
        rid = run(0)
        self.assertIsNone(session.operation(["check", "--only", "f"], rid))
        self.assertIsNone(session.operation(["prove"], rid))
        self.assertIsNone(session.operation(["openapi"], rid))
        self.assertIsNone(session.operation(["test", "--run-id", run(1)], rid))
        self.assertIsNone(session.operation(["report", "--run-id", rid], rid))
        self.assertEqual(
            session.operation(["--json", "report", "--run-id=" + rid, "--strict"], rid),
            "report",
        )
        self.assertEqual(
            session.operation(["--json", "openapi", "--check"], rid), "openapi"
        )

    def test_wrong_invocation(self):
        old = {"invocation": run(1), "operation": "report", "runId": run(0)}
        report = {"run": {"invocationId": run(2)}}
        with self.assertRaises(ValueError):
            records.action(
                "strict",
                {"accepted": [old]},
                report,
                self.root / run(0),
                {},
                marker("grant"),
            )
        current = old | {"invocation": run(2)}
        with self.assertRaises(ValueError):
            records.action(
                "strict",
                {"accepted": [current, current]},
                report,
                self.root / run(0),
                {},
                marker("grant"),
            )

    def test_developer_rejection(self):
        root = self.root / "check/link"
        root.mkdir(parents=True)
        for status, only in (("PASSED", "filtered"), ("OPEN", None)):
            file = root / "development.json"
            write(
                file,
                {"status": status, "only": only, "phase": "trial", "diagnostics": []},
            )
            with self.assertRaises(ValueError):
                session.development(self.root)
            file.unlink()

    def test_incomplete_or_reused_diagnostics(self):
        row = subject(0)
        for diag in (
            {},
            {"instrumentedSha256": marker("other")},
            {"instrumentedSha256": row["elfSha256"], "pressureSha256": marker("other")},
            {"instrumentedSha256": marker("other"), "pressureSha256": marker("other")},
        ):
            with self.assertRaises(ValueError):
                guest.request(trial(0), row, marker("sdk"), diag)

    def test_unrelated_variant_source(self):
        for i in range(2):
            folder = self.root / str(i)
            (folder / "app/src").mkdir(parents=True)
            (folder / "app/src/main.rt").write_text(f"inert {i}")
            (folder / "spec").write_text(f"unchanged {i}")
            write(
                folder / "instance.json",
                {"trace": bool(i), "typed": marker(i), "history": i},
            )
        for name in ("counts", "pressure", "other"):
            with self.assertRaises(ValueError):
                variants.changes(name, self.root / "0", self.root / "1")

    def test_quantity_only_in_throwaway_input(self):
        # Deliberately incomplete scalar-only fixtures. No project or endpoint.
        a, b, c = (self.root / k for k in "abc")
        raw = '[scalar]\nQuantity = { base = "u32", min = 1, max = 1000000 }\n'
        for root in (a, b, c):
            root.mkdir()
            (root / "api.toml").write_text(raw)
        self.assertEqual(generation.prior(a, b, c, self.root / "unused"), c)
        changed = raw.replace("1000000", "999983")
        (b / "api.toml").write_text(changed)
        fresh = generation.prior(a, b, c, self.root / "temporary")
        self.assertEqual((fresh / "api.toml").read_text(), changed)
        self.assertEqual((c / "api.toml").read_text(), raw)
        self.assertEqual((a / "api.toml").read_text(), raw)
        for drift in (
            changed.replace("999983", "11"),
            changed.replace("min = 1", "min = 2"),
        ):
            (b / "api.toml").write_text(drift)
            with self.assertRaises(ValueError):
                generation.prior(a, b, c, self.root / "unexpected")

    def test_no_same_job_reproduction(self):
        original = {"issuance": subject(0), "trial": trial(0)}
        replay = {"issuance": subject(1), "trial": trial(1)}
        first = {"worker": {"id": 17}, "trial": trial(0)}
        with self.assertRaises(ValueError):
            collect.pair((first, original), (first | {"trial": trial(1)}, replay))

    def test_mixed_decisions_are_not_comparable(self):
        def metadata(i):
            return (
                {"worker": {"id": i + 1}, "trial": trial(i)},
                {
                    "issuance": subject(i),
                    "trial": trial(i),
                    "original": registration()["original"],
                    "acquisition": {
                        "job": i + 7,
                        "control": marker(i),
                        "run": i + 21,
                        "clientSha256": None if i else marker("client"),
                    },
                    "source": {},
                    "diff": {},
                    "generated": {"ir.json": marker("IR")},
                    "claims": [],
                    "decisions": {"flag": True if i else 1},
                },
            )

        with self.assertRaisesRegex(ValueError, "changed deterministic"):
            collect.pair(metadata(0), metadata(1))

    def test_guest_requires_lockdown(self):
        with self.assertRaises((ValueError, OSError)):
            guest.context(trial(0))


if __name__ == "__main__":
    unittest.main()
