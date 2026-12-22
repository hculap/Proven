"""Only inert restoration controls. No guest launch, compilation, cache grant or approval."""

import copy
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

HERE = Path(__file__).absolute().parent
REPO = HERE.parents[2]
sys.path[:0] = [str(REPO), str(HERE), str(HERE.parent), str(HERE.parent / "appliance"),
                str(REPO / "tests/sdk/developer"), str(REPO / "tests/sdk"),
                str(REPO / "toolchain/install-checks")]

import restore_run
from common import digest, read
from toolchain.iteration.loopback import commission_audit as audit
from toolchain.iteration.loopback import commission_profile as policy
from toolchain.iteration.loopback import restore_ledger as ledger
from toolchain.iteration.loopback import restore_profile as profile
from toolchain.iteration.loopback import restore_review as review


def pin(value):
    return digest(value.encode())


def encode(value):
    return policy.encode(value) + b"\n"


def files():
    ac = {f"ac/00/{k:064x}": pin(f"item-{k}") for k in range(56)}
    ac[f"cas/{policy.CLIENT[:2]}/{policy.CLIENT}"] = policy.CLIENT
    return ac


def fixture(members, *, worker=None, cold=None):
    """Deliberately synthetic documents for independently checking each comparison."""
    worker = worker or pin("test-worker")
    archive = pin("cold-tar")
    manifest = encode({"archiveSha256": archive, "files": members})
    authorization = {
        "format": "proven.worker-restore-authorization.v1", "releaseCredit": False, "signed": False,
        "mode": "restore-only", "repository": "hculap/Proven", "run": 1, "attempt": 1,
        "workflow": ".github/workflows/worker-commission.yml", "revision": "0" * 40,
        "commission": {"id": 2, "name": "worker-commission-1", "zipSha256": pin("test-zip"),
                       "tarSha256": pin("test-tar")},
        "cold": {"id": 3, "name": "worker-cold-1", "zipSha256": pin("alternate"), "tarSha256": archive},
        **{k: pin(k) for k in profile.WITNESSES},
    }
    authorization.update(workerSha256=worker, cacheManifestSha256=digest(manifest))
    if cold is not None:
        authorization["projectionSha256"] = digest(encode(cold))
    approval = digest(encode(authorization))
    doc = {"format": "proven.worker-restore-input.v1", "releaseCredit": False, "signed": False,
           "mode": "restore-only", "restored": False, "authorization": authorization,
           "authorizationSha256": approval, "workerSha256": worker,
           "workerCacheSha256": digest(manifest), "archiveSha256": archive,
           "projectionSha256": authorization["projectionSha256"], "files": len(members),
           "upstreamProjectionSha256": pin("steps"), "librarySha256": pin("library")}
    if cold is not None:
        for name in ("upstreamProjectionSha256", "librarySha256"):
            doc[name] = cold[name]
    return doc, manifest, worker, approval


def entries(members, doc, manifest):
    result = {"lib/worker-cache": {"kind": "directory"}}
    for path in profile.paths(members):
        result["lib/worker-cache/" + path] = {"kind": "directory"}
    for path, digest_value in [
        ("share/locks/worker-cache.json", digest(manifest)),
        ("share/locks/worker-restore.json", digest(encode(doc))),
        *(("lib/worker-cache/" + k, v) for k, v in members.items()),
    ]:
        result[path] = {"kind": "file", "executable": False, "sha256": digest_value}
    return result


class Restoration(unittest.TestCase):
    def test_external_approval(self):
        members = files()
        doc, manifest, worker, approval = fixture(members)
        self.assertEqual(profile.source(encode(doc), manifest, worker, approval, "gh-2-1"), (doc, members))
        for raw, cache, component, allowed, session in (
            (encode(doc), manifest, worker, None, "gh-2-1"),
            (encode(doc), manifest, worker, pin("foreign"), "gh-2-1"),
            (encode(doc), manifest, worker, approval, "gh-1-1"),
            (encode(doc), manifest, pin("different"), approval, "gh-2-1"),
            (encode(doc), manifest + b" ", worker, approval, "gh-2-1"),
            (encode(doc).rstrip(), manifest, worker, approval, "gh-2-1"),
            (b'{"files":1,"files":1}', manifest, worker, approval, "gh-2-1"),
        ):
            with self.assertRaises(ValueError):
                profile.source(raw, cache, component, allowed, session)
        with self.assertRaises(ValueError):
            review.inspect(Path("/unused"), None)

    def test_reject_other_profiles_even_with_consistent_hashes(self):
        doc, manifest, worker, _ = fixture(files())
        for field, value in [
            ("signed", True), ("releaseCredit", 0), ("mode", "cold"),
            ("authorization.attempt", True), ("authorization.run", False),
            ("authorization.cold.id", 2), ("authorization.cold.name", "worker-cold-2"),
            ("authorization.repository", "test"), ("authorization.mode", "issue"),
            ("authorization.workflow", ".github/workflows/worker-restore.yml"),
            ("authorization.assessmentSha256", ""), ("authorization.reviewSha256", worker),
            ("authorization.projectionSha256", pin("changed")), ("restored", True),
            ("files", 58), ("other", None), ("upstreamProjectionSha256", profile.PRISTINE_LEDGER),
        ]:
            changed = copy.deepcopy(doc)
            data = changed
            *names, name = field.split(".")
            for key in names:
                data = data[key]
            data[name] = value
            approval = digest(encode(changed["authorization"]))
            changed["authorizationSha256"] = approval
            with self.subTest(field=field), self.assertRaises(ValueError):
                profile.source(encode(changed), manifest, worker, approval, "gh-2-1")

    def test_exact_cache_membership(self):
        members = files()
        doc, manifest, _, _ = fixture(members)
        measured = entries(members, doc, manifest)
        def check(rows):
            profile.checked_cache({"entries": rows}, members, digest(encode(doc)), digest(manifest))

        check(measured)
        for key in ("share/locks/worker-cache.json", "share/locks/worker-restore.json",
                    "lib/worker-cache/ac", "lib/worker-cache/" + next(iter(members))):
            altered = dict(measured)
            del altered[key]
            with self.assertRaises(ValueError):
                check(altered)
        with self.assertRaises(ValueError):
            check({**measured, "lib/worker-cache/unexpected": {"kind": "directory"}})
        for sha in (policy.ENGINE, policy.PRISTINE, profile.PREVIOUS_ENGINE):
            with self.assertRaises(ValueError):
                profile.paths({**members, "cas/" + sha[:2] + "/" + sha: sha})
        for name in ("cas/../" + pin("bad"), "ac/ff/" + "0" * 64, "app/bin/hello"):
            with self.assertRaises(ValueError):
                profile.paths({**members, name: pin("ignored")})

    def test_real_file_copy_and_substitution(self):
        with tempfile.TemporaryDirectory() as work, patch.object(restore_run.profile.base, "CLIENT", pin("data")):
            root = Path(work)
            seed, cache = root / "seed", root / "cache"
            cache.mkdir(mode=0o700)
            roster = {k: v for k, v in files().items() if k.startswith("ac/")}
            roster["cas/" + pin("data")[:2] + "/" + pin("data")] = pin("data")
            for index, name in enumerate(roster):
                path = seed / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(b"data" if index == 56 else f"item-{index}".encode())
                path.chmod(0o444)
            before = os.umask(0o077)
            self.addCleanup(os.umask, before)
            stamp = restore_run.seed(seed, cache, roster)
            path = cache / next(iter(roster))
            path.touch()
            self.assertEqual(restore_run.stamp(cache, roster), stamp)
            path.rename(root / "retired")
            path.write_bytes((root / "retired").read_bytes())
            self.assertNotEqual(restore_run.stamp(cache, roster), stamp)
            path.write_bytes(b"changed")
            with self.assertRaises(ValueError):
                restore_run.stamp(cache, roster)
            path.unlink()
            path.symlink_to(root / "retired")
            with self.assertRaises(ValueError):
                restore_run.stamp(cache, roster)

    def test_no_execution_or_duplicate_hit(self):
        members = files()
        actions = sorted(restore_run.chain.restore_keys())
        keys = [k.split("/")[-1] for k in members if k.startswith("ac/")]
        rows = [dict(cacheHit=True, runner="disk cache hit", status="", exitCode=0, targetLabel=o,
                     mnemonic=m, digest=dict(hash=k, hashFunctionName="SHA256"))
                for (m, o), k in zip(actions, keys, strict=True)]
        restore_run.hits(rows, members)
        for changed in (rows[:-1], [rows[1], *rows[1:]], [{**rows[0], "cacheHit": False}, *rows[1:]],
                        [{**rows[0], "targetLabel": "//app:hello"}, *rows[1:]],
                        [{**rows[0], "runner": "processwrapper-sandbox"}, *rows[1:]]):
            with self.assertRaises(ValueError):
                restore_run.hits(changed, members)
        with self.assertRaises(ValueError):
            audit.executions(rows, {}, {})
        with self.assertRaises(ValueError):
            audit._upstream([{"runner": "processwrapper-sandbox", "cacheHit": False}], {}, {},
                            restoration=ledger.Projection())

    def test_cache_identity_and_drain_boundaries(self):
        from common import write

        members = files()
        initial = {"files": len(members), "cacheSha256": review.q.typed(members),
                   "objectsSha256": pin("objects")}
        admission = {"atNs": 10, "role": "observer"}
        drain = {"atNs": 60}
        with tempfile.TemporaryDirectory() as work:
            folder = Path(work)
            result = folder / "result"
            result.mkdir()
            write(result / "ready.json", {**admission, "atNs": 20})
            write(result / "seeded.json", {"inventory": initial, "observer": {**admission, "atNs": 30}})
            write(result / "cache-final.json", {"inventory": initial, "atNs": 70})
            write(folder / "commission-cache.json", members)

            def observe(expected, start=40, end=80):
                return review.boundaries(folder, members, admission, drain, {"atNs": end},
                                         {"startNs": start}, {"inventory": expected})

            self.assertEqual(observe(initial), initial)
            with self.assertRaises(ValueError):
                observe({**initial, "objectsSha256": pin("changed")})
            with self.assertRaises(ValueError):
                observe(initial, start=29)
            with self.assertRaises(ValueError):
                observe(initial, end=69)

    def test_protected_dependencies(self):
        original = read(REPO / "toolchain/library.lock.json")["library"]
        ledger.topology(original)
        for field in ("consumer", "producer", "value"):
            other = copy.deepcopy(original)
            other["proof-edges.json"][0][field] = "changed"
            with self.assertRaises(ValueError):
                ledger.topology(other)


if __name__ == "__main__":
    unittest.main()
