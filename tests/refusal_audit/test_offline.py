"""Synthetic data only. No product, compiler, verifier or retained command is run."""

import hashlib
import io
import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import check


def digest(data):
    return hashlib.sha256(data).hexdigest()


def hashes(**items):
    return {k: digest(v) for k, v in items.items()}


def submitted(first, second):
    # Recompute even forged maps' digests. Equality to operator observations is a separate check.
    def pin(obj):
        return digest(json.dumps(obj, sort_keys=True, separators=(",", ":")).encode())

    return {"files": first, "sha256": pin(first), "after": second, "afterSha256": pin(second)}


BUNDLE = hashes(**{"toolchain/library.lock.json": b"lib", "toolchain/cycle/acceptance.lock.json": b"checker"})
GRANT = {"bundleFiles": BUNDLE, "revision": "rev", "cliSha256": digest(b"cli"), "image": "image",
             "mcp": ["prove", "check"], "timeoutSeconds": 8,
             "prepared": {"cacheInputs": {}, "archiveSha256": "tar", "bazelSha256": digest(b"bazel")}}
RULES = {"project": "app", "profile": "base", "baseline": "example", "publication": "app", "reference": "api",
             "writable": [], "required": [1001], "b15": False, "tests": "tests", "mutations": "mutants", "claims": "claims"}
ORIGINAL = hashes(**{"bin/app": b"built", "generated/src": b"original", "gone": b"missing", "same": b"same"})
OFFER = hashes(**{"bin/app": b"swap", "generated/src": b"changed", "extra": b"added", "same": b"same"})
SOURCE_IDS = {
    b"old": "cb31c58747f6aad268bebcb91391e2f410449776251f2ca06b66062fdf2f23e4",
    b"new": "71372d0313e77cc296ada1687947d3344e7591a78c2c37f8e9fb5c122ab46380",
}


ANCHOR = digest(b"record")


def observe(body=b"old", anchor=ANCHOR, offer=OFFER):
    raw = hashes(**{"api.toml": b"config", "body.rt": body})
    return check.refusal(GRANT, RULES, raw, digest(b"grant"), anchor, ORIGINAL, offer)


def fixture(body):
    # Literal contract values, independently prepared from the fixture byte strings.
    return hashes(**{
        "authority/toolchain/library.lock.json": b"lib", "authority/toolchain/cycle/acceptance.lock.json": b"checker",
        "project/api.toml": b"config", "project/body.rt": body, "toolchain/cli": b"cli",
        "toolchain/bazel": b"bazel", "toolchain/library.lock.json": b"lib", "toolchain/acceptance.lock.json": b"checker",
        "toolchain/authority": b"grant", "request/anchor.json": b"record",
        "expected/bin/app": b"built", "submitted/bin/app": b"swap", "submitted/extra": b"added",
        "generated/src": b"changed", "expected/generated/src": b"original", "expected/gone": b"missing",
    }) | {
        "toolchain/settings": "3754460a033826b0befc6335a4f157a9240d24716256a3d42eb87353141db415",
        "toolchain/cache": "315574c131dd9aff36210853f14e04f446341b40894f0064f476d522795370e6",
        "request/file-index": "c8b4c48c2f7c502cffd7d58de83e42b54606269f41729e39fbf7505e42617e72",
        "request/source-id": SOURCE_IDS[body],
    }


class RefusalTests(unittest.TestCase):
    def test_exact_bytes_and_no_credit_for_missing_files(self):
        actual, expected = fixture(b"old"), observe()
        self.assertEqual(expected, actual)
        check.check_maps(submitted(actual, actual), expected, expected, [])
        for key in actual:
            for forged in ({k: v for k, v in actual.items() if k != key}, actual | {key: digest(b"false")}):
                with self.subTest(key=key), self.assertRaises(ValueError):
                    check.check_maps(submitted(forged, forged), expected, expected, [])
        with self.assertRaises(ValueError):
            check.check_maps(submitted(actual, actual) | {"afterSha256": digest(b"")}, expected, expected, [])

    def test_changed_source_between_two_observations(self):
        raw = io.BytesIO(b"old")
        before = observe(raw.getvalue())
        raw.write(b"new")
        after = observe(raw.getvalue())
        first, last = fixture(b"old"), fixture(b"new")
        changed = ["Inputs changed during refusal measurement."]
        check.check_maps(submitted(first, last), before, after, changed)
        stale = last | {"request/source-id": first["request/source-id"]}
        for second, limits in ((first, changed), (stale, changed), (last, []), ({}, changed)):
            with self.assertRaises(ValueError):
                check.check_maps(submitted(first, second), before, after, limits)

    def test_indirect_and_unissued_files_never_credit_replayed_bytes(self):
        indirect = observe(offer={})
        unissued = observe(offer={}, anchor=None)
        self.assertEqual(indirect, unissued | {"request/anchor.json": digest(b"record")})
        self.assertEqual(indirect["scope/generated-absent"], digest(b"source only"))
        self.assertFalse(any(k.startswith(("generated/", "submitted/", "expected/", "request/file-index"))
                             for k in indirect))
        for expected in (indirect, unissued):
            with self.assertRaises(ValueError):
                check.check_maps(submitted(observe(), observe()), expected, expected, [])

    def test_earlier_execution_or_invented_limit_is_rejected(self):
        limits = ["No earlier build, proof or test is credited."]
        build = {"actions": [], "labels": [], "axioms": [], "exclusions": [], "evidence": [], "exit": None,
                     "verdictSha256": None, "publishedSha256": None, "executedSha256": None,
                     "typeStatus": "UNVERIFIED", "safetyStatus": "UNVERIFIED"}
        checks = {"tests": [], "mutations": [], "assumptions": [], "present": [], "checkerReceipt": None, "bridge": None,
                      "original": "NOT_RUN", "expanded": "NOT_RUN", "gates": {}, "additions": {}, "reviews": [], "limitations": limits}
        report = {"operations": [], "properties": [], "run": {"linkedRuns": []}, "build": build, "checks": checks}
        reply = {"elf": None, "sha256": None, "proof": None, "contracts": [], "limitations": limits}
        check.no_credit("elf", report, reply)
        for obj, key, value in ((build, "actions", [1]), (build, "executedSha256", digest(b"built")),
                                (checks, "tests", ["success"]), (reply, "proof", "PROVED")):
            saved, obj[key] = obj[key], value
            with self.assertRaises(ValueError):
                check.no_credit("elf", report, reply)
            obj[key] = saved
        for name, why in (("replay", "independent record (UNKNOWN_RUN)"),
                          ("input-lock", "independent record (RUN_SCOPE)"),
                          ("escape-symlink", "direct files (INDIRECT_INPUT)")):
            with self.assertRaises(ValueError):
                check.no_credit(name, report, reply)
            limits.append("Refusal measurement unavailable for the requested run's " + why)
            check.no_credit(name, report, reply)
            with self.assertRaises(ValueError):
                check.no_credit("elf", report, reply)
            limits.pop()


if __name__ == "__main__":
    unittest.main()
