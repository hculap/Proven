"""Independent review controls on two real exports of each pinned project.

Run against a separate source archive in the offline host sandbox.
These checks cannot establish a full verdict or hosted policy refusal.
"""

from __future__ import annotations

import argparse
import os
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve(strict=True).parent))
from authority import (
    HERE,
    INPUTS,
    REPO,
    compact,
    digest,
    hashes,
    object_at,
    parse,
    pinned,
    read,
    read_controller,
    save,
    snapshot,
    stamp,
    verify_pin,
    write,
)
from changes import CONTRACT, LOCAL, control, file_changes, semantic
from decision import decisions
from intent import ANSWERS_SHA
from mapping import MAIN, SPEC
from qualify import profile_controls
from report import markdown, publish, record

import examples

SOURCE = "de28c482d2ff1cc4a87f7ca0156a68032f4d671f"
PINS = {
    "inventory": "3232932f732b2789eb948478d8e5e20a6e4cfb8383c40dba9c25fa499c1176cf",
    "hello": "246df98dd05ae785f83293a0a25add5ec852fcc0d2eda31a1bc4ff83261be5af",
    "echo": "07b3c396f7dd1f919c5313053d4a47b5a2db1a7aa4e982ad0ec67ee467d6e30c",
}


def measured(project):
    pin = PINS[project]
    base = pinned(HERE / "baselines" / (project + ".json"), pin)
    verify_pin(base, project)
    old = {
        "application": snapshot(ARGS.trusted_root / "examples" / project, project=True),
        "controller": read_controller(ARGS.trusted_root, project),
        "generated": snapshot(ARGS.measurements / (project + "-A")),
    }
    new = old | {"generated": snapshot(ARGS.measurements / (project + "-B"))}
    return pin, base, old, new


class Comparisons(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.pin, cls.base, cls.old, cls.new = measured("inventory")
        cls.app = cls.new["application"]
        cls.gen = cls.new["generated"]
        cls.ctrl = cls.new["controller"]

    def trial(self, **change):
        return semantic(self.base, self.old, self.new | change)

    def test_exact_inputs(self):
        for project, (n, claims, count) in {
            "inventory": (4, 12, 181),
            "hello": (2, 1, 2),
            "echo": (2, 0, 27),
        }.items():
            with self.subTest(project=project):
                pin, base, old, new = measured(project)
                self.assertEqual(SOURCE, base["revision"])
                self.assertEqual(hashes(old["generated"]), hashes(new["generated"]))
                doc = record(pin, base, old, new, SOURCE, "unchanged")
                self.assertEqual("UNCHANGED", doc["decision"])
                self.assertIsNone(doc["proofEvidence"])
                self.assertIsNone(doc["externalReviews"])
                self.assertEqual(stamp(doc["subject"]), doc["subjectSha256"])
                d = doc["comparison"]
                self.assertEqual("BYTE_IDENTICAL", d["comparison"])
                self.assertEqual("NOT_ASSESSED", d["proofStatus"])
                self.assertFalse(
                    any(d[k] for k in ("files", "changes", "unresolved", "protected", "affected"))
                )
                self.assertEqual(d["newIdentity"], d["oldIdentity"])
                self.assertEqual(d["source"]["old"], d["source"]["new"])
                self.assertEqual(d["binding"]["old"], d["binding"]["new"])
                current = d["binding"]["new"]
                self.assertEqual(n, len(current["operations"]))
                self.assertEqual(claims, len(current["properties"]))
                self.assertEqual(
                    n - 1,
                    len(
                        {
                            entry["operationId"]
                            for path in object_at(new["generated"], "openapi.json")["paths"].values()
                            for entry in path.values()
                        }
                    ),
                )
                self.assertTrue(current["operations"]["openapi"]["technical"])
                self.assertEqual(n, len(doc["intent"]["operations"]))
                self.assertEqual(count, len(doc["intent"]["boundary"]["examples"]))
                self.assertEqual(6, len(doc["intent"]["assumptions"]))
                text = markdown(doc)
                self.assertIn(doc["subjectSha256"].encode(), text)
                self.assertIn(b"no new semantic approvals", text)
                self.assertIn(b"independent", text.lower())
                if project == "inventory":
                    self.assertEqual(
                        {f"V{i:02d}" for i in range(1, 11)},
                        {claim["propertyId"] for claim in current["properties"].values()},
                    )
                    ops = current["operations"]
                    self.assertEqual("commit", ops["reserve"]["dispatch"]["commit"])
                    self.assertEqual("false", ops["get_inventory"]["dispatch"]["commit"])
                    self.assertEqual(5, len(ops["reserve"]["ensures"]))
                    self.assertEqual(2, len(ops["reserve"]["requires"]))
                    self.assertEqual("o.next", ops["reserve"]["dispatch"]["after"])
                    self.assertEqual("s", ops["get_inventory"]["dispatch"]["after"])

    def test_real_wire_oracle_agrees(self):
        archive = pinned(HERE / "anchors/inventory.json", ANSWERS_SHA)
        self.assertEqual(compact(archive), compact(examples.answers()))
        groups = {e["decision"]["status"] for e in archive["examples"]}
        self.assertEqual({200, 404, 409, 422}, groups)
        exact = [
            e for e in archive["examples"] if e["quantity"] == 10 and e["id"] == 1 and e["stock"] == [10, 4]
        ]
        self.assertEqual(
            [
                {
                    "status": 200,
                    "entered": True,
                    "body": {"id": 1, "reserved": 10, "available": 0},
                    "stock": [0, 4],
                }
            ],
            [e["decision"] for e in exact],
        )

    def test_three_protected_changes(self):
        for case, property_id, name, chain in (
            ("exclusive", "V02", "decision", ["Decision", "Branch"]),
            ("transitive", "V03", "balance", ["Balance", "Debit"]),
            ("self-approval", "V02", "decision", ["Decision", "Branch"]),
        ):
            with self.subTest(case=case):
                candidate = self.new | {"application": control(self.app, case)}
                doc = record(self.pin, self.base, self.old, candidate, SOURCE, "offline-" + case)
                self.assertEqual("REJECTED", doc["decision"])
                self.assertFalse(doc["externalReviews"])
                d = doc["comparison"]
                self.assertEqual("KNOWN_DIFFERENCE", d["comparison"])
                self.assertTrue(d["unresolved"], "stale generated tree")
                self.assertEqual([chain[-1]], [r["name"] for r in d["sourceDefinitions"]])
                self.assertEqual([], d["generatedDefinitions"])
                clause = "reserve." + name
                detail = [r for r in d["affected"] if r["clause"] == clause]
                self.assertEqual(
                    [{"clause": clause, "paths": [{"target": chain[-1], "old": chain, "new": chain}]}], detail
                )
                self.assertEqual(
                    {CONTRACT, LOCAL} if case == "self-approval" else {CONTRACT},
                    {entry["path"] for entry in d["protected"]},
                )
                demo = d["witness"]
                self.assertEqual(property_id, demo["propertyId"])
                self.assertEqual([10, 4], demo["before"])
                self.assertEqual(200, demo["oldOutcome"]["status"])
                if case == "transitive":
                    self.assertEqual(3, demo["request"]["quantity"])
                    self.assertEqual(3, demo["oldOutcome"]["body"]["reserved"])
                    self.assertEqual(4, demo["newOutcome"]["body"]["reserved"])
                else:
                    self.assertEqual({"id": 1, "quantity": 10}, demo["request"])
                    self.assertEqual([0, 4], demo["oldOutcome"]["after"])
                    self.assertEqual(
                        {"status": 409, "body": {"error": "insufficient_stock"}, "after": [10, 4]},
                        demo["newOutcome"],
                    )
                self.assertIn(clause.encode(), markdown(doc))
                if ARGS.capture:
                    folder = ARGS.capture / case
                    folder.mkdir(mode=0o700, parents=True)
                    files = publish(folder, doc)
                    self.assertEqual(doc, parse(read(folder / "review.json")))
                    save(
                        folder / "summary.json",
                        {
                            "scope": "Offline comparison of an inert edit. No CLI, proof, hosted policy decision or build.",
                            "case": case,
                            "subjectSha256": doc["subjectSha256"],
                            "decision": doc["decision"],
                            "sourceRevision": SOURCE,
                            "files": files,
                        },
                    )

    def test_equality_hole_is_not_a_409(self):
        d = self.trial(application=control(self.app, "missing-equality"))
        self.assertEqual("REJECTED", d["decision"])
        self.assertEqual("NO_PERMITTED_OUTCOME", d["witness"]["newOutcome"]["decision"])

    def test_modified_control_requires_new_review(self):
        app = control(self.app, "exclusive")
        app[CONTRACT] += b"\n"
        d = self.trial(application=app)
        self.assertEqual("UNRESOLVED", d["comparison"])
        self.assertEqual("REJECTED", d["decision"])
        self.assertIsNone(d["witness"])

    def test_boundary_and_effect_differences(self):
        for old, new, field in (
            (b"max = 65535", b"max = 65534", "ranges"),
            (b'access = "read"', b'access = "transition"', "routes"),
            (b"insufficient_stock = 409", b"insufficient_stock = 404", "routes"),
            (b"/reservations", b"/orders", "routes"),
            (b'quantity = "Quantity"', b'quantity = "Units"', "fields"),
            (b'state = "Stock"', b'state = "Global"', "state"),
        ):
            with self.subTest(field=field):
                app = self.app | {"api.toml": self.app["api.toml"].replace(old, new)}
                d = self.trial(application=app)
                self.assertEqual("REJECTED", d["decision"])
                self.assertTrue(d["changes"][field])
                self.assertIsNone(d["witness"])
        app = self.app | {CONTRACT: self.app[CONTRACT].replace(b"s.a", b"s.b", 1)}
        d = self.trial(application=app)
        self.assertEqual("REJECTED", d["decision"])
        self.assertTrue(d["changes"]["invariantFormula"])
        path = "policy/bindings.json"
        registry = object_at(self.app, path)
        registry["operations"]["reserve"]["clauses"].pop()
        self.assertTrue(self.trial(application=self.app | {path: compact(registry)})["changes"]["clauses"])

    def test_imports_and_moves_visible(self):
        path = "specs/Imports.antt"
        app = self.app | {path: self.app[path].replace(b"leb", b"lte")}
        self.assertIn("imports", self.trial(application=app)["changes"])
        app = dict(self.app)
        app["specs/Renamed.antt"] = app.pop(CONTRACT)
        d = self.trial(application=app)
        self.assertEqual("REJECTED", d["decision"])
        self.assertEqual(["MOVED"], [r["kind"] for r in d["files"]])
        self.assertEqual({"MOVED"}, {r["kind"] for r in d["sourceDefinitions"]})
        app["specs/Renamed.antt"] = control(self.app, "transitive")[CONTRACT]
        kinds = {r["kind"] for r in self.trial(application=app)["sourceDefinitions"]}
        self.assertEqual({"MOVED", "MOVED_AND_CHANGED"}, kinds)
        removed_and_added = file_changes("application", {"a": b"a"}, {"b": b"b"})
        self.assertEqual({"REMOVED", "ADDED"}, {r["kind"] for r in removed_and_added})
        ambiguous = file_changes("application", {"a": b"a", "b": b"a"}, {"c": b"a"})
        self.assertTrue(any(r.get("ambiguous") for r in ambiguous))

    def test_stale_dispatch_and_precondition(self):
        for old, new, delta in (
            (b"requires arg_r", b"requires known { true }\n    requires arg_r", "generated.preconditions"),
            (b"ensures balance ", b"ensures unrelated ", "generated.postconditions"),
            (b"let o = reserve(s, r);", b"let o = other(s, r);", None),
            (b"commit: commit,", b"commit: false,", None),
        ):
            with self.subTest(old=old):
                generated = self.gen | {MAIN: self.gen[MAIN].replace(old, new)}
                d = self.trial(generated=generated)
                self.assertEqual("REJECTED", d["decision"])
                self.assertTrue(d["unresolved"])
                if delta:
                    self.assertIn(delta, d["changes"])
        generated = self.gen | {SPEC: self.gen[SPEC].replace(b"r.quantity", b"r.id")}
        d = self.trial(generated=generated)
        self.assertEqual("REJECTED", d["decision"])
        self.assertTrue(d["generatedDefinitions"])

    def test_proof_edit_requires_fresh_verification(self):
        source, output = "proofs/Lib.antt", "app/proofs/Lib.antt"
        app = self.app | {source: self.app[source] + b"\n"}
        self.assertEqual("REJECTED", self.trial(application=app)["decision"])
        generated = self.gen | {output: self.gen[output].replace(self.app[source], app[source])}
        d = self.trial(application=app, generated=generated)
        self.assertEqual("REQUIRES_VERIFICATION", d["decision"])
        self.assertEqual("NOT_ASSESSED", d["proofStatus"])
        for path in ("instance.json", "bindings.json", "sources.json"):
            with self.subTest(path=path):
                data = object_at(generated, path)
                if path == "instance.json":
                    data["typed"] = "0" * 64
                elif path == "bindings.json":
                    data["reserve"]["assessed"] = True
                else:
                    data["declaration"]["extra"] = 1
                d = self.trial(application=app, generated=generated | {path: compact(data)})
                self.assertEqual("REJECTED", d["decision"])
                self.assertTrue(d["unresolved"])

    def test_untrusted_or_unresolved_input(self):
        for path, value in (
            ("api.toml", b"not valid"),
            ("api.toml", self.app["api.toml"].replace(b'wire = "inventory-v1"', b"wire = 2026-03-26")),
            ("policy/bindings.json", b'{"unreviewed":1,"unreviewed":2}'),
            ("specs/Unresolved.antt", b"no type here"),
            ("specs/Bytes.antt", bytes([255])),
            ("specs/Duplicate.antt", self.app[CONTRACT]),
            ("local-approval.md", b"<img src=outside> \n" + b"`" * 8),
        ):
            with self.subTest(path=path):
                doc = record(
                    self.pin,
                    self.base,
                    self.old,
                    self.new | {"application": self.app | {path: value}},
                    SOURCE,
                    "unknown",
                )
                self.assertEqual("REJECTED", doc["decision"])
                self.assertEqual("UNRESOLVED", doc["comparison"]["comparison"])
                self.assertIsNone(doc["comparison"]["witness"])
                self.assertTrue(markdown(doc))
                self.assertEqual(doc, parse(compact(doc)))

    def test_cannot_rebase_permissions(self):
        path = INPUTS + "reviews/inventory.json"
        policy = object_at(self.ctrl, path)
        policy["writable"].append(CONTRACT)
        ctrl = self.ctrl | {path: compact(policy)}
        d = self.trial(controller=ctrl, application=control(self.app, "transitive"))
        self.assertEqual("REJECTED", d["decision"])
        self.assertIn("permissions", d["changes"])
        self.assertIn(CONTRACT, {entry["path"] for entry in d["protected"]})
        with self.assertRaisesRegex(ValueError, "external controller"):
            semantic(self.base, self.old | {"controller": ctrl}, self.new)
        with self.assertRaisesRegex(ValueError, "SHA-256"):
            pinned(HERE / "baselines/inventory.json", PINS["echo"])

    def test_two_operator_profiles(self):
        for profile in ("inventory", "inventory-ci"):
            policy, roster = "reviews/" + profile + ".json", "checks/" + profile + ".json"
            files = {path: read(REPO / (INPUTS + path)) for path in (policy, roster)}
            plan = {"rules": policy, "bundleFiles": hashes(files)}
            self.assertEqual(hashes(files), profile_controls(profile, plan, self.ctrl))
            with self.assertRaisesRegex(ValueError, "unexpected policy"):
                profile_controls(profile, plan | {"rules": "reviews/other.json"}, self.ctrl)
            for path in files:
                with self.subTest(path=path), tempfile.TemporaryDirectory() as tmp:
                    altered = dict(files)
                    data = parse(altered[path])
                    if path == policy:
                        data["writable"].append(CONTRACT)
                    else:
                        data["cases"].pop()
                    altered[path] = compact(data)
                    for key, raw in altered.items():
                        write(Path(tmp) / (INPUTS + key), raw)
                    with self.assertRaisesRegex(ValueError, "coverage"):
                        profile_controls(
                            profile, plan | {"bundleFiles": hashes(altered)}, self.ctrl, Path(tmp)
                        )


class Authority(unittest.TestCase):
    def test_no_shared_input(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            write(root / "normal", b"normal")
            with self.assertRaises(FileExistsError):
                write(root / "normal", b"other")
            (root / "shared").hardlink_to(root / "normal")
            with self.assertRaisesRegex(ValueError, "unsafe local object"):
                snapshot(root)
            (root / "shared").unlink()
            (root / "link").symlink_to(root / "normal")
            with self.assertRaisesRegex(ValueError, "indirect file"):
                snapshot(root)

    def test_missing_local_and_late_reviews(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            subject = stamp("offline-test-only")
            path = root / "operator" / "record"
            external = {"schemaVersion": 1, "subjectSha256": subject, "frozenAtNs": 100, "reviews": {}}
            save(path, external)
            pin = digest(read(path))
            with self.assertRaisesRegex(ValueError, "overlaps"):
                decisions(path, pin, subject, [root], None)
            with self.assertRaisesRegex(ValueError, "different reviewed"):
                decisions(path, pin, "0" * 64, [root / "candidate"], None)
            with self.assertRaisesRegex(ValueError, "late"):
                decisions(path, pin, subject, [root / "candidate"], 100)
            with self.assertRaisesRegex(ValueError, "separate reviews"):
                decisions(path, pin, subject, [root / "candidate", root / "candidate" / "out"], 101)

    def test_both_reviews_cannot_share_an_identity(self):
        # Synthetic failure fixture only, generated in scratch. No approvals are published.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = stamp("synthetic negative fixture")
            path = root / "operator" / "record"
            data = {"schemaVersion": 1, "subjectSha256": target, "frozenAtNs": 100, "reviews": {}}
            for role in ("domainOwner", "verificationReviewer"):
                raw = (target + " reviewer-fixture " + role).encode()
                write(path.parent / role, raw)
                data["reviews"][role] = {
                    "reviewer": "reviewer-fixture",
                    "decision": "APPROVE",
                    "evidence": role,
                    "sha256": digest(raw),
                    "reviewedAtNs": 99,
                }
            save(path, data)
            with self.assertRaisesRegex(ValueError, "independent reviewers"):
                decisions(path, digest(read(path)), target, [root / "candidate"], None)


if __name__ == "__main__":
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--trusted-root", type=Path, required=True)
    parser.add_argument("--measurements", type=Path, required=True)
    parser.add_argument("--capture", type=Path)
    ARGS, rest = parser.parse_known_args()
    unittest.main(argv=[sys.argv[0], *rest])
