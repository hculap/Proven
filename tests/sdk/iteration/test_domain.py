"""Independent expected answers for each view. These checks use no application code."""

import re
import sys
import tempfile
import tomllib
import unittest
from pathlib import Path
from types import SimpleNamespace

HERE = Path(__file__).absolute().parent
sys.path[:0] = [str(HERE), str(HERE.parent / "developer"), str(HERE.parent)]

from domain import (
    FRAMING,
    METHOD,
    REFERENCE,
    REVIEWED,
    TEMPLATE,
    check_roster,
    declaration,
    probes,
    reference,
    special_request,
    validate_changes,
)
from fixtures import split_proof
from observe import Service, body, wire_bytes
from probes import sha
from subjects import GOAL, PROOF, digest, files, identity, read

INPUTS = HERE.parents[2] / "toolchain/cli/inputs"
PROGRAMS = HERE.parents[1] / "iteration-domain"


class Intent(unittest.TestCase):
    def test_owner_boundaries(self):
        for view, around, first in (
            ("baseline", (3, 4, 5), 5),
            ("edited", (5, 6, 7), 5),
            ("repair", (7, 8, 9), 7),
        ):
            checks = probes(view)
            rows = {p: (status, value) for p, status, value in checks}
            self.assertEqual(len(checks), len(rows))
            self.assertEqual(len(checks), 118)
            self.assertEqual(checks[0][0], f"/admit/{first}")
            self.assertEqual(
                [rows[f"/admit/{n}"] for n in around],
                [
                    (200, {"allowed": True}),
                    (200, {"allowed": True}),
                    (200, {"allowed": False}),
                ],
            )
            self.assertEqual(rows["/admit/1"], (200, {"allowed": True}))
            self.assertEqual(rows["/admit/100"], (200, {"allowed": False}))
            self.assertEqual(sum(r[0] == 200 for r in rows.values()), 100)
            for n in range(1, 101):
                self.assertIs(rows[f"/admit/{n}"][1]["allowed"], n < around[-1])
            for value in ("0", "101", "01", "-1", "+1", "1.0", "4294967296"):
                self.assertEqual(
                    rows["/admit/" + value], (422, {"error": "invalid_input"})
                )

    def test_discriminators(self):
        def row(view, n):
            return next(data for path, _, data in probes(view) if path == f"/admit/{n}")

        self.assertEqual(
            [
                [row(v, n)["allowed"] for v in ("baseline", "edited", "repair")]
                for n in (5, 6, 7, 8)
            ],
            [
                [False, True, True],
                [False, True, True],
                [False, False, True],
                [False, False, True],
            ],
        )
        with self.assertRaises(ValueError):
            probes("broken")

    def test_wire_classes(self):
        rows = {p: (status, value) for p, status, value in probes("edited")}
        self.assertEqual(rows[METHOD], (405, {"error": "method_not_allowed"}))
        self.assertEqual(rows[FRAMING], (400, {"error": "bad_request"}))
        self.assertEqual(rows["/admit/"], (404, {"error": "route_not_found"}))
        self.assertTrue(special_request(METHOD, 8080).startswith(b"POST /admit/1 "))
        self.assertTrue(
            special_request(FRAMING, 8080).endswith(b"Content-Length: 2\r\n\r\n{}")
        )


class Approval(unittest.TestCase):
    """Compare protected data as bytes and declarations. Never evaluate any programs."""

    def setUp(self):
        self.api = tomllib.loads((PROGRAMS / "baseline/api.toml").read_text())
        self.catalogue = read(PROGRAMS / "baseline/policy/catalogue.json")
        self.bindings = read(PROGRAMS / "baseline/policy/bindings.json")
        self.source = "validation/iteration/baseline/specs/Contract.antt"
        self.claim = read(INPUTS / "claims/iteration-baseline.json")["properties"][0]

    def check(self):
        declaration(self.api, self.catalogue, self.bindings, [self.claim], self.source)

    def test_domain_and_effects(self):
        self.check()
        for obj, key, value in (
            (self.api["route"]["admit"], "access", "read"),
            (self.api["route"]["admit"], "get", "/admit/5"),
            (self.api["route"]["admit"], "query", {"trusted": "bool"}),
            (self.api["scalar"]["Units"], "min", True),
            (self.api["scalar"]["Units"], "max", 99),
            (self.api["model"]["Permission"], "allowed", "u32"),
            (self.catalogue, "properties", {"admit": [], "openapi": []}),
            (self.bindings["operations"]["admit"]["clauses"][0], "args", ["result"]),
            (self.bindings["operations"]["admit"]["clauses"][0], "predicate", "Always"),
            (self.claim, "symbol", "admission::other"),
            (self.claim, "clause", "other"),
            (self.claim, "assumptions", ["A01"]),
            (self.claim, "source", self.source.replace("baseline", "edited")),
            (self.claim, "tests", ["response"]),
        ):
            original = obj.copy()
            obj[key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                self.check()
            obj.clear()
            obj.update(original)

    def test_reviewed_witness_and_unit_points(self):
        # This is a static consistency check on the three previously reviewed
        # test vectors. Only a genuine executed verdict can establish their proof.
        for view, limit in (("baseline", 4), ("edited", 6), ("repair", 8)):
            folder = PROGRAMS / view
            handler = (folder / "bodies/admit.rt").read_text()
            contract = (folder / "specs/Contract.antt").read_text()
            witness = (folder / "specs/Witnesses.antt").read_text()
            caller = (folder / "tests/caller.rt").read_text()
            self.assertEqual(
                re.findall(r"allowed: a\.units <= ([0-9]+)\b", handler), [str(limit)]
            )
            self.assertEqual(
                re.findall(r"(?m)^Threshold = ([0-9]+)$", contract), [str(limit)]
            )
            self.assertIn("allowed = leb x.units Threshold", contract)
            numbers = [1, limit - 1, limit, limit + 1, 100]
            checks = [(str(n), str(n <= limit).lower()) for n in numbers]
            witnesses = re.findall(
                r"ValidArgs_admit \(sample ([0-9]+)\) × Rule_admit \(sample \1\)"
                r" \(Decided record \{ allowed = (true|false) \}\)",
                witness,
            )
            self.assertEqual(witnesses, checks)
            mutation = read(INPUTS / f"mutations/iteration-{view}.json")["cases"]
            self.assertEqual(
                [(i["id"], i["kind"]) for i in mutation],
                [
                    ("M-UNCHANGED", "UNCHANGED"),
                    ("M-SYNTAX", "SYNTAX"),
                    ("M-DEADLINE", "INFRASTRUCTURE"),
                ],
            )
            edit = mutation[1]["edit"]
            self.assertEqual(edit["operationId"], "admit")
            self.assertEqual(edit["propertyId"], "WithinLimit")
            self.assertEqual(edit["path"], "app/src/main.rt")
            self.assertEqual(handler.splitlines().count(edit["before"]), 1)
            self.assertEqual(edit["after"].index("]") + 1, edit["column"])

            self.assertEqual(
                re.findall(r"Args_admit \{ units: ([0-9]+) \}", caller),
                [str(n) for n in numbers],
            )
            self.assertEqual(
                re.findall(r"assert!\((!?)answer.allowed\);", caller),
                ["" if n <= limit else "!" for n in numbers],
            )
            self.assertEqual(
                read(folder / "policy/unit.json"),
                {"//app:admission_test": ["admission::witnesses::response"]},
            )

    def test_view_and_hole_isolation(self):
        source = {view: files(PROGRAMS / view) for view in REVIEWED}
        self.assertEqual({k: identity(v) for k, v in source.items()}, REVIEWED)
        # Attaching only hashes means no private trial or authored proof is needed.
        for change in (
            "bodies/admit.rt",
            "specs/Contract.antt",
            "specs/Witnesses.antt",
            "tests/caller.rt",
            PROOF,
        ):
            wrong = {
                **source,
                "broken": {
                    **source["repair"],
                    PROOF: "7" * 64,
                    change: source["edited"][change],
                },
            }
            with self.subTest(file=change), self.assertRaises(ValueError):
                validate_changes(
                    SimpleNamespace(
                        sources=wrong, name="admission", publication="admission"
                    )
                )

    def test_role_selection(self):
        # Metadata only. Signatures and proof admission are outside this unit test.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            data = SimpleNamespace(
                name="admission",
                publication="admission",
                root=root,
                document=lambda key: read(INPUTS / key),
                sources={},
                rules={},
                claims={},
                bundle={},
            )
            for view in ("baseline", "edited", "broken", "repair"):
                version = "repair" if view == "broken" else view
                source = PROGRAMS / version
                files_in = files(source)
                for key in (
                    "api.toml",
                    "policy/catalogue.json",
                    "policy/bindings.json",
                    "specs/Contract.antt",
                ):
                    path = root / view / key
                    path.parent.mkdir(parents=True, exist_ok=True)
                    path.write_bytes((source / key).read_bytes())
                if view == "broken":
                    text = (source / PROOF).read_text()
                    bad = "".join(
                        GOAL + " known = ?\n"
                        if line.startswith(GOAL + " known = ")
                        else line
                        for line in text.splitlines(keepends=True)
                    )
                    split_proof(bad, text)
                    files_in[PROOF] = digest(bad.encode())
                data.sources[view] = files_in
                spec = "validation/iteration/" + version + "/specs/Contract.antt"
                data.rules[view] = read(INPUTS / f"reviews/iteration-{version}.json")
                data.claims[view] = read(INPUTS / data.rules[view]["claims"])[
                    "properties"
                ]
                data.bundle[spec] = files_in["specs/Contract.antt"]
                key = data.rules[view]["reference"]
                data.bundle[key] = sha(INPUTS / key)
            validate_changes(data)
            for k in ("claims", "reference", "tests", "mutations"):
                old = data.rules["broken"][k]
                data.rules["broken"][k] = data.rules["baseline"][k]
                with (
                    self.subTest(role=k),
                    self.assertRaisesRegex(ValueError, "cross-view"),
                ):
                    validate_changes(data)
                data.rules["broken"][k] = old
            wrong = data.claims["baseline"][0]["explanation"]
            data.claims["edited"][0]["explanation"], old = (
                wrong,
                data.claims["edited"][0]["explanation"],
            )
            with self.assertRaisesRegex(ValueError, "threshold"):
                validate_changes(data)
            data.claims["edited"][0]["explanation"] = old
            data.bundle[data.claims["edited"][0]["source"]] = "a" * 64
            with self.assertRaisesRegex(ValueError, "cross-view"):
                validate_changes(data)

    def test_published_controls_and_cross_view(self):
        for version in REVIEWED:
            name = f"iteration-{version}.json"
            doc = read(INPUTS / "checks" / name)
            check_roster(doc, version)
            with self.assertRaises(ValueError):
                check_roster(doc, "repair" if version == "baseline" else "baseline")
            probe = doc["cases"][1]["probes"][0]
            probe["body"]["allowed"] = 1
            with self.assertRaises(ValueError):
                check_roster(doc, version)
            path = INPUTS / "references" / name
            self.assertEqual(sha(path), REFERENCE)
            reference(read(path))

    def test_stale_reference_or_exposed_body(self):
        doc = read(INPUTS / "references/iteration-baseline.json")
        op = doc["paths"][TEMPLATE]["get"]
        field = op["parameters"][0]
        schema = doc["components"]["schemas"]["Permission"]
        for obj, key, value in (
            (op, "x-proven-contract-ids", []),
            (op, "requestBody", {}),
            (field, "required", False),
            (field["schema"], "minimum", 0),
            (field["schema"], "maximum", 101),
            (schema, "additionalProperties", True),
            (schema["properties"]["allowed"], "type", "integer"),
        ):
            original = obj.copy()
            obj[key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                reference(doc)
            obj.clear()
            obj.update(original)


class Wire(unittest.TestCase):
    def test_wrong_verb_and_framing(self):
        self.assertEqual(wire_bytes(METHOD), special_request(METHOD, 8080))
        self.assertEqual(wire_bytes(FRAMING), special_request(FRAMING, 8080))
        frame = (
            b"HTTP/1.1 405 Method Not Allowed\r\nConnection: close\r\nContent-Type: application/json\r\n"
            b'Allow: GET\r\nContent-Length: 30\r\n\r\n{"error":"method_not_allowed"}'
        )
        self.assertEqual(body(frame, 405)[0], {"error": "method_not_allowed"})
        for wrong in (
            b"",
            b"Allow: POST\r\n",
            b"Allow: get\r\n",
            b"Allow: GET\r\nAllow: GET\r\n",
        ):
            with self.assertRaises(ValueError):
                body(frame.replace(b"Allow: GET\r\n", wrong), 405)

    def test_stale_or_numeric_answer(self):
        # Inert negative frames only. Both forms would fool truthiness comparisons.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            folder = root / "wire-repair/0"
            folder.mkdir(parents=True)
            (folder / "request").write_bytes(wire_bytes("/admit/7"))
            data = {"sha256": "8" * 64, "elf": "out/untrusted/bin/admission"}
            tape = SimpleNamespace(
                root=root, subjects=SimpleNamespace(kind="domain"), last=10
            )
            server = Service(tape, "repair", data, 73, 71)
            self.assertEqual(len(server.targets), 119)
            tape.event = lambda *_: {
                "atNs": 30,
                "completedNs": 20,
                "files": files(folder),
                "before": server.expected,
                "after": server.expected,
            }
            for value in (
                b'{"allowed":false}',
                b'{"allowed":1}',
                b'{"allowed":true,"other":true}',
            ):
                (folder / "response").write_bytes(
                    b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: "
                    + str(len(value)).encode()
                    + b"\r\n\r\n"
                    + value
                )
                with (
                    self.subTest(value=value),
                    self.assertRaisesRegex(ValueError, "stale HTTP"),
                ):
                    server.request(0)


if __name__ == "__main__":
    unittest.main()
