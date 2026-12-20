"""Static controls with the original supplied fixtures. No trial, grant, vote or execution."""

import subprocess
import sys
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent)]
import definitions
import expectations
import pack
import reference
from sealed import Rejection, digest, encode, parse, pins, sub, tree

FROZEN = reference.FROZEN
START = FROZEN.parent / "starting"
ORIGINALS = {
    "AI10": "ready-api",
    "AI04": "larger-api",
    "AI05": "advance-api",
    "AI06": "credits-api",
}


def fixture(task):
    """No measurement. Use only a known supplied predecessor, never its extension."""
    project = ORIGINALS[task]
    source = tree(START / project)
    official = tree(FROZEN / "definitions" / project)
    files = {key: (FROZEN / task / key).read_bytes() for key in ("checks.json", "criteria.json")}
    files["evidence/materials.json"] = (FROZEN / "manifest.json").read_bytes()
    files.update({"base/" + k: v for k, v in source.items()})
    if task == "AI06":
        files.update({"evidence/predecessor/definitions/" + k: v for k, v in official.items()})
    group, probes = expectations.cases(files["checks.json"])
    rules = expectations.criteria(files["criteria.json"], probes)
    identity = {"fixtureOnly": True, "inputs": pins(files)}
    job = definitions.Subject(
        {"mode": expectations.TASKS[task]}, files, source, rules, group, probes, identity
    )
    return job, official


def compact(original):
    """Restate the independent *fixture* schema in the author's short form."""
    data = parse(original["reference.json"])
    schemas = data["components"]["schemas"]
    models = {}
    routes = {}
    examples = {}
    for name, row in schemas.items():
        fields = {}
        for key, field in row["properties"].items():
            fields[key] = (
                "bool" if field["type"] == "boolean" else [field["minimum"], field["maximum"]]
            )
        models[name] = fields
    for operations in data["paths"].values():
        for row in operations.values():
            item = {}
            for role, origin in (("body", row.get("requestBody")), ("ok", row["responses"]["200"])):
                if not origin:
                    continue
                schema = origin["content"]["application/json"]
                if "$ref" in schema["schema"]:
                    name = schema["schema"]["$ref"].split("/")[-1]
                    item[role] = name
                    if "example" in schema:
                        examples[name] = schema["example"]
            routes[row["operationId"]] = item
    return {**data["info"], "models": models, "examples": examples, "routes": routes, "wire": {}}


def supplied(job, original):
    mapping = parse(original["mapping.json"])
    claims = parse(original["claims.json"])["properties"]
    mutation = parse(original["mutations.json"])["cases"][1]["edit"]
    selection = {k: mutation[k] for k in ("operationId", "propertyId")}
    operations = {}
    for op, entry in mapping["operations"].items():
        properties = {
            row["propertyId"]: {
                k: row[k] for k in ("clause", "source", "anchor", "proof", "explanation")
            }
            for row in claims
            if row["operationId"] == op
        }
        operations[op] = {
            "units": [sym.split("::")[-1] for sym in entry["units"]],
            "binding": "constant" if selection["operationId"] == "ready" else "handler",
            "claims": properties,
            "decisions": {key: row["anchor"] for key, row in entry["decisions"].items()},
        }
    author = {
        "format": "proven.external.expectations.v1",
        "subjectSha256": job.subject_id,
        "author": "static-fixture",
        "initial": mapping["initial"]["anchor"],
        "publication": claims[0]["symbol"].split("::")[0],
        "operations": operations,
        "mutation": selection,
        "schema": compact(original),
    }
    notes = {"notes.md": original["review.md"]}
    notes.update({k: v for k, v in original.items() if k.startswith("clauses/")})
    return author, notes


def package(job, author, notes):
    materials = {**notes, "expectations.json": encode(author)}
    return definitions.assemble(job, materials, digest(encode(pins(materials))))


class StaticControls(unittest.TestCase):
    def setUp(self):
        self.job, self.original = fixture("AI10")
        self.author, self.notes = supplied(self.job, self.original)

    def test_unchanged_control(self):
        files, summary = package(self.job, self.author, self.notes)
        expected = self.original
        self.assertEqual(set(files), set(expected))
        self.assertEqual(files["reference.json"], expected["reference.json"])
        for name in ("claims.json", "mutations.json"):
            self.assertEqual(parse(files[name]), parse(expected[name]))
        self.assertEqual(sub(files, "clauses/"), sub(expected, "clauses/"))
        self.assertEqual(parse(files["mapping.json"])["sourceFiles"], pins(self.job.app))
        self.assertEqual(summary["changes"], [])
        info = definitions.inventory(self.job)
        self.assertEqual(info["subjectSha256"], self.job.subject_id)
        self.assertIsNone(info["grant"])
        self.assertEqual(info["status"], "UNREVIEWED")

    def test_original_handler_materials(self):
        for task in ("AI04", "AI05"):
            job, files = fixture(task)
            data, notes = supplied(job, files)
            policy = reference.sources(job.inputs)
            definitions.declaration_matches(data["schema"], job, data)
            sections, items, _ = definitions.clauses(job, data, notes, policy)
            links = definitions.check_formulas(job, items, sections)
            self.assertEqual(len(links), len(parse(files["claims.json"])["properties"]))
            doc = reference.document_data(data["schema"], job.criteria, job.probes, items, policy)
            self.assertEqual(doc, files["reference.json"])
            self.assertTrue(reference.check_document(task, doc))
            mutations = reference.syntax_control(policy, data["mutation"], data["operations"])
            self.assertEqual(parse(mutations), parse(files["mutations.json"]))
            altered = {key: body.replace(b"=", b"==") for key, body in sections.items()}
            with self.assertRaises(Rejection):
                definitions.check_formulas(job, items, altered)

    def test_stateful_predecessor_cannot_be_substituted(self):
        job, old = fixture("AI06")
        data, _ = supplied(job, old)
        policy = reference.sources(job.inputs)
        with self.assertRaises(Rejection):
            definitions.clauses(job, data, {}, policy)
        for op in data["operations"].values():
            op["claims"] = "preserve"
        sections, items, _ = definitions.clauses(job, data, {}, policy)
        self.assertEqual(len(definitions.check_formulas(job, items, sections)), 2)
        self.assertEqual(sub(sections, "clauses/"), sub(old, "clauses/"))
        # The unchanged predecessor cannot be passed off as an extension.
        with self.assertRaises(Rejection):
            package(job, data, {"notes.md": old["review.md"]})

    def test_independent_bytes(self):
        self.author.update(mutation="independent", schema="independent")
        for key in ("reference.json", "mutations.json"):
            self.notes[key] = self.original[key]
        files, _ = package(self.job, self.author, self.notes)
        self.assertEqual(files["reference.json"], self.notes["reference.json"])
        rejected = parse(self.notes["reference.json"])
        rejected["paths"] = {}
        self.notes["reference.json"] = encode(rejected)
        with self.assertRaisesRegex(ValueError, "schema check"):
            package(self.job, self.author, self.notes)

    def test_constant_must_match_the_external_predicate(self):
        source = self.author["operations"]["ready"]["claims"]["ExactResponse"]["source"]
        for value in (b"false", b"1"):
            altered = self.notes[source].replace(b"true", value)
            with self.assertRaisesRegex(Rejection, "different constant"):
                package(self.job, self.author, {**self.notes, source: altered})
        with self.assertRaisesRegex(Rejection, "constant declaration"):
            bad = self.notes[source].replace(b": Ready", b": SomethingElse")
            package(self.job, self.author, {**self.notes, source: bad})

    def test_only_named_approved_reviewers(self):
        # These inert records intentionally contain no approvals.
        names = {"verification.txt": b"reviewer=reviewer\n", "execution.txt": b"reviewer=runner\n"}
        pack.reviewers(names, "author", "reviewer", "runner", "owner")
        for args in (
            ("reviewer", "reviewer", "runner", "owner"),
            ("author", "other", "runner", "owner"),
            ("author", "reviewer", "runner", "RUNNER"),
        ):
            with self.assertRaises(Rejection):
                pack.reviewers(names, *args)

    def test_stale_data(self):
        with self.assertRaises(Rejection):
            definitions.assemble(self.job, self.notes, "0" * 64)
        altered = replace(self.job, identity={"different": True})
        with self.assertRaises(Rejection):
            package(altered, self.author, self.notes)
        for key in ("checks.json", "criteria.json", "evidence/materials.json"):
            with self.subTest(key=key):
                inputs = {**self.job.inputs, key: self.job.inputs[key] + b" "}
                with self.assertRaises(Rejection):
                    package(replace(self.job, inputs=inputs), self.author, self.notes)

    def test_refuse_substitution(self):
        for change in (
            lambda v: v.update(publication="other"),
            lambda v: v.update(initial="not available"),
            lambda v: v.update(operations={}),
            lambda v: v["schema"].update(title="other"),
            lambda v: v["schema"].update(models={}),
            lambda v: v["operations"]["ready"].update(units=["absent"]),
            lambda v: v["operations"]["ready"].update(decisions={}),
            lambda v: v["mutation"].update(propertyId="Absent"),
            lambda v: v.update(decision="APPROVE"),
        ):
            data = parse(encode(self.author))
            change(data)
            with self.assertRaises((ValueError, KeyError)):
                package(self.job, data, self.notes)
        for key in ("proofs/Lib.antt", "verification.txt", "extra.json", "clauses/extra.txt"):
            with self.assertRaises(Rejection):
                package(self.job, self.author, {**self.notes, key: b"unrelated"})
        with self.assertRaises(Rejection):
            package(self.job, self.author, {**self.notes, "notes.md": b" "})

    def test_invalid_assignments(self):
        with self.assertRaises(Rejection):
            reference.scalar([0, 2**32])
        with self.assertRaises(Rejection):
            reference.scalar([False, 3])
        self.assertFalse(reference.typed(reference.scalar("u32"), True))
        self.assertFalse(reference.typed(reference.scalar("bool"), 1))
        with self.assertRaises(Rejection):
            pack.reviewers({}, "same", "same", "other", "owner")
        with self.assertRaises(Rejection):
            pack.reviewers({}, "author", "reader", "executor", "owner")

    def test_argument_names_and_no_signing_command(self):
        command = pack.parser()
        arguments = ["inspect", "--source-sha256", "1" * 64]
        for root, key in (("frozen", "freeze"), ("prior", "prior"), ("measurement", "measurement")):
            arguments.extend(["--" + root, "/" + root, "--" + key + "-sha256", "1" * 64])
        args = command.parse_args(arguments)
        self.assertEqual(args.freeze_sha256, "1" * 64)
        self.assertIsNone(args.out)
        self.assertNotIn("seal", command.format_help())

    def test_incomplete_measurement_fails_without_emitting_data(self):
        with tempfile.TemporaryDirectory() as root:
            args = [
                sys.executable,
                "-IB",
                str(HERE / "pack.py"),
                "inspect",
                "--source-sha256",
                "1" * 64,
            ]
            for name, key in (
                ("frozen", "freeze"),
                ("prior", "prior"),
                ("measurement", "measurement"),
            ):
                loc = Path(root) / name
                loc.mkdir()
                (loc / "unrelated.json").write_bytes(b"{}\n")
                args.extend(["--" + name, str(loc), "--" + key + "-sha256", "1" * 64])
            out = Path(root) / "inspection"
            result = subprocess.run(
                [*args, "--out", str(out)], check=False, capture_output=True, timeout=10
            )
            self.assertEqual(result.returncode, 3)
            self.assertEqual(result.stdout, b"")
            self.assertEqual(parse(result.stderr)["status"], "REFUSED")
            self.assertIsNone(parse(result.stderr)["grant"])
            self.assertFalse(out.exists())

    def test_inert_reference_fields(self):
        task = {
            "operations": {
                "peek": {
                    "method": "POST",
                    "template": "/peek/{n}",
                    "decisions": {"yes": "a", "busy": "b"},
                }
            }
        }
        data = {
            "title": "Inert data",
            "version": "0",
            "models": {"Flag": {"flag": "bool"}},
            "examples": {},
            "wire": {},
            "routes": {
                "peek": {
                    "ok": "Flag",
                    "path": {"n": "u32"},
                    "query": {"v": [1, 4]},
                    "examples": {"v": 2},
                }
            },
        }
        examples = {
            "a": {"status": 200, "body": {"flag": False}},
            "b": {"status": 409, "body": {"error": "in_use"}},
        }
        policy = reference.sources(self.job.inputs)
        doc = reference.document_data(data, task, examples, {"peek": ["Inert"]}, policy)
        op = parse(doc)["paths"]["/peek/{n}"]["post"]
        self.assertEqual(op["requestBody"]["content"]["application/json"]["example"], {})
        self.assertEqual(op["responses"]["409"]["description"], "In use")
        self.assertEqual(op["parameters"][0]["in"], "path")
        self.assertEqual(op["parameters"][1]["example"], 2)
        data["routes"]["peek"]["examples"]["v"] = 5
        with self.assertRaisesRegex(Rejection, "parameter"):
            reference.document_data(data, task, examples, {"peek": ["Inert"]}, policy)


if __name__ == "__main__":
    unittest.main()
