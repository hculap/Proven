"""Offline self-tests of expectation data and failure detectors. No product verdict."""

import json
import os
import socket
import subprocess
import sys
import tempfile
import tomllib
import unittest
from pathlib import Path
from unittest.mock import patch

if not __package__:  # Direct invocation under python3 -I -B.
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    __package__ = "contract"

from . import Stale, cases, controller_run_id, generation, openapi

HERE = Path(__file__).resolve().parent
BASE = (HERE / "reference/base.openapi.json").read_bytes()
EXTENSION = (HERE / "reference/extension.openapi.json").read_bytes()


class SpecimenChecks(unittest.TestCase):
    def test_lock(self):
        pins = openapi.checked_dependencies()["versions"]
        self.assertEqual(pins["openapi-spec-validator"], "0.9.0")
        self.assertEqual(pins["jsonschema"], "4.26.0")

    def test_review_documents(self):
        with patch.object(socket.socket, "connect", side_effect=AssertionError("network use")):
            base = openapi.check_document(BASE, "base")
            extension = openapi.check_document(EXTENSION, "extension")
        self.assertEqual(set(base), {"health", "reserve", "get_inventory"})
        self.assertEqual(set(extension), {*base, "can_reserve"})
        for name in base:
            self.assertEqual(base[name], extension[name])
        for raw, profile in ((BASE, "extension"), (EXTENSION, "base")):
            with self.assertRaises(openapi.ContractError):
                openapi.check_document(raw, profile)

    def test_serialization(self):
        for bad in (
            b"\xef\xbb\xbf" + BASE,
            BASE[:-1],
            BASE + b"\n",
            BASE.replace(b"{", b"{ ", 1),
            BASE.replace(b'"openapi":"3.1.0"', b'"openapi":"3.1.0","openapi":"3.1.0"'),
            BASE.replace(b'"minimum":0', b'"minimum":NaN', 1),
        ):
            with self.assertRaises(openapi.ContractError):
                openapi.check_document(bad, "base")

    def test_external_references_rejected_before_io(self):
        for target in ("https://invalid.example/spec", "file:///missing", "../model.json", "#/other"):
            altered = BASE.replace(b"#/components/schemas/Item", target.encode())
            with (
                patch.object(socket.socket, "connect", side_effect=AssertionError("network use")),
                self.assertRaisesRegex(openapi.ContractError, "unexpected schema reference"),
            ):
                openapi.check_document(altered, "base")

    def test_wrong_semantics(self):
        # Includes OAS-valid edits which the structural validator alone cannot detect.
        cases_by_name = {
            "unknown-path": lambda d: d["paths"].update({"/openapi.json": {}}),
            "missing-operation": lambda d: d["paths"].pop("/health"),
            "wrong-method": lambda d: d["paths"]["/health"].update(post=d["paths"]["/health"].pop("get")),
            "wrong-operation-id": lambda d: d["paths"]["/health"]["get"].update(operationId="ping"),
            "missing-error": lambda d: d["paths"]["/health"]["get"]["responses"].pop("431"),
            "body-optional": lambda d: d["paths"]["/reservations"]["post"]["requestBody"].update(
                required=False
            ),
            "additional-field": lambda d: d["components"]["schemas"]["Request"].update(
                additionalProperties=True
            ),
            "id-too-wide": lambda d: d["components"]["schemas"]["Item"]["properties"]["id"].update(
                maximum=65536
            ),
            "missing-required": lambda d: d["components"]["schemas"]["Receipt"]["required"].remove(
                "reserved"
            ),
            "post-400-only-one": lambda d: d["paths"]["/reservations"]["post"]["responses"]["400"]["content"][
                "application/json"
            ]["schema"]["properties"]["error"]["enum"].pop(),
            "false-receipt": lambda d: d["paths"]["/reservations"]["post"]["responses"]["200"]["content"][
                "application/json"
            ]["example"].update(available=10),
            "id-boolean": lambda d: d["paths"]["/inventory/{id}"]["get"]["parameters"][0].update(
                example=True
            ),
            "wrong-claim": lambda d: d["paths"]["/reservations"]["post"]["x-proven-contract-ids"].remove(
                "V03"
            ),
            "wrong-limit": lambda d: d["x-proven-wire-profile"]["limits"].update(headerBytes=8193),
            "missing-lexical-rule": lambda d: d["x-proven-wire-profile"].pop("body"),
            "missing-routing-code": lambda d: d["x-proven-wire-profile"]["preDispatchErrors"].pop("405"),
        }
        for name, change in cases_by_name.items():
            with self.subTest(case=name):
                doc = json.loads(BASE)
                change(doc)
                with self.assertRaises(openapi.ContractError):
                    openapi.check_document(openapi.canonical(doc), "base")

    def test_extension_uses_a_required_query(self):
        doc = json.loads(EXTENSION)
        query = doc["paths"]["/inventory/{id}/can-reserve"]["get"]["parameters"][1]
        query["required"] = False
        with self.assertRaises(openapi.ContractError):
            openapi.check_document(openapi.canonical(doc), "extension")

    def test_standard_validator_runs(self):
        bad = json.loads(BASE)
        # This is an OpenAPI violation outside our domain comparison.
        del bad["paths"]["/health"]["get"]["responses"]["200"]["description"]
        with self.assertRaisesRegex(openapi.ContractError, "schema validation"):
            openapi.check_document(openapi.canonical(bad), "base")

    def test_manual_edit_controls(self):
        for profile, raw in (("base", BASE), ("extension", EXTENSION)):
            trials = openapi.tamper_checks(raw, raw, profile)
            self.assertIn("Receipt schema", trials["range"]["rejection"])
            self.assertIn("reference differs", trials["description"]["rejection"])

    def test_each_artifact_checked(self):
        files = dict.fromkeys(("document", "reference", "embedded", "httpBody"), BASE)
        for key in ("reference", "embedded", "httpBody"):
            with self.assertRaisesRegex(openapi.ContractError, key + " differs"):
                openapi.check_bundle({"profile": "base"}, {**files, key: BASE[:-1]})

    def test_cli_rejects_repeated_evidence(self):
        args = [
            sys.executable,
            "-I",
            "-B",
            str(HERE / "openapi.py"),
            "--profile",
            "base",
            "--run-id",
            "alias-control",
        ]
        for flag in ("--document", "--reference", "--embedded", "--http-body"):
            args.extend([flag, str(HERE / "reference/base.openapi.json")])
        process = subprocess.run(args, capture_output=True, check=False, timeout=10, env={})
        self.assertEqual(process.returncode, 3, process.stderr)
        self.assertIn("independent origin", json.loads(process.stdout)["reason"])

    def test_wire_provenance(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp)
            body = path / "T06/openapi.http.json"
            report = {"runId": "current", "profile": "base"}
            with self.assertRaisesRegex(Stale, "missing independent"):
                openapi.wire_identity(body, report, BASE)
            (path / "wire.json").write_text('{"runId":"stale"}', encoding="utf-8")
            with self.assertRaisesRegex(Stale, "different inputs"):
                openapi.wire_identity(body, report, BASE)
            (path / "wire.json").write_text('{"runId":"current","profile":"extension"}', encoding="utf-8")
            with self.assertRaisesRegex(Stale, "different inputs"):
                openapi.wire_identity(body, report, BASE)

    def test_controller_id(self):
        with patch.dict(os.environ, {}, clear=True):
            for bad in (None, "", "..", "/tmp/r", "a/b"):
                with self.assertRaises(Stale):
                    controller_run_id(bad)
            self.assertEqual(controller_run_id("r1"), "r1")
            os.environ["PROVEN_RUN_ID"] = "r1"
            self.assertEqual(controller_run_id(None), "r1")
            with self.assertRaises(Stale):
                controller_run_id("r2")


class GenerationChecks(unittest.TestCase):
    def test_quantity_evidence_needs_changed_source(self):
        base = "let maximum = 1_000_000;"
        marker = str(cases.RANGE_MARKER)
        changed = f"let maximum = {marker};"
        self.assertEqual(list(generation.numeric_replacements(base, changed, ".rt")), [1])
        for text in (f"// {changed}", f'let example = "{marker}";', f"let unrelated = {marker};"):
            self.assertFalse(list(generation.numeric_replacements(base, text, ".rt")))
        original = "Valid q = q ≤ 1000000"
        self.assertEqual(
            list(generation.numeric_replacements(original, f"Valid q = q ≤ {marker}", ".antt")), [1]
        )
        self.assertFalse(
            list(generation.numeric_replacements(original, f"-- Valid q = q ≤ {marker}", ".antt"))
        )

    def test_order_and_ranges(self):
        for profile in ("base", "extension"):
            source = cases.manifest(profile)
            expected = tomllib.loads(source)
            reordered = cases.reorder(source)
            self.assertNotEqual(source, reordered)
            self.assertEqual(expected, tomllib.loads(reordered))
            expected["scalar"]["Quantity"]["max"] = cases.RANGE_MARKER
            self.assertEqual(expected, tomllib.loads(cases.with_quantity_change(source)))

    def test_fixture_corpus(self):
        for profile in ("base", "extension"):
            witnesses = list(cases.cases(profile))
            names = {case.name for case in witnesses}
            self.assertEqual(len(names), len(witnesses))
            self.assertEqual({c.phase for c in witnesses if not c.exit_code}, set(cases.PHASE_FILE))
            self.assertEqual({c.phase for c in witnesses if c.exit_code}, set(cases.PHASE_FILE))
            self.assertEqual("query-type" in names, profile == "extension")
            for case in witnesses:
                with self.subTest(profile=profile, case=case.name):
                    actual = case.files[cases.PHASE_FILE[case.phase]]
                    if case.exit_code:
                        self.assertTrue(case.lines)
                        self.assertTrue(all(0 < line <= len(actual.split("\n")) for line in case.lines))
                    if case.phase != "declaration":
                        continue
                    if case.name in {"duplicate-id", "expression"}:
                        with self.assertRaises(tomllib.TOMLDecodeError):
                            tomllib.loads(actual)
                    else:
                        # A semantic fixture must reach checks beyond TOML parsing.
                        parsed = tomllib.loads(actual)
                        if case.exit_code:
                            expected = tomllib.loads(cases.manifest(profile))
                            # Python considers True, 1 and 1.0 equal. TOML types matter.
                            self.assertNotEqual(openapi.canonical(parsed), openapi.canonical(expected))

    def test_span_anchor(self):
        case = next(c for c in cases.cases("base") if c.name == "unsupported-scalar")
        line = case.lines[0]
        span = {"path": "api.toml", "line": line, "column": 1, "endLine": line, "endColumn": 2}
        data = dict.fromkeys(generation.DIAGNOSTIC_FIELDS)
        data.update(
            phase="declaration", code="BAD_TYPE", severity="error", sourceSpan=span, message="not u32"
        )
        self.assertTrue(generation.diagnostic_keys(case, {"diagnostics": [data]}))
        for bad in (
            None,
            {**span, "path": "../api.toml"},
            {**span, "column": 0},
            {**span, "line": 1, "endLine": 1},
            {**span, "line": 1, "endLine": len(case.files["api.toml"].splitlines())},
            {**span, "endColumn": 100000},
        ):
            with self.assertRaises(openapi.ContractError):
                generation.diagnostic_keys(case, {"diagnostics": [{**data, "sourceSpan": bad}]})
        with self.assertRaises(openapi.ContractError):
            generation.diagnostic_keys(case, {"diagnostics": []})

    def test_file_additions_and_deletions(self):
        files = {"ir.json": "0", "openapi.json": "1"}
        for changed in ({}, {"ir.json": "0"}, {**files, "new": "2"}, {**files, "ir.json": "3"}):
            with self.assertRaises(openapi.ContractError):
                generation.compare(files, changed)

    def test_tool_error_cannot_count_as_rejection(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            app = root / "app"
            app.mkdir()
            (app / "api.toml").write_text(cases.manifest("base"), encoding="utf-8")
            cmd = [
                sys.executable,
                "-I",
                "-B",
                str(HERE / "generation.py"),
                "--run-id",
                "fault-control",
                "--profile",
                "base",
                "--app",
                str(app),
                "--logs",
                str(root / "logs"),
                "--",
                sys.executable,
                "-I",
                "-c",
                "raise SystemExit(6)",
            ]
            process = subprocess.run(cmd, capture_output=True, check=False, timeout=10, env={})
            self.assertEqual(process.returncode, 6, process.stderr)
            report = json.loads(process.stdout)
            self.assertEqual(report["status"], "ERROR")
            record = json.loads((root / "logs/identical/1/process.json").read_bytes())
            self.assertEqual(record["exit"], 6)
            self.assertEqual(record["runId"], "fault-control")
            self.assertFalse(report["cases"])


if __name__ == "__main__":
    unittest.main()
