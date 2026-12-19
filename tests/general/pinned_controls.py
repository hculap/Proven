"""Offline checks for the pinned OAS validator and evidence runner. Never launches a server."""

from __future__ import annotations

import hashlib
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    __package__ = "general"

from wire.response import Mismatch

from .cases import vectors
from .expect import HERE, MANIFEST
from .openapi import validate
from .test_offline import serialized, specimen


class Pinned(unittest.TestCase):
    def test_examples(self):
        for fault in ("overlong-utf8", "float", "missing", "array", "overflow", "extra"):
            doc = specimen()
            op = doc["paths"]["/echo"]["post"]
            data = op["requestBody"]["content"]["application/json"]["example"]
            if fault == "overlong-utf8":
                data["text"] = "é" * 129
            elif fault == "float":
                data["delta"] = 1.0
            elif fault == "missing":
                del data["detail"]["note"]
            elif fault == "array":
                data["samples"] = [0] * 5
            elif fault == "overflow":
                data["counter"] = 2**64
            else:
                reply = op["responses"]["200"]["content"]["application/json"]["examples"]["identity"]["value"]
                reply["extra"] = True
            with self.subTest(fault=fault), self.assertRaises(Mismatch):
                validate(serialized(doc), vectors())

    def test_pinned_structural_validator(self):
        doc = specimen()
        del doc["paths"]["/echo"]["post"]["responses"]["200"]["description"]
        with self.assertRaisesRegex(Mismatch, "pinned validator rejected"):
            validate(serialized(doc), vectors())

    def call_runner(self, oas: Path, logs: Path, expected: int, *args: str) -> dict:
        argv = [sys.executable, "-I", "-B", str(HERE / "run.py"), "--openapi", str(oas),
                "--logs", str(logs), "--run-id", "oracle-control", *args]
        proc = subprocess.run(argv, check=False, capture_output=True, env={}, timeout=20)
        self.assertEqual(proc.returncode, expected, proc.stderr[-2048:])
        report = json.loads(proc.stdout)
        self.assertEqual(report["exit"], expected)
        self.assertEqual(report["proofStatus"], "UNVERIFIED")
        self.assertFalse(report["completeWireCoverage"])
        self.assertFalse((logs / "wire").exists())
        return report

    def test_diagnostic_only_and_reuse(self):
        with tempfile.TemporaryDirectory(dir=HERE) as tmp:
            oas, logs = Path(tmp) / "specimen.json", Path(tmp) / "attempt"
            oas.write_bytes(serialized(specimen()))
            report = self.call_runner(oas, logs, 0, "--oas-only")
            self.assertEqual(report["stage"], "complete")
            self.assertTrue(report["diagnosticOnly"])
            self.assertEqual(report["wire"]["status"], "NOT_RUN")
            self.assertEqual(report["openapi"]["documentExamples"], 2)
            self.assertEqual(report["inputs"]["artifacts/openapi.json"], hashlib.sha256(oas.read_bytes()).hexdigest())
            original = (logs / "general.json").read_bytes()
            self.assertEqual(json.loads(original), report)
            self.call_runner(oas, logs, 3, "--oas-only")
            self.assertEqual((logs / "general.json").read_bytes(), original)

    def test_rejected_schema_and_non_elf(self):
        with tempfile.TemporaryDirectory(dir=HERE) as tmp:
            oas, logs = Path(tmp) / "specimen.json", Path(tmp) / "invalid"
            oas.write_bytes(serialized(specimen()).replace(b'"operationId":"echo"', b'"operationId":"missing"'))
            failure = self.call_runner(oas, logs, 5, "--oas-only")
            self.assertEqual((failure["stage"], failure["status"]), ("openapi", "FAIL"))
            self.assertTrue((logs / failure["logRef"]).is_file())
            oas.write_bytes(serialized(specimen()))
            sha = hashlib.sha256(MANIFEST.read_bytes()).hexdigest()
            rejected = self.call_runner(oas, Path(tmp) / "nonelf", 3, "--elf", str(MANIFEST), "--sha256", sha)
            self.assertEqual((rejected["stage"], rejected["wire"]["status"]), ("wire", "ERROR"))
            self.assertIn("is not a Linux x86-64 ELF", rejected["reason"])


if __name__ == "__main__":
    unittest.main()
