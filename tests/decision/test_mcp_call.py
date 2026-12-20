"""Transport and refusal controls only. Never acceptance evidence.

Run python3 -IBS tests/decision/test_mcp_call.py -v. Optionally supply
PROVEN_TRANSPORT_CLI=/absolute/trusted/proven inside the offline bwrap
guest to exercise real stdio discovery and a deliberately ungranted call.
Do not pass an installed SDK, an authority or a participant project.
"""

import io
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).absolute().parent))
import mcp_call as client


def command(mode="modern", tool="describe", fault="TRUSTED_INPUT"):
    return dict(tool=tool, version=mode, projectId="dry", snapshot="f" * 64, arguments={},
                expected=fault, requestedRun=None, previous=None, timeoutSeconds=3)


def denial(fault="TRUSTED_INPUT"):
    code = 3 if fault == "TRUSTED_INPUT" else 6
    diag = dict(code=fault, phase="policy" if code == 3 else "acceptance", severity="error",
                exit=code, facts=["request 27", "kind Storage"] if code == 6 else [],
                message="missing checker trace file" if code == 6 else "protected input changed")
    return dict(exit=code, command="describe", schemaVersion=1, decision=None, projectId=None,
                runId=None, snapshot=None, address=None, port=None, diagnostics=[diag],
                proof=None, elf=None, sha256=None, complete=None, data={}, description=None,
                contracts=[], result="REJECTED", elapsedMs=1, invocationId=None,
                freshness="UNKNOWN", artifacts=[], limitations=[])


def responses(mode):
    hello = dict(protocolVersion=client.LEGACY, supportedVersions=[client.MODERN],
                 capabilities={"tools": {}}, serverInfo={"name": "proven"})
    roster = {"tools": [{"name": "proven_" + name} for name in sorted(client.SUCCESSES)]}
    obj = denial()
    answer = dict(isError=True, structuredContent=obj,
                  content=[{"type": "text", "text": client.encode(obj).decode()}])
    frames = []
    for i, payload in enumerate([hello, roster, answer], 1):
        if mode == "modern":
            payload.update(resultType="complete", _meta={
                client.MCP + "serverInfo": {"name": "proven"}, "dev.proven/schemaVersion": 1})
        frames.append(dict(jsonrpc="2.0", id=i, result=payload))
    return frames


class Observation(unittest.TestCase):
    def test_requests(self):
        project = dict(projectId="approved", snapshot="e" * 64)
        history = dict(project, runId="prior")
        for tool in client.SUCCESSES:
            if tool == "describe":
                expected = {}
            elif tool == "explain":
                expected = dict(history, index=0)
            elif tool in ("contracts", "check", "prove"):
                expected = project
            else:
                expected = history
            with self.subTest(tool=tool):
                run = None if tool in ("check", "prove") else "prior"
                self.assertEqual(client.arguments(tool, run, "approved", "e" * 64), expected)

    def test_exact_fault_and_layer(self):
        for fault, status in (("TRUSTED_INPUT", 3), ("CHECKER_REJECTED", 6)):
            doc = denial(fault)
            self.assertEqual(client.result(doc, command(fault=fault)),
                             dict(code=status, result="REJECTED", runId=None, diagnostic=fault))
            for wrong in ({"exit": 0}, {"result": "READ"}, {"decision": "PASS"}, {"accepted": True},
                          {"proof": "PROVED"}, {"complete": True}, {"elf": "other"},
                          {"diagnostics": []}, {"diagnostics": doc["diagnostics"] * 2},
                          {"data": {"tests": [1]}}, {"command": "other"}):
                with self.assertRaises(ValueError):
                    client.result(doc | wrong, command(fault=fault))
        with self.assertRaises(ValueError):
            client.result(denial(), command(fault=None))
        doc["diagnostics"][0]["message"] = "timeout"
        with self.assertRaises(ValueError):
            client.result(doc, command(fault="CHECKER_REJECTED"))

    def test_previous_publication_is_not_fresh_credit(self):
        op = command(tool="test", fault="CHECKER_REJECTED")
        proof = dict(elf="out/old/bin/native", sha256="d" * 64)
        op.update(requestedRun="old", previous=proof)
        doc = denial(op["expected"]) | proof | dict(proof="PROVED", command="test", runId="old")
        self.assertEqual(client.result(doc, op)["code"], 6)
        for wrong in ({"runId": "other"}, {"elf": "new"}, {"sha256": "e" * 64}):
            with self.assertRaises(ValueError):
                client.result(doc | wrong, op)

    def test_reject_duplicate_and_unterminated(self):
        with self.assertRaises(ValueError):
            client.parse(br'{"code":6,"\u0063ode":0}')
        for data, error in ((b"{}", EOFError), (b"{}\n{}\n", ValueError)):
            read, write = os.pipe()
            with os.fdopen(read, "rb") as source:
                os.write(write, data)
                os.close(write)
                trace = io.BytesIO()
                with self.assertRaises(error):
                    client.frame(source, trace, 1)
                self.assertEqual(trace.getvalue(), data)

    def test_structured_startup(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            stderr = d / "stderr"
            stderr.write_bytes(b"")
            (d / "stdout").write_bytes(client.encode(denial() | {"command": "mcp"}) + b"\n")
            self.assertEqual(client.startup(d, 3, command())["diagnostic"], "TRUSTED_INPUT")
            with self.assertRaises(ValueError):
                client.startup(d, 6, command())
            stderr.write_bytes(b"unexpected detail\n")
            with self.assertRaises(ValueError):
                client.startup(d, 3, command())
            (d / "stdout").write_bytes(b"")
            stderr.write_bytes(b"TRUSTED_INPUT\n")
            with self.assertRaises(ValueError):
                client.startup(d, 3, command())

    def test_parked_after_discovery(self):
        for mode in ("legacy", "modern"):
            sent, client_side = io.BytesIO(), io.BytesIO()
            record = {}
            proc = SimpleNamespace(stdin=client_side, stdout=None)

            def parked():
                self.assertIn("discoveredNs", record)
                self.assertNotIn("callNs", record)
                self.assertNotIn(b"tools/call", sent.getvalue())

            with mock.patch.object(client, "frame", side_effect=responses(mode)):
                reply = client.exchange(proc, command(mode), sent, io.BytesIO(), record, parked)
            self.assertEqual(client.result(reply, command(mode))["code"], 3)
            self.assertEqual(sent.getvalue(), client_side.getvalue())
            packets = list(map(client.parse, sent.getvalue().splitlines()))
            methods = ["server/discover"] if mode == "modern" else [
                "initialize", "notifications/initialized"]
            self.assertEqual([x["method"] for x in packets], methods + ["tools/list", "tools/call"])
            self.assertEqual(packets[-1]["params"]["name"], "proven_describe")

    def test_corrupted_parked_replies(self):
        for bad in ("foreign", "protocol", "text", "duplicate", "false-success"):
            rows = responses("modern")
            if bad == "foreign":
                rows[2]["id"] = 2
            elif bad == "protocol":
                rows[2]["error"] = {"code": -32603}
            elif bad == "text":
                rows[2]["result"]["content"][0]["text"] = "{}"
            elif bad == "duplicate":
                rows[1]["result"]["tools"].append(rows[1]["result"]["tools"][0])
            else:
                rows[2]["result"]["isError"] = False
            with mock.patch.object(client, "frame", side_effect=rows), self.assertRaises(ValueError):
                proc = SimpleNamespace(stdin=io.BytesIO(), stdout=None)
                client.exchange(proc, command(), io.BytesIO(), io.BytesIO(), {})

    def test_host_records_failure(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            with self.assertRaises(ValueError):
                client.invoke(d / "absent", d / "app", {}, d, "unsupported", None, "modern", None)
            self.assertEqual(client.parse((d / "observer.json").read_bytes())["status"], "FAILED")
            with self.assertRaises(ValueError):
                client.invoke(d / "absent", d / "app", {}, d, "describe", None, "modern", None)

    @unittest.skipUnless(os.getenv("PROVEN_TRANSPORT_CLI"), "supply isolated source CLI")
    def test_no_authority_real_stdio(self):
        self.assertEqual([name for _, name in socket.if_nameindex()], ["lo"])
        cli = Path(os.environ["PROVEN_TRANSPORT_CLI"])
        self.assertEqual(cli.resolve(strict=True), cli)
        for mode in ("modern", "legacy"):
            with tempfile.TemporaryDirectory() as tmp, subprocess.Popen(
                    [cli, "mcp"], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE, bufsize=0, cwd=tmp, env={}) as proc:
                try:
                    doc = client.exchange(proc, command(mode), io.BytesIO(), io.BytesIO(), {})
                    self.assertEqual(doc["exit"], 3)
                    self.assertEqual(doc["diagnostics"][0]["code"], "OPERATOR_REQUIRED")
                    with self.assertRaisesRegex(ValueError, "unexpected refusal layer"):
                        client.result(doc, command(mode))
                    proc.stdin.close()
                    self.assertEqual(proc.wait(timeout=5), 0)
                    self.assertEqual(proc.stdout.read() + proc.stderr.read(), b"")
                    self.assertEqual(list(Path(tmp).iterdir()), [])
                finally:
                    if proc.poll() is None:
                        proc.kill()


if __name__ == "__main__":
    unittest.main()
