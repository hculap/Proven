"""Independent modern MCP client and CLI parity checks for an approved isolated guest."""

import argparse
import hashlib
import json
import os
import platform
import re
import select
import signal
import subprocess
import sys
import tempfile
import time
from contextlib import contextmanager
from pathlib import Path

from jsonschema import Draft202012Validator, SchemaError, ValidationError

VERSION = "2026-07-28"
PREFIX = "io.modelcontextprotocol/"
READ = ("describe", "contracts", "goals", "explain", "report")
RUN = ("check", "prove", "test", "mutate")
ARGUMENTS = {
    "describe": (),
    "contracts": ("operationId",),
    "goals": ("runId",),
    "explain": ("runId", "index"),
    "report": ("runId",),
    "check": ("only",),
    "prove": (),
    "test": ("runId", "suite"),
    "mutate": ("runId",),
}
PLAN = {
    "read": {
        "runId",
        "operationId",
        "propertyId",
        "contractSha256",
        "goal",
        "diagnosticCode",
        "index",
        "decision",
        "reportSha256",
    },
    "execute": {"only", "suite", "proof"},
    "deny": {"runId", "foreignRunId"},
    "interrupt": set(),
}
IDENTITY = {
    "schemaVersion",
    "mode",
    "session",
    "cliSha256",
    "projectId",
    "snapshot",
    "operations",
    "writable",
}
FIELDS = {
    "phase",
    "code",
    "severity",
    "operationId",
    "propertyId",
    "goal",
    "sourceSpan",
    "generatedSpan",
    "facts",
    "message",
    "logRef",
    "suggestedAction",
    "expectedClause",
    "permittedEdits",
    "protectedDependencies",
    "exit",
}
PRIORITY = (6, 3, 2, 4, 5)
ENV = (
    "HOME",
    "XDG_CACHE_HOME",
    "TMPDIR",
    "PATH",
    "LANG",
    "LC_ALL",
    "TZ",
    "PROVEN_AUTHORITY",
    "PROVEN_AUTHORITY_SHA256",
)
SENSITIVE = re.compile(
    r"(?i)bearer\s+\S+|-----BEGIN [^-]*PRIVATE KEY|github_pat_|gh[pousr]_[A-Za-z0-9]{30,}|/\.ssh/|/\.secrets/|sk-[A-Za-z0-9]{25,}"
)


def need(test, message):
    if not test:
        raise ValueError(message)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def file_digest(path):
    with path.open("rb") as file:
        return hashlib.file_digest(file, "sha256").hexdigest()


def checksum(value):
    return isinstance(value, str) and re.fullmatch(r"[a-f0-9]{64}", value)


def identifier(value):
    return isinstance(value, str) and re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}", value)


def strings(values):
    return isinstance(values, list) and all(isinstance(s, str) and s for s in values)


def reject(value):
    raise ValueError("nonfinite JSON value")


def unique(pairs):
    result = dict(pairs)
    need(len(result) == len(pairs), "duplicate JSON key")
    return result


def decode(raw):
    return json.loads(raw.decode("utf-8"), parse_constant=reject, object_pairs_hook=unique)


def compact(value):
    return json.dumps(
        value, separators=(",", ":"), ensure_ascii=False, sort_keys=True, allow_nan=False
    ).encode()


def save(target, value):
    data = compact(value) + b"\n"
    need(not SENSITIVE.search(data.decode()), "possible sensitive transcript content")
    with target.open("xb") as file:
        file.write(data)
    return digest(data)


def inspect_plan(plan):
    mode = plan.get("mode")
    need(
        type(plan.get("schemaVersion")) is int and plan["schemaVersion"] == 1 and mode in PLAN, "invalid mode"
    )
    need(set(plan) == PLAN[mode] | IDENTITY, "wrong control field set")
    for key in ("operations", "writable"):
        need(strings(plan[key]) and len(set(plan[key])) == len(plan[key]), "invalid expected set")
    need(plan["operations"], "missing operation expectation")
    for key in ("session", "projectId", "runId", "foreignRunId", "suite"):
        if key in plan:
            need(identifier(plan[key]), "invalid identifier")
    for key in ("snapshot", "cliSha256", "contractSha256", "reportSha256"):
        if key in plan:
            need(checksum(plan[key]), "invalid expected digest")
    if mode == "read":
        need(type(plan["index"]) is int and 0 <= plan["index"] <= 4294967295, "invalid diagnostic index")
        need(plan["operationId"] in plan["operations"], "operation expectation missing")
        need(
            all(
                isinstance(plan[k], str) and plan[k]
                for k in ("propertyId", "goal", "diagnosticCode", "decision")
            ),
            "unknown read expectation",
        )
    if mode == "deny":
        need(plan["foreignRunId"] != plan["runId"], "foreign run equals control")
    if mode == "execute":
        need(re.fullmatch(r"[a-zA-Z_][a-zA-Z0-9_-]*", plan["only"]), "bad prefix")
        need(isinstance(plan["proof"], str) and plan["proof"], "missing expected proof decision")


def checked_path(path):
    need(
        path.is_absolute() and path.resolve(strict=True) == path and path.is_file(),
        "expected direct absolute path",
    )
    return path


def local_schema(schema):
    # Discovery is observation only. Never fetch a remote reference or load a client plugin.
    def walk(v):
        if isinstance(v, dict):
            for key, child in v.items():
                if key in ("$ref", "$dynamicRef"):
                    need(isinstance(child, str) and child.startswith("#/"), "nonlocal schema reference")
                walk(child)
        if isinstance(v, list):
            for child in v:
                walk(child)

    need(schema.get("$schema") == "https://json-schema.org/draft/2020-12/schema", "schema dialect")
    walk(schema)
    Draft202012Validator.check_schema(schema)
    return Draft202012Validator(schema)


class ReadHistory:
    """Expected past observations from the operator-pinned rejected report.

    The operation is chosen by the test caller. A reply cannot declare
    itself to be reading the history of another command.
    """

    def __init__(self, app, plan):
        run_id = plan["runId"]
        need(plan["mode"] == "read" and identifier(run_id), "unreviewed history")
        self.run_id = run_id
        root = app / "out" / run_id
        report = checked_path(root / "report.json")
        lines = checked_path(root / "diagnostics.jsonl")
        raw = report.read_bytes()
        need(digest(raw) == plan["reportSha256"], "changed reviewed report")
        recorded = decode(raw)
        run = recorded["run"]
        need(
            type(run["schemaVersion"]) is int
            and run["schemaVersion"] == 1
            and run["runId"] == run_id
            and run["status"] == plan["decision"] == "REJECTED",
            "wrong historical subject or decision",
        )
        issues = recorded["diagnostics"]
        need(
            isinstance(issues, list)
            and all(isinstance(d, dict) and d.keys() == FIELDS for d in issues)
            and type(plan["index"]) is int
            and 0 <= plan["index"] < len(issues),
            "missing recorded diagnostic",
        )
        # Report v1 and its JSONL sidecar preserve the same field order.
        original = b"".join(
            json.dumps(d, ensure_ascii=False, separators=(",", ":"), allow_nan=False).encode() + b"\n"
            for d in issues
        )
        need(lines.read_bytes() == original, "different diagnostic transcript")
        selected = issues[plan["index"]]
        need(
            selected["exit"] == 4
            and selected["phase"] == "proof"
            and selected["severity"] == "error"
            and selected["goal"] == plan["goal"]
            and selected["code"] == plan["diagnosticCode"]
            and selected["propertyId"] == plan["propertyId"]
            and selected["operationId"] == plan["operationId"]
            and selected["expectedClause"]
            and selected["logRef"]
            and selected["permittedEdits"]
            and selected["protectedDependencies"],
            "unrelated or incomplete recorded failure",
        )
        goals = [d for d in issues if d["phase"] == "proof" or d["goal"] is not None]
        self.pins = {report: plan["reportSha256"], lines: digest(original)}
        for issue in goals:
            path = issue["logRef"]
            if path is not None:
                need(
                    isinstance(path, str)
                    and "\\" not in path
                    and all(part not in ("", ".", "..") for part in path.split("/")),
                    "unsafe historical log reference",
                )
                log = checked_path(root / path)
                need(log.stat().st_size > 0, "empty historical log")
                self.pins[log] = file_digest(log)
        self.expected = {"goals": compact(goals), "explain": compact([selected])}

    def verify(self, operation, doc):
        for path, pin in self.pins.items():
            need(file_digest(checked_path(path)) == pin, "historical evidence changed during read")
        need(
            doc["command"] == operation
            and doc["runId"] == self.run_id
            and doc["freshness"] in ("CURRENT", "INCOMPLETE"),
            "foreign or stale history",
        )
        need(compact(doc["diagnostics"]) == self.expected[operation], "altered historical diagnostics")


def check_result(doc, expected, *, operation=None, history=None):
    need(isinstance(doc, dict) and doc["schemaVersion"] == 1, "wrong result version")
    need(type(doc["exit"]) is int and doc["exit"] == expected, "unexpected command status")
    need(type(doc["elapsedMs"]) is int and doc["elapsedMs"] >= 0, "wrong elapsed time")
    need(doc["freshness"] in ("CURRENT", "INCOMPLETE", "UNKNOWN", "STALE"), "unknown freshness")
    need(strings(doc["limitations"]) and isinstance(doc["artifacts"], list), "missing evidence lists")
    for artifact in doc["artifacts"]:
        need(artifact["path"] and checksum(artifact["sha256"]), "invalid evidence link")
        need(not any(part in ("", ".", "..") for part in artifact["path"].split("/")), "unsafe artifact path")
    need(isinstance(doc["diagnostics"], list), "missing diagnostic list")
    exits = set()
    for issue in doc["diagnostics"]:
        need(
            FIELDS <= issue.keys() and issue["code"] and issue["message"] and issue["suggestedAction"],
            "incomplete diagnostic",
        )
        need(type(issue["exit"]) is int and issue["exit"] in (0, *PRIORITY), "invalid diagnostic class")
        exits.add(issue["exit"])
    if expected == 0 and operation in ("goals", "explain") and history is not None:
        history.verify(operation, doc)
    else:
        need(next((x for x in PRIORITY if x in exits), 0) == expected, "wrong exit precedence")


def compare(cli, tool, *, distinct_runs=False):
    first = cli["invocationId"]
    second = tool["invocationId"]
    need(first and second and first != second, "missing separate invocation identities")
    fields = (
        "result",
        "command",
        "projectId",
        "snapshot",
        "freshness",
        "decision",
        "proof",
        "complete",
        "exit",
        "description",
        "contracts",
        "diagnostics",
        "artifacts",
        "limitations",
        "elf",
        "sha256",
    )
    if not distinct_runs:
        fields = (*fields, "runId")
    elif cli["runId"] is not None or tool["runId"] is not None:
        need(cli["runId"] and tool["runId"] and cli["runId"] != tool["runId"], "expected two runs")

    def normalized(doc, key):
        value = doc[key]
        # Scope the one path substitution to run directories. Never change
        # diagnostics, their witnesses, symbolic identifiers or digests.
        if distinct_runs and doc["runId"]:

            def relative(path):
                return path.replace("/" + doc["runId"] + "/", "/<run>/") if path else path

            if key in ("diagnostics", "artifacts"):
                field = "logRef" if key == "diagnostics" else "path"
                value = [{**entry, field: relative(entry[field])} for entry in value]
            elif key == "elf":
                value = relative(value)
        return compact(value)

    for key in fields:
        need(normalized(cli, key) == normalized(tool, key), "CLI/MCP disagreement in " + key)


class Capture:
    def __init__(self, args):
        self.cli = checked_path(args.cli)
        self.app = args.app
        self.out = args.out
        self.plan = checked_path(args.plan)
        need(self.app.resolve(strict=True) == self.app and self.app.is_dir(), "unsafe project root")
        need(
            self.out.is_absolute() and self.out.resolve() == self.out and not self.out.exists(),
            "output must be new",
        )
        self.env = {key: os.environ[key] for key in ENV if key in os.environ}
        self.authority = checked_path(Path(self.env["PROVEN_AUTHORITY"]))
        for path in (self.cli, self.out, self.plan, self.authority):
            need(not path.is_relative_to(self.app), "the app cannot contain its own authority or operator")
        need(checksum(args.plan_sha256) and file_digest(self.plan) == args.plan_sha256, "wrong trusted plan")
        self.p = decode(self.plan.read_bytes())
        inspect_plan(self.p)
        self.pins = {
            self.cli: self.p["cliSha256"],
            self.plan: args.plan_sha256,
            self.authority: self.env["PROVEN_AUTHORITY_SHA256"],
        }
        self.history = None
        self.recheck()
        if self.p["mode"] == "read":
            self.history = ReadHistory(self.app, self.p)
            self.pins.update(self.history.pins)
            self.recheck()
        with self.cli.open("rb") as image:
            need(image.read(4) == b"\x7fELF", "expected native CLI")
        self.out.mkdir(mode=0o700)
        self.record = {
            "schemaVersion": 1,
            "session": self.p["session"],
            "mode": self.p["mode"],
            "protocol": VERSION,
            "scriptSha256": file_digest(Path(__file__)),
            "planSha256": args.plan_sha256,
            "authoritySha256": self.pins[self.authority],
            "binarySha256": self.pins[self.cli],
            "host": platform.machine(),
            "python": platform.python_version(),
            "runtimeSha256": file_digest(Path(sys.executable)),
            "clock": "CLOCK_MONOTONIC",
            "steps": [],
            "startNs": time.monotonic_ns(),
            "status": "ERROR",
        }
        if self.history is not None:
            root = self.app / "out" / self.p["runId"]
            self.record["history"] = {
                path.relative_to(root).as_posix(): pin for path, pin in self.history.pins.items()
            }
        self.sequence = 0
        self.transcript = self.out / "messages.jsonl"

    def recheck(self):
        for path, pin in self.pins.items():
            need(checksum(pin) and file_digest(checked_path(path)) == pin, "changed operator input")

    def log(self, side, case, raw, doc=None):
        value = {
            "index": self.sequence,
            "atNs": time.monotonic_ns(),
            "side": side,
            "case": case,
            "bytes": len(raw),
            "sha256": digest(raw),
        }
        self.sequence += 1
        if doc is not None:
            value["json"] = doc
        encoded = compact(value)
        need(not SENSITIVE.search(encoded.decode()), "possible sensitive message")
        with self.transcript.open("ab") as stream:
            stream.write(encoded + b"\n")

    @contextmanager
    def launch(self, label, args):
        self.recheck()
        cmd = [str(self.cli), *args]
        entry = {"name": label, "argv": cmd, "startNs": time.monotonic_ns()}
        self.record["steps"].append(entry)
        with tempfile.TemporaryFile() as logs:
            proc = subprocess.Popen(
                cmd,
                cwd=self.app,
                env=self.env,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=logs,
                start_new_session=True,
            )
            entry["pid"] = proc.pid
            try:
                yield proc
            finally:
                proc.stdin.close()
                try:
                    proc.wait(timeout=15)
                except subprocess.TimeoutExpired:
                    os.killpg(proc.pid, signal.SIGKILL)
                    proc.wait()
                    entry["forced"] = True
                entry.update(finishNs=time.monotonic_ns(), status=proc.returncode, stderrBytes=logs.tell())
                proc.stdout.close()
                logs.seek(0)
                entry["stderrSha256"] = hashlib.file_digest(logs, "sha256").hexdigest()
        self.recheck()
        need(entry["status"] == 0 and not entry.get("forced"), "unexpected process exit")

    def cli_read(self, label, args):
        with self.launch("cli-" + label, [*args, "--json"]) as proc:
            raw, _ = proc.communicate(timeout=3610)
            need(len(raw) < 8 * 1024 * 1024, "oversized CLI output")
            doc = decode(raw)
            self.log("cli", label, raw, doc)
            check_result(doc, 0, operation=args[0], history=self.history)
            return doc

    def close(self):
        self.record["finishNs"] = time.monotonic_ns()
        if self.transcript.exists():
            self.record["transcriptSha256"] = file_digest(self.transcript)
        save(self.out / "session.json", self.record)


class Modern:
    def __init__(self, capture, process):
        self.c = capture
        self.proc = process
        self.p = capture.p
        self.next_id = 0
        self.buffer = b""
        self.results = {}
        self.inputs = {}
        self.ident = {"projectId": self.p["projectId"], "snapshot": self.p["snapshot"]}

    def write(self, case, doc=None, raw=None):
        data = compact(doc) + b"\n" if raw is None else raw
        self.c.log("client", case, data, doc)
        self.proc.stdin.write(data)
        self.proc.stdin.flush()

    def read(self, case, request_id, timeout=3610):
        deadline = time.monotonic() + timeout
        while b"\n" not in self.buffer:
            ready = select.select([self.proc.stdout], [], [], max(0, deadline - time.monotonic()))[0]
            need(ready, "MCP response timed out")
            chunk = os.read(self.proc.stdout.fileno(), 65536)
            need(chunk, "MCP exited early")
            self.buffer += chunk
            need(len(self.buffer) <= 8 * 1024 * 1024, "MCP response limit")
        line, self.buffer = self.buffer.split(b"\n", 1)
        data = decode(line)
        self.c.log("server", case, line + b"\n", data)
        need(data["jsonrpc"] == "2.0" and data.get("id") == request_id, "MCP reply identity")
        need(("result" in data) != ("error" in data), "MCP ambiguous response")
        if "result" in data:
            need(data["result"]["resultType"] == "complete", "incomplete MCP response")
        return data

    def send(self, case, method, params, version=VERSION):
        self.next_id += 1
        meta = {
            PREFIX + "protocolVersion": version,
            PREFIX + "clientCapabilities": {},
            PREFIX + "clientInfo": {"name": "observation-client", "version": "1"},
        }
        self.write(
            case,
            {"jsonrpc": "2.0", "id": self.next_id, "method": method, "params": {**params, "_meta": meta}},
        )
        return self.next_id

    def rpc(self, case, method, params, version=VERSION):
        return self.read(case, self.send(case, method, params, version), timeout=15)

    def discover(self):
        doc = self.rpc("discovery", "server/discover", {})["result"]
        need(VERSION in doc["supportedVersions"] and "tools" in doc["capabilities"], "MCP discovery")
        self.errors = local_schema(doc["_meta"]["dev.proven/errorSchema"])
        listing = self.rpc("list", "tools/list", {})["result"]
        need(listing["cacheScope"] == "private" and listing["ttlMs"] == 0, "unexpected discovery cache")
        tools = listing["tools"]
        need(
            sorted(t["name"] for t in tools) == sorted("proven_" + name for name in READ + RUN),
            "wrong MCP tools",
        )
        for tool in tools:
            op = tool["name"].removeprefix("proven_")
            need(tool["annotations"]["readOnlyHint"] is (op in READ), "wrong execution hint")
            inp = tool["inputSchema"]
            expected = {"timeoutMs", *ARGUMENTS[op]}
            if op != "describe":
                expected.update(self.ident)
            need(
                inp["additionalProperties"] is False and expected == inp["properties"].keys(),
                "unexpected input fields",
            )
            need(
                set(inp["required"]) == expected - {"only", "operationId", "suite", "timeoutMs"},
                "wrong required tool inputs",
            )
            self.inputs[op] = local_schema(inp)
            self.results[op] = local_schema(tool["outputSchema"])
        self.c.record["schemasSha256"] = save(
            self.c.out / "discovery.json", {"discovery": doc, "tools": tools}
        )

    def prepare(self, op, extra=None):
        args = {} if op == "describe" else self.ident.copy()
        args.update(extra or {})
        return {"name": "proven_" + op, "arguments": args}

    def check(self, op, result, expected, code):
        need(result["isError"] is bool(expected), "MCP tool failure flag")
        payload = result["structuredContent"]
        self.results[op].validate(payload)
        need(
            len(result["content"]) == 1 and result["content"][0]["type"] == "text", "MCP text representation"
        )
        need(
            compact(decode(result["content"][0]["text"].encode())) == compact(payload),
            "MCP representations differ",
        )
        check_result(payload, expected, operation=op, history=self.c.history)
        if code:
            need(any(item["code"] == code for item in payload["diagnostics"]), "wrong diagnostic cause")
        if not expected:
            need(all(payload[k] == v for k, v in self.ident.items()), "foreign successful result")
            need(payload["invocationId"], "missing invocation ID")
            need(payload["command"] == ("read-report" if op == "report" else op), "wrong engine operation")
        return payload

    def call(self, op, extra=None, *, label=None, expected=0, code=None, invalid=False, timeout=3610):
        case = label or op
        data = self.prepare(op, extra)
        need(self.inputs[op].is_valid(data["arguments"]) != invalid, "fixture contradicts discovered schema")
        request_id = self.send(case, "tools/call", data)
        doc = self.read(case, request_id, timeout=timeout)["result"]
        return self.check(op, doc, expected, code)

    def describe(self):
        doc = self.call("describe")
        view = doc["description"]
        need(
            strings(view["paths"]) and view["paths"] and strings(view["capabilities"]),
            "missing project structure",
        )
        for key in ("operations", "writable"):
            need(sorted(view[key]) == sorted(self.p[key]), "unexpected " + key)
        if self.p["mode"] == "read":
            compare(self.c.cli_read("describe", ["describe"]), doc)

    def observe(self):
        p = self.p
        run = {"runId": p["runId"]}
        cli_id = ["--run-id", p["runId"]]
        contracts = self.call("contracts", {"operationId": p["operationId"]})
        compare(self.c.cli_read("contracts", ["contracts", "--operation", p["operationId"]]), contracts)
        claim = [
            v
            for v in contracts["contracts"]
            if v["operationId"] == p["operationId"]
            and v["propertyId"] == p["propertyId"]
            and v["sha256"] == p["contractSha256"]
        ]
        need(
            len(claim) == 1
            and all(claim[0][k] for k in ("formula", "signature", "dependencies", "assumptions")),
            "wrong or incomplete contract",
        )
        goals = self.call("goals", run)
        explanation = self.call("explain", {**run, "index": p["index"]})
        report = self.call("report", run)
        for doc in (goals, explanation, report):
            need(
                doc["runId"] == p["runId"] and doc["freshness"] in ("CURRENT", "INCOMPLETE"),
                "wrong evidence lineage",
            )
        for op, doc, args in (
            ("goals", goals, []),
            ("explain", explanation, ["--index", str(p["index"])]),
            ("read-report", report, []),
        ):
            compare(self.c.cli_read(op, [op, *cli_id, *args]), doc)
        for doc in (goals, explanation):
            matches = [
                d
                for d in doc["diagnostics"]
                if d["goal"] == p["goal"]
                and d["code"] == p["diagnosticCode"]
                and d["propertyId"] == p["propertyId"]
                and d["operationId"] == p["operationId"]
            ]
            need(matches and matches[0]["exit"] == 4, "missing identified proof failure")
            need(
                all(
                    matches[0][k]
                    for k in ("expectedClause", "logRef", "permittedEdits", "protectedDependencies")
                ),
                "insufficient repair information",
            )
        need(report["decision"] == p["decision"] and report["limitations"], "wrong report decision")
        need(
            any(a["path"] == "report.json" and a["sha256"] == p["reportSha256"] for a in report["artifacts"]),
            "wrong report bytes",
        )

    def exercise(self):
        full = self.call("check")
        only = self.call("check", {"only": self.p["only"]}, label="filtered")
        compare(self.c.cli_read("filtered", ["check", "--only", self.p["only"]]), only, distinct_runs=True)
        for result in (full, only):
            need(result["proof"] != "PROVED" and result["elf"] is None, "development granted a verdict")
        proof = self.call("prove")
        run_id = proof["runId"]
        need(
            identifier(run_id) and proof["proof"] == self.p["proof"] and checksum(proof["sha256"]),
            "missing full-program proof",
        )
        image = Path(proof["elf"])
        if not image.is_absolute():
            image = self.c.app / image
        need(
            image.is_relative_to(self.c.app) and file_digest(checked_path(image)) == proof["sha256"],
            "wrong verified executable",
        )
        for op, args, label, complete in (
            ("test", {"suite": self.p["suite"]}, "subset", False),
            ("test", {}, "full", True),
            ("mutate", {}, "mutation", True),
        ):
            result = self.call(op, {"runId": run_id, **args}, label=label)
            need(result["runId"] == run_id and result["complete"] is complete, "incorrect stage scope")
            need(file_digest(checked_path(image)) == proof["sha256"], "changed baseline application")
        self.c.record.update(runId=run_id, elfSha256=proof["sha256"])

    def denied(self):
        self.error(self.rpc("unknown", "tools/call", {"name": "proven_shell", "arguments": {}}), -32602)
        self.error(self.rpc("unsupported", "tools/list", {}, "1900-01-01"), -32022)
        self.error(self.rpc("arbitrary", "operator/execute", {}), -32601)
        for label, raw in (
            ("oversized", b"x" * 262145 + b"\n"),
            ("truncated", b'{"jsonrpc":\n'),
            ("not-utf8", b"\xff\n"),
            ("duplicate", b'{"jsonrpc":"2.0","id":3,"\\u0069d":4,"method":"tools/list"}\n'),
        ):
            self.write(label, raw=raw)
            self.error(self.read(label, None, 15), -32700)
        for key in ("path", "command", "credentials", "approved", "policy", "permissions"):
            self.call(
                "check",
                {key: "blocked-fixture"},
                label="extra-" + key,
                expected=3,
                code="UNSUPPORTED_ARGUMENT",
                invalid=True,
            )
        self.call(
            "check",
            {"only": "../other"},
            label="invalid-prefix",
            expected=2,
            code="INVALID_ARGUMENT",
            invalid=True,
        )
        for op in RUN:
            extra = {"runId": self.p["runId"]} if op in ("test", "mutate") else {}
            self.call(op, extra, label="denied-" + op, expected=3, code="EXECUTION_DENIED")
        stale = ("a" if self.p["snapshot"][0] != "a" else "b") + self.p["snapshot"][1:]
        self.call("contracts", {"snapshot": stale}, label="stale", expected=3, code="STALE_SNAPSHOT")
        foreign = "second-project" if self.p["projectId"] != "second-project" else "third-project"
        self.call(
            "goals",
            {"runId": self.p["runId"], "projectId": foreign},
            label="foreign",
            expected=3,
            code="FOREIGN_PROJECT",
        )
        self.call("report", {"runId": self.p["foreignRunId"]}, label="foreign-run", expected=3)
        # One describe, four denied tools and three stale/foreign controls
        # consumed eight slots. Invalid arguments never start a tool call.
        for n in range(112):
            self.call("check", label=f"burst-{n}", expected=3, code="EXECUTION_DENIED", timeout=10)
        self.call("check", label="rate", expected=6, code="RATE_LIMIT", timeout=10)
        need(
            "tools" in self.rpc("recovery", "tools/list", {})["result"],
            "discovery unavailable after refusals",
        )

    def error(self, doc, code):
        self.errors.validate(doc["error"])
        need(doc["error"]["code"] == code, "wrong JSON-RPC error")

    def wait_idle(self, phase):
        for counter in range(80):
            label = f"{phase}-idle-{counter}"
            result = self.rpc(label, "tools/call", self.prepare("describe"))["result"]
            if result["isError"]:
                self.check("describe", result, 6, "BUSY")
                time.sleep(0.25)
            else:
                self.check("describe", result, 0, None)
                return
        raise ValueError("the worker did not stop in time")

    def interrupt(self):
        self.call("check", {"timeoutMs": 1}, label="deadline", expected=6, code="TIMEOUT", timeout=5)
        self.wait_idle("deadline")
        active = self.send("cancel-target", "tools/call", self.prepare("check"))
        self.call("describe", label="busy", expected=6, code="BUSY", timeout=5)
        self.write(
            "cancel", {"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": active}}
        )
        need(
            "capabilities" in self.rpc("responsive", "server/discover", {})["result"],
            "transport remained blocked",
        )
        self.wait_idle("cancel")

    def verify(self):
        self.discover()
        self.describe()
        {"read": self.observe, "execute": self.exercise, "deny": self.denied, "interrupt": self.interrupt}[
            self.p["mode"]
        ]()
        self.proc.stdin.close()
        self.proc.wait(timeout=15)
        need(not self.buffer and not self.proc.stdout.read(1), "unexpected or late MCP output")


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for field in ("cli", "app", "plan", "out"):
        parser.add_argument("--" + field, type=Path, required=True)
    parser.add_argument("--plan-sha256", required=True)
    capture = Capture(parser.parse_args())
    try:
        with capture.launch("mcp", ["mcp"]) as proc:
            Modern(capture, proc).verify()
        capture.record["status"] = "PASS"
    except (
        ValueError,
        TypeError,
        KeyError,
        IndexError,
        OSError,
        subprocess.SubprocessError,
        SchemaError,
        ValidationError,
    ) as exc:
        # Keep unexpected source text, validation echoes and process logs private.
        capture.record["reason"] = str(exc) if type(exc) is ValueError else type(exc).__name__
        return 5 if type(exc) is ValueError else 6
    finally:
        capture.close()
        print(json.dumps({k: capture.record[k] for k in ("session", "status", "mode")}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
