"""Exact native CLI and modern MCP calls for the installed SDK, without an external grant."""

import os
import signal
import subprocess
import time
from pathlib import Path

from tests.decision import mcp_call as mcp
from toolchain.cli.prepare import put, require, sha
from toolchain.decision_controls.subject import save

CLI = Path("/sdk/bin/proven")
ENV = {
    "HOME": "/work/guest/home",
    "XDG_CACHE_HOME": "/work/cache",
    "PATH": "/usr/bin:/bin",
    "LANG": "C.UTF-8",
    "TZ": "UTC",
}
CLI_ROLES = {
    "new": ("CREATED", "authorize"),
    "check": ("CHECKED", "authorize"),
    "prove": ("PROVED", "authorize prove"),
    "test": ("TESTED", "authorize prove"),
    "mutate": ("MUTATIONS_CHECKED", "authorize prove"),
    "strict": ("REPORTED", "prove strict"),
}
READ = {"describe": "describe", "read-report": "report"}
PARSER = {"check-help": ["check", "--help"], "bad-flag": ["check", "--strict"]}


def invocation(operation, app, run):
    """Fixed command vocabulary. No caller-supplied flags or SDK overrides."""
    uses_run = operation in {"test", "mutate", "strict", "read-report"}
    require(
        operation in CLI_ROLES or operation in READ or operation in PARSER, "unrecognized operation"
    )
    require(
        (uses_run and isinstance(run, str) and mcp.ID.fullmatch(run))
        or (not uses_run and run is None),
        "wrong run argument",
    )
    if operation in READ:
        return [str(CLI), "mcp"], app
    args = {
        **PARSER,
        "new": ["new", app.name],
        "prove": ["prove", "--strict"],
        "strict": ["report", "--strict"],
    }.get(operation, [operation])
    if uses_run:
        args += ["--run-id", run]
    return [str(CLI), *args, "--json"], app.parent if operation == "new" else app


def expected_stderr(app, op, reply):
    if op != "check" or reply["exit"]:
        return b""
    # A .dev terminal notice must come from the corresponding Bazel log.
    run = reply["runId"]
    require(mcp.ID.fullmatch(run), "unbound check")
    root = app / "out" / run / "check/link"
    marker = b"INFO: Running command line: bazel-bin/app/hello.dev"
    actual = b""
    for row in reply["data"]["development"]["attempts"]:
        path = root / row["logRef"]
        require(path.resolve(strict=True) == path and path.is_relative_to(root), "foreign log")
        if marker in path.read_bytes().splitlines():
            actual += marker + b"\n"
    return actual


def parser_response(doc, op):
    require(
        doc.keys() == mcp.FIELDS
        and doc["schemaVersion"] == 1
        and all(
            doc[key] is None
            for key in (
                "runId",
                "snapshot",
                "invocationId",
                "projectId",
                "elf",
                "sha256",
                "proof",
                "decision",
                "complete",
            )
        )
        and not doc["artifacts"],
        "project was opened by a parser-only command",
    )
    if op == "check-help":
        require(
            (doc["command"], doc["exit"], doc["result"]) == ("help", 0, "HELP")
            and doc["data"]["help"].startswith("proven check ")
            and not doc["diagnostics"],
            "help did not bypass the installed project",
        )
    else:
        (issue,) = doc["diagnostics"]
        require(
            op == "bad-flag"
            and (doc["command"], doc["exit"], doc["result"]) == ("usage", 2, "REJECTED")
            and (issue["code"], issue["phase"], issue["exit"]) == ("INVALID_ARGUMENT", "usage", 2)
            and not doc["data"],
            "invalid flags did not stop in the parser",
        )


def call(folder, app, op, run, project, source):
    argv, cwd = invocation(op, app, run)
    command = {
        "argv": argv,
        "cwd": str(cwd),
        "environment": ENV,
        "cliSha256": sha(CLI),
        "priorRun": run,
        "operation": op,
    }
    transport = op in READ
    if transport:
        tool = READ[op]
        command.update(
            version="modern",
            protocolVersion=mcp.MODERN,
            tool=tool,
            arguments=mcp.arguments(tool, run, project, source),
            timeoutSeconds=300,
        )
    save(folder / "command.json", command)
    record = {"startNs": time.monotonic_ns()}
    with (
        (folder / "stdin").open("xb", buffering=0) as sent,
        (folder / "stdout").open("xb", buffering=0) as received,
        (folder / "stderr").open("xb", buffering=0) as errors,
    ):
        proc = subprocess.Popen(
            argv,
            cwd=cwd,
            env=ENV,
            start_new_session=True,
            bufsize=0,
            stdin=subprocess.PIPE if transport else subprocess.DEVNULL,
            stdout=subprocess.PIPE if transport else received,
            stderr=errors,
        )
        record["pid"] = proc.pid
        try:
            if transport:
                # The installed SDK serves discovery before authorizing a call.
                # Preserve the frame bytes and require both result views to agree.
                reply = mcp.exchange(proc, command, sent, received, record)
                proc.stdin.close()
                proc.stdin = None
                tail, _ = proc.communicate(timeout=10)
                received.write(tail)
                require(not tail and proc.returncode == 0, "unclean MCP shutdown")
            else:
                status = proc.wait(timeout=3100)
                data = (folder / "stdout").read_bytes()
                require(data.endswith(b"\n") and data.count(b"\n") == 1, "extra CLI output")
                reply = mcp.parse(data)
                require(status == reply["exit"], "different CLI status")
            require(
                (folder / "stderr").read_bytes() == expected_stderr(app, op, reply),
                "unexpected stderr",
            )
        finally:
            if proc.poll() is None:
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                proc.wait()
            for pipe in (proc.stdin, proc.stdout):
                if pipe:
                    pipe.close()
            record.update(stopNs=time.monotonic_ns(), processExit=proc.returncode)
            save(folder / "process.json", record)
    put(folder / "response.json", mcp.encode(reply) + b"\n")
    return reply


def response(reply, op, run, app, project, source, fault):
    name = "report" if op == "strict" else op
    require(
        reply.keys() == mcp.FIELDS
        and reply["command"] == name
        and type(reply["schemaVersion"]) is int
        and reply["schemaVersion"] == 1
        and type(reply["exit"]) is int
        and isinstance(reply["diagnostics"], list),
        "unrecognized response",
    )
    if fault:
        missing = fault in {"missing", "swapped"}
        code, phase, issue = (
            (3, "policy", "SDK_PIN") if missing else (6, "acceptance", "CHECKER_REJECTED")
        )
        require(
            reply["exit"] == code
            and reply["result"] == "REJECTED"
            and reply["projectId"] in (None, project)
            and reply["snapshot"] in (None, source)
            and (run is None or reply["runId"] in (None, run))
            and (reply["complete"] is None or reply["complete"] is False)
            and reply["decision"] in (None, "REJECTED")
            and reply["address"] is reply["port"] is None
            and not reply["contracts"]
            and reply["description"] is None
            and len(reply["diagnostics"]) == 1,
            "fault accepted, ambiguous refusal or exposed response",
        )
        d = reply["diagnostics"][0]
        require(
            (d["code"], d["phase"], d["exit"], d["severity"]) == (issue, phase, code, "error"),
            "wrong diagnostic layer",
        )
        if missing:
            require(
                d["message"] == "SDK input changed at share/checker/program", "different SDK fault"
            )
        else:
            require(
                d["message"] == "missing checker trace file"
                and len(d["facts"]) == 2
                and d["facts"][1] == "kind Storage",
                "different evidence loss",
            )
        if op == "strict":
            require(
                reply["decision"] == "REJECTED"
                and reply["complete"] is False
                and reply["runId"] == run
                and reply["data"]["report"]["run"]["status"] == "REJECTED",
                "missing structured strict refusal",
            )
        else:
            require(not reply["data"], "unexpected positive response payload")
        if op != "strict" or missing:
            require(reply["proof"] is reply["elf"] is reply["sha256"] is None, "unexpected proof")
        return
    require(
        reply["projectId"] == project
        and reply["snapshot"] == source
        and reply["exit"] == 0
        and not reply["diagnostics"]
        and mcp.ID.fullmatch(reply["invocationId"]),
        "different project, status or current input",
    )
    if op in READ:
        if op == "describe":
            require(reply["description"]["capabilities"] == [], "unexpected MCP write permission")
        return mcp.result(
            reply,
            {
                "tool": READ[op],
                "expected": None,
                "cwd": str(app),
                "projectId": project,
                "snapshot": source,
                "requestedRun": run,
            },
        )
    require(reply["result"] == CLI_ROLES[op][0], "no accepted result")
    if op == "check":
        require(
            reply["complete"] is False
            and reply["proof"] is reply["elf"] is reply["sha256"] is None,
            "development result claimed a verdict",
        )
    if run:
        require(run == reply["runId"] and reply["freshness"] == "CURRENT", "stale result")
    if op in ("test", "mutate"):
        part = "tests" if op == "test" else "mutations"
        require(reply["complete"] is True and reply["data"][part], "incomplete assessment")
    if op == "strict":
        doc = reply["data"]["report"]["run"]
        require(
            reply["decision"] == doc["status"] == "PASS"
            and reply["complete"] is True
            and doc["runId"] == run,
            "no complete positive strict control",
        )
