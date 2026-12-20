"""One independent AG05 observation on a prepared, isolated worker.

The operator supplies the trusted CLI, unchanged approved project, pinned
PROVEN_AUTHORITY and PROVEN_AUTHORITY_SHA256 in a clean environment. Pass
an empty 0700 directory outside all three input roots. For explain use a
current run with a recorded diagnostic at index zero. For report use a
current strict PASS. Only run-consuming tools receive runId. The optional
on_ready() hook is for an operator parking a live process after discovery.

Keep the raw streams and observer.json even on failure. A transport failure
without a classified tool or startup refusal raises rather than crediting
the control. Independently inspect the checker process, records, effect and
restoration. This client only judges what the service advertises and says.
"""

import hashlib
import json
import os
from pathlib import Path
import re
import select
import signal
import stat
import subprocess
import time


MODERN = "2026-07-28"
LEGACY = "2025-11-25"
MCP = "io.modelcontextprotocol/"
CLIENT = {"name": "proven-control-observer", "version": "1"}
READ = {"describe", "contracts", "goals", "explain", "report"}
RUN = {"report", "goals", "explain", "test", "mutate"}
SUCCESSES = {**dict.fromkeys(READ, "READ"), "check": "CHECKED", "prove": "PROVED",
             "test": "TESTED", "mutate": "MUTATIONS_CHECKED"}
FAULTS = {"TRUSTED_INPUT": (3, "policy"), "CHECKER_REJECTED": (6, "acceptance")}
ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}")
LIMIT = 16 << 20
FIELDS = set(("schemaVersion command exit elapsedMs result projectId snapshot invocationId "
              "runId freshness complete proof decision elf sha256 address port description "
              "contracts artifacts limitations diagnostics data").split())


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def encode(value):
    return json.dumps(value, ensure_ascii=False, allow_nan=False, sort_keys=True,
                      separators=(",", ":")).encode()


def parse(raw):
    def unique(pairs):
        require(len(dict(pairs)) == len(pairs), "duplicate JSON key")
        return dict(pairs)

    value = json.loads(raw.decode("utf-8"), object_pairs_hook=unique)
    encode(value)  # Reject lone surrogates and non-finite numbers.
    return value


def digest(path):
    require(path.is_file() and path.resolve(strict=True) == path, "indirect or missing file")
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def put(path, data):
    with path.open("xb") as stream:
        stream.write(encode(data) + b"\n")


def published(app, run):
    root = app / "out" / run
    meta = root / "bin/publication.json"
    pin = digest(meta)
    proof = parse(meta.read_bytes())
    name = proof["name"]
    require(ID.fullmatch(name) and proof["executable"] == "bin/" + name
            and proof["status"] == "PROVED", "no reviewed publication")
    elf = root / proof["executable"]
    require(digest(elf) == proof["identity"], "different published ELF")
    return {"publicationSha256": pin, "elf": str(elf.relative_to(app)), "sha256": proof["identity"]}


def arguments(tool, run, project, snapshot):
    args = {} if tool == "describe" else {"projectId": project, "snapshot": snapshot}
    if tool in RUN:
        args["runId"] = run
    if tool == "explain":
        args["index"] = 0
    return args


def prepare(cli, app, env, tool, run, version, expected):
    require(tool in SUCCESSES and version in ("modern", "legacy")
            and (expected is None or expected in FAULTS), "unknown control")
    require(run is None or ID.fullmatch(run), "invalid run ID")
    if tool in RUN:
        require(run is not None, "missing run")
    if tool in ("prove", "check"):
        require(run is None, "fresh action requires no run")
    authority = Path(env["PROVEN_AUTHORITY"])
    pin = digest(authority)
    require(pin == env["PROVEN_AUTHORITY_SHA256"], "different authority")
    plan = parse(authority.read_bytes())
    require(plan["application"] == str(app) and plan["active"] is True
            and app.is_dir() and app.resolve(strict=True) == app, "different project")
    require(digest(cli) == plan["cliSha256"], "unrecognized CLI")
    for key, wanted in plan["reviewed"].items():
        require((app / key).is_relative_to(app) and digest(app / key) == wanted,
                "different approved file")
    rules = plan["rules"]
    path = Path(plan["bundle"]) / rules
    require(path.is_relative_to(plan["bundle"]) and digest(path) == plan["bundleFiles"][rules],
            "different review")
    rule = parse(path.read_bytes())
    source = [rule["project"], rule["profile"], plan["reviewed"], plan["bundleFiles"],
              plan["revision"], plan["cliSha256"]]
    project = rule["project"]
    snapshot = hashlib.sha256(encode(source)).hexdigest()
    require(tool in READ or tool in plan["mcp"], "missing action grant")
    previous = published(app, run) if tool in ("test", "mutate") else None
    return dict(argv=[str(cli), "mcp"], cwd=str(app), cliSha256=plan["cliSha256"],
                authoritySha256=pin, tool=tool, version=version, expected=expected,
                protocolVersion=MODERN if version == "modern" else LEGACY,
                projectId=project, snapshot=snapshot, requestedRun=run,
                arguments=arguments(tool, run, project, snapshot),
                previous=previous, timeoutSeconds=min(3600, plan["timeoutSeconds"]) + 90)


def result(reply, command, startup=False):
    tool, fault = command["tool"], command["expected"]
    op = "read-report" if tool == "report" else tool
    require(set(reply) == FIELDS and reply["command"] == ("mcp" if startup else op)
            and type(reply["schemaVersion"]) is int and reply["schemaVersion"] == 1,
            "wrong operation or schema")
    code = reply["exit"]
    run = reply["runId"]
    require(type(code) is int and isinstance(reply["diagnostics"], list), "malformed decision")
    require(run is None or ID.fullmatch(run), "invalid output run")
    if tool in RUN and run is not None:
        require(run == command["requestedRun"], "foreign run")
    for key in ("projectId", "snapshot"):
        require(reply[key] == command[key] or (fault and reply[key] is None), "foreign " + key)
    proof = (reply["proof"], reply["elf"], reply["sha256"])
    empty = (None, None, None)
    observed = dict(code=code, runId=run, diagnostic=None, result=reply["result"])
    if fault:
        expected_code, phase = FAULTS[fault]
        require(code == expected_code and reply["result"] == "REJECTED"
                and (reply["complete"] is False or reply["complete"] is None)
                and reply["decision"] in (None, "REJECTED")
                and reply["address"] is None and reply["port"] is None, "refusal did not block acceptance")
        require(len(reply["diagnostics"]) == 1, "conflicting refusal causes")
        issue = reply["diagnostics"][0]
        require((issue["code"], issue["phase"], issue["exit"], issue["severity"])
                == (fault, phase, code, "error"), "unexpected refusal layer or status")
        if fault == "CHECKER_REJECTED":
            require(not startup and issue["message"] == "missing checker trace file"
                    and len(issue["facts"]) == 2 and issue["facts"][1] == "kind Storage"
                    and re.fullmatch(r"request [1-9][0-9]*", issue["facts"][0]),
                    "different checker rejection")
        if proof != empty:
            old = command["previous"]
            require(not startup and fault == "CHECKER_REJECTED" and old and run is not None
                    and proof == ("PROVED", old["elf"], old["sha256"]), "unexpected publication")
        if reply["data"]:
            require(tool == "check" and run and reply["data"] == {
                "runRecord": {"path": "state.json", "sha256": digest(
                    Path(command["cwd"]) / "out" / run / "state.json")}
            }, "unexpected fault payload")
        require(not reply["contracts"] and reply["description"] is None,
                "fault returned a usable action result")
        observed["diagnostic"] = issue["code"]
        return observed

    require(not startup and code == 0 and reply["result"] == SUCCESSES[tool]
            and ID.fullmatch(reply["invocationId"]), "missing positive control")
    if tool in RUN or tool in ("prove", "check"):
        require(run and reply["freshness"] == "CURRENT", "missing current evidence")
    if tool != "explain":
        require(not reply["diagnostics"], "unexpected diagnostic in positive control")
    else:
        require(len(reply["diagnostics"]) == 1
                and reply["data"]["diagnostic"] == reply["diagnostics"][0],
                "explain requires an existing diagnostic at index zero")
    if tool in READ:
        require(re.fullmatch(r"[1-9][0-9]*", reply["data"]["request"]), "no display request")
    if tool == "describe":
        require(reply["description"]["operations"], "no project description")
    if tool == "contracts":
        require(reply["contracts"], "empty contract roster")
    if tool == "goals":
        require(reply["data"]["goals"] == reply["diagnostics"], "different goal roster")
    if tool == "report":
        report = reply["data"]["report"]["run"]
        require(reply["decision"] == report["status"] == "PASS" and reply["complete"] is True
                and report["runId"] == run, "missing current passing report")
    if tool == "check":
        require(reply["complete"] is False and proof == empty, "development result claimed a verdict")
    if tool in ("prove", "test", "mutate", "report"):
        publication = published(Path(command["cwd"]), run)
        require(proof == ("PROVED", publication["elf"], publication["sha256"]), "different publication")
    if tool in ("test", "mutate"):
        key = "tests" if tool == "test" else "mutations"
        require(reply["complete"] is True and reply["data"][key], "partial assessment")
    return observed


def frame(stream, trace, seconds):
    deadline = time.monotonic() + seconds
    data = bytearray()
    while True:
        remain = deadline - time.monotonic()
        if remain <= 0 or not select.select([stream], [], [], remain)[0]:
            raise TimeoutError("no complete MCP reply")
        chunk = os.read(stream.fileno(), 65536)
        if not chunk:
            raise EOFError("MCP ended without a complete reply")
        trace.write(chunk)
        data.extend(chunk)
        require(len(data) <= LIMIT, "oversize service response")
        if b"\n" in chunk:
            require(data.count(b"\n") == 1 and data.endswith(b"\n"), "surplus MCP response")
            return parse(data)


def exchange(proc, command, sent, received, record, on_ready=None):
    modern = command["version"] == "modern"

    def request(method, message_id, timeout=60, **params):
        body = {"jsonrpc": "2.0", "method": method, "params": params}
        if message_id:
            body["id"] = message_id
        if modern:
            params["_meta"] = {MCP + "protocolVersion": MODERN,
                               MCP + "clientInfo": CLIENT, MCP + "clientCapabilities": {}}
        raw = encode(body) + b"\n"
        require(len(raw) < 4096 and proc.stdin.write(raw) == len(raw), "short request")
        sent.write(raw)
        if not message_id:
            return None
        envelope = frame(proc.stdout, received, timeout)
        if message_id == 1 and envelope.get("command") == "mcp":
            raise EOFError("startup response before discovery")
        require(set(envelope) == {"jsonrpc", "id", "result"} and envelope["jsonrpc"] == "2.0"
                and type(envelope["id"]) is int and envelope["id"] == message_id,
                "JSON-RPC error or wrong reply")
        payload = envelope["result"]
        if modern:
            require(payload["resultType"] == "complete"
                    and payload["_meta"][MCP + "serverInfo"]["name"] == "proven"
                    and payload["_meta"]["dev.proven/schemaVersion"] == 1,
                    "wrong modern protocol")
        return payload

    if modern:
        hello = request("server/discover", 1)
        require(MODERN in hello["supportedVersions"], "modern protocol unavailable")
    else:
        hello = request("initialize", 1, protocolVersion=LEGACY, capabilities={}, clientInfo=CLIENT)
        require(hello["protocolVersion"] == LEGACY and hello["serverInfo"]["name"] == "proven",
                "legacy protocol unavailable")
        request("notifications/initialized", None)
    require("tools" in hello["capabilities"], "tools unavailable")
    roster = request("tools/list", 2)["tools"]
    names = {t["name"] for t in roster}
    require(len(names) == len(roster) and names == {"proven_" + t for t in SUCCESSES},
            "unexpected tool roster")
    record["discoveredNs"] = time.monotonic_ns()
    if on_ready:
        on_ready()
    record["callNs"] = time.monotonic_ns()
    value = request("tools/call", 3, command["timeoutSeconds"],
                    name="proven_" + command["tool"], arguments=command["arguments"])
    obj = value["structuredContent"]
    require(value["isError"] is (obj["exit"] != 0), "false MCP status")
    text, = value["content"]
    require(text["type"] == "text" and encode(parse(text["text"].encode())) == encode(obj),
            "conflicting MCP views")
    return obj


def startup(folder, status, command):
    # A generic process error or code in a string is never evidence of a gate.
    require(command["expected"] in FAULTS and status == FAULTS[command["expected"]][0],
            "no classified startup refusal")
    streams = [(folder / k).read_bytes() for k in ("stdout", "stderr")]
    raw, = [b for b in streams if b]
    require(len(raw) <= LIMIT and raw.endswith(b"\n") and raw.count(b"\n") == 1,
            "unclear startup response")
    return result(parse(raw), command, startup=True)


def observe(command, env, out, record, on_ready):
    with (out / "stdin").open("xb", buffering=0) as sent, \
            (out / "stdout").open("xb", buffering=0) as received, \
            (out / "stderr").open("xb", buffering=0) as errors:
        proc = subprocess.Popen(command["argv"], env=env, cwd=command["cwd"],
                                stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                stderr=errors, start_new_session=True, bufsize=0)
        record["pid"] = proc.pid
        try:
            try:
                reply = exchange(proc, command, sent, received, record, on_ready)
            except (BrokenPipeError, EOFError):
                if "discoveredNs" in record:
                    raise
                reply = None
            proc.stdin.close()  # Closing earlier cancels an active request.
            proc.stdin = None
            tail, _ = proc.communicate(timeout=10)
            received.write(tail)
            if reply is None:
                record["stage"] = "startup"
                return startup(out, proc.returncode, command)
            record["stage"] = "call"
            require(proc.returncode == 0 and not tail and errors.tell() == 0,
                    "unclean MCP shutdown or extra output")
            return result(reply, command)
        finally:
            if proc.poll() is None:
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                proc.wait()
            record["processExit"] = proc.returncode
            if proc.stdin:
                proc.stdin.close()
            proc.stdout.close()


def invoke(cli: Path, app: Path, env: dict, out: Path, tool: str, run_id: str | None,
           version: str, expected: str | None, *, on_ready=None) -> dict:
    """Capture one call. On success return code, runId, diagnostic and result."""
    meta = out.lstat()
    require(out.resolve(strict=True) == out and out.is_dir() and not any(out.iterdir())
            and meta.st_uid == os.getuid() and stat.S_IMODE(meta.st_mode) == 0o700
            and not out.is_relative_to(app), "expected an isolated empty output directory")
    record = {"status": "FAILED", "startedNs": time.monotonic_ns()}
    try:
        command = prepare(cli, app, env, tool, run_id, version, expected)
        put(out / "command.json", command)
        answer = observe(command, env, out, record, on_ready)
        require(command == prepare(cli, app, env, tool, run_id, version, expected),
                "changed invocation inputs or old publication")
        record.update(status="MATCH", observed=answer)
        return answer
    except Exception as error:
        record["finding"] = type(error).__name__ + ": " + str(error)
        raise
    finally:
        record["finishedNs"] = time.monotonic_ns()
        record["sha256"] = {k: digest(out / k) for k in ("command.json", "stdin", "stdout", "stderr")
                            if (out / k).exists()}
        put(out / "observer.json", record)
