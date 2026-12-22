"""Bounded in-guest latency observations, independent of all shipping implementation modules."""

import json
import os
import select
import shutil
import signal
import subprocess
import sys
import time
import traceback
from contextlib import contextmanager
from pathlib import Path

HERE = Path(__file__).absolute().parent
sys.path.insert(0, str(HERE))

if __name__ == "__main__":
    import probes as independent

from common import (
    canonical,
    checksum,
    digest,
    direct,
    fresh,
    local,
    parse,
    read,
    require,
    sha,
    token,
    tree,
    write,
)

BINARY = Path("/sdk/bin/proven")
GUEST = Path("/work/guest")
APP = GUEST / "my-api"
OTHER = GUEST / "another"
CONTROLS = Path("/operator/controls")
RAW = Path("/result")
VERSION = "2026-07-28"
PREFIX = "io.modelcontextprotocol/"
READ = {"describe", "contracts", "goals", "report", "explain"}
COMMANDS = READ | {"check", "prove", "test", "mutate"}
ENV = {
    "HOME": str(GUEST / "home"),
    "TMPDIR": str(GUEST / "tmp"),
    "XDG_CACHE_HOME": str(GUEST / "cache"),
    "PATH": "/sdk/bin:/usr/bin:/bin",
    "LANG": "C.UTF-8",
    "LC_ALL": "C.UTF-8",
    "TZ": "UTC",
}
now = time.monotonic_ns


def measure_inputs(app):
    if not app.exists():
        return {}
    files = {}
    for path in direct(app, True).iterdir():
        if path.name == "out":
            continue
        if path.is_dir():
            files.update({path.name + "/" + name: value for name, value in tree(path).items()})
        else:
            files[path.name] = sha(path)
    return files


def valid(response, expected, cause=None):
    require(
        response["schemaVersion"] == 1
        and response["exit"] == expected
        and type(response["exit"]) is int
        and isinstance(response["diagnostics"], list),
        "different result code or schema",
    )
    if cause:
        require(
            any(row["code"] == cause and row["exit"] == expected for row in response["diagnostics"]),
            f"expected {cause} refusal",
        )
    if expected == 0:
        require(response["invocationId"] or response["command"] == "help", "missing invocation")
    if response["artifacts"]:
        base = APP / "out" / token(response["runId"])
        seen = set()
        for row in response["artifacts"]:
            key = row["path"]
            require(key not in seen and sha(local(base, key)) == row["sha256"], "different artifact " + key)
            seen.add(key)
    return response


def parity(left, right, distinct=False):
    for key in (
        "schemaVersion",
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
    ):
        require(left[key] == right[key], "CLI and MCP differ on " + key)
    require(
        left["invocationId"] and right["invocationId"] and left["invocationId"] != right["invocationId"],
        "missing or reused invocation ID",
    )
    if distinct:
        require(
            left["runId"] and right["runId"] and left["runId"] != right["runId"], "expected distinct runs"
        )
    else:
        require(left["runId"] == right["runId"], "different read subject")


def diagnostic(doc, plan):
    expected = plan["fixture"]["goal"]
    required = "proofs/Lib.antt"
    require(
        doc["command"] == "check"
        and doc["proof"] != "PROVED"
        and doc["elf"] is None
        and doc["complete"] is False
        and doc["runId"]
        and doc["exit"] == 4
        and doc["diagnostics"],
        "development check returned a verdict or no diagnostic",
    )
    for row in doc["diagnostics"]:
        require(
            row["code"] == "OPEN_GOAL"
            and row["exit"] == 4
            and row["phase"] == "proof"
            and row["goal"] == expected
            and row["message"].startswith("this hole needs ")
            and row["facts"]
            and row["suggestedAction"]
            and row["protectedDependencies"]
            and row["permittedEdits"] == [required]
            and row["operationId"] is None
            and row["propertyId"] is None
            and row["sourceSpan"]["path"] == required
            and row["generatedSpan"]["path"] == "app/" + required,
            "wrong open goal or missing repair information",
        )
        line = (APP / required).read_text().splitlines()[row["sourceSpan"]["line"] - 1]
        require(line == expected + " known = ?", "wrong proof source span")
        raw = direct(local(APP / "out" / token(doc["runId"]), row["logRef"])).read_text()
        require(line in raw and row["message"] in raw, "missing raw proof failure")
    require("diagnostics.jsonl" in [a["path"] for a in doc["artifacts"]], "missing diagnostics artifact")


def response(proc, destination, seconds, session=False):
    """Read one reply. A session can announce its preview before it ends."""
    deadline = time.monotonic() + seconds
    chunks = bytearray()
    with destination.open("xb") as f:
        while session or not chunks.endswith(b"\n"):
            remaining = deadline - time.monotonic()
            if remaining <= 0 or not select.select([proc.stdout], [], [], remaining)[0]:
                raise TimeoutError("no complete independent response")
            data = os.read(proc.stdout.fileno(), 65536)
            if session and not data and chunks.endswith(b"\n"):
                break
            require(data, "incomplete response")
            f.write(data)
            chunks.extend(data)
            require(len(chunks) <= 16 * 1024 * 1024, "response exceeds limit")
        received = now()
    return final(chunks, session), received


def final(data, session=False):
    *events, last = data.removesuffix(b"\n").split(b"\n")
    require(
        not events
        or session
        and all(parse(row)["result"].startswith("PREVIEW_") for row in events),
        "unexpected extra frame",
    )
    return parse(last)


def finish(proc, event):
    if proc.stdin and not proc.stdin.closed:
        proc.stdin.close()
    deadline = time.monotonic() + 20
    while True:
        pid, code, usage = os.wait4(proc.pid, os.WNOHANG)
        if pid:
            break
        if time.monotonic() >= deadline:
            raise TimeoutError("process did not stop after response")
        time.sleep(0.005)
    proc.returncode = os.waitstatus_to_exitcode(code)
    event.update(
        endNs=now(),
        exit=proc.returncode,
        peakProcessKiB=usage.ru_maxrss,
        userSeconds=usage.ru_utime,
        systemSeconds=usage.ru_stime,
    )
    if proc.stdout:
        require(not os.read(proc.stdout.fileno(), 1), "unrecorded process output")
        proc.stdout.close()


class Record:
    def __init__(self, result, plan):
        self.result = result
        self.plan = plan

    @contextmanager
    def child(self, label, args, *, app=APP, grant=None, server=False):
        folder = fresh(RAW / label)
        env = ENV.copy()
        inputs = measure_inputs(app)
        if grant:
            issued = CONTROLS / (grant + ".json")
            env.update(PROVEN_AUTHORITY=str(issued), PROVEN_AUTHORITY_SHA256=sha(issued))
        require(sha(BINARY) == self.plan["cliSha256"], "changed installed CLI")
        argv = [str(BINARY), *args]
        cwd = GUEST if args[0] == "new" else app
        step = {
            "name": label,
            "argv": argv,
            "cwd": str(cwd),
            "environment": env,
            "inputs": inputs,
            "inputsSha256": canonical(inputs),
            "startUtcNs": time.time_ns(),
        }
        self.result["steps"].append(step)
        with (folder / "stderr").open("xb") as err:
            output = (folder / "stdout").open("xb") if server else subprocess.PIPE
            step["startNs"] = now()
            child = subprocess.Popen(
                argv,
                stdin=subprocess.PIPE if args[0] == "mcp" else subprocess.DEVNULL,
                stdout=output,
                stderr=err,
                env=env,
                cwd=cwd,
                bufsize=0,
                start_new_session=True,
            )
            step["pid"] = child.pid
            try:
                yield child, folder, step
                finish(child, step)
            finally:
                if child.returncode is None:
                    step["forcedShutdown"] = True
                    try:
                        os.killpg(child.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                    step["exit"] = child.wait(timeout=20)
                if server:
                    output.close()
                step["endNs"] = step.get("endNs", now())
                step["stderrSha256"] = sha(folder / "stderr")
                write(folder / "process.json", step)
        require(args[0] == "new" or measure_inputs(app) == inputs, "input changed during " + label)

    def cli(self, label, args, exit=0, cause=None, *, grant=None, app=APP):
        with self.child(label, [*args, "--json"], grant=grant, app=app) as (proc, folder, event):
            limit = 3600 if not exit or exit == 4 else 120
            doc, received = response(proc, folder / "stdout", limit, args[0] == "dev")
            event.update(receivedNs=received, stdoutSha256=sha(folder / "stdout"), runId=doc.get("runId"))
            self.result["timingsNs"][label] = received - event["startNs"]
        require(event["exit"] == exit, f"{label} exited {event['exit']} instead of {exit}")
        return valid(doc, exit, cause) if app == APP else valid_other(doc, exit, app)

    def live(self, publication):
        with self.child("restored-dev", ["dev", "--json"], grant="restored", server=True) as (
            proc,
            folder,
            event,
        ):
            live = independent.await_listener(proc, folder / "stdout", time.monotonic() + 180)
            event["live"] = live
            require(
                live["sha256"] == publication["sha256"] and live["path"] == str(APP / publication["elf"]),
                "changed application after cache test",
            )
            data, _ = independent.exchange(folder, live["port"], "hello")
            event["firstResponseNs"] = now()
            require(
                data == {"message": self.plan["fixture"]["editedMessage"]}, "repaired application changed"
            )
            os.killpg(proc.pid, signal.SIGINT)
            event["stdoutSha256"] = sha(folder / "stdout")
        require(
            event["exit"] in {0, 130, -2} and live["port"] not in independent.listeners().values(),
            "unexpected shutdown",
        )


def valid_other(doc, exit, root):
    require(
        doc["schemaVersion"] == 1 and doc["exit"] == exit and not doc["diagnostics"],
        "operator project refused",
    )
    for row in doc["artifacts"]:
        require(
            sha(local(root / "out" / token(doc["runId"]), row["path"])) == row["sha256"],
            "foreign operator artifact",
        )
    return doc


class Modern:
    def __init__(self, proc, folder, event):
        self.proc = proc
        self.folder = folder
        self.entries = []
        self.scope = {}
        event["frames"] = self.entries

    def send(self, label, method, params):
        index = len(self.entries) + 1
        meta = {
            PREFIX + "protocolVersion": VERSION,
            PREFIX + "clientCapabilities": {},
            PREFIX + "clientInfo": {"name": "installed-latency", "version": "1"},
        }
        frame = {"jsonrpc": "2.0", "id": index, "method": method, "params": {**params, "_meta": meta}}
        raw = json.dumps(frame, separators=(",", ":"), sort_keys=True).encode() + b"\n"
        with (self.folder / (label + ".input")).open("xb") as stream:
            stream.write(raw)
        entry = {"name": label, "method": method, "id": index, "inputSha256": digest(raw)}
        self.entries.append(entry)
        entry["startNs"] = now()
        require(self.proc.stdin.write(raw) == len(raw), "short MCP write")
        self.proc.stdin.flush()
        out = self.folder / (label + ".output")
        doc, received = response(self.proc, out, 3610)
        entry.update(receivedNs=received, elapsedNs=received - entry["startNs"], outputSha256=sha(out))
        require(
            doc["jsonrpc"] == "2.0"
            and doc["id"] == index
            and "error" not in doc
            and doc["result"]["resultType"] == "complete",
            "invalid MCP envelope",
        )
        return doc["result"]

    def discover(self):
        meta = self.send("discover", "server/discover", {})
        require(
            VERSION in meta["supportedVersions"]
            and "tools" in meta["capabilities"]
            and meta["_meta"]["dev.proven/errorSchema"],
            "incompatible MCP discovery",
        )
        listed = self.send("list", "tools/list", {})
        require(
            listed["cacheScope"] == "private"
            and listed["ttlMs"] == 0
            and sorted(row["name"] for row in listed["tools"]) == sorted("proven_" + v for v in COMMANDS),
            "different MCP tools",
        )
        for row in listed["tools"]:
            op = row["name"].removeprefix("proven_")
            require(
                row["annotations"]["readOnlyHint"] is (op in READ)
                and row["inputSchema"]["additionalProperties"] is False
                and row["outputSchema"],
                "incorrect MCP tool declaration",
            )

    def call(self, op, extra=None, *, expected=0, cause=None):
        args = {**self.scope, **(extra or {})}
        result = self.send(op, "tools/call", {"name": "proven_" + op, "arguments": args})
        doc = result["structuredContent"]
        require(
            result["isError"] == bool(expected)
            and len(result["content"]) == 1
            and result["content"][0]["type"] == "text"
            and parse(result["content"][0]["text"]) == doc,
            "MCP response mismatch",
        )
        if op == "describe":
            self.scope = {"projectId": doc["projectId"], "snapshot": checksum(doc["snapshot"])}
        if not cause or cause == "OPEN_GOAL":
            require(
                doc["command"] == op and all(doc[key] == value for key, value in self.scope.items()),
                "foreign MCP subject",
            )
        return valid(doc, expected, cause)


def cache_change(before):
    """Locate just the verdict's boolean in Bazel's concatenated JSON encoding."""
    text = before.decode()
    decoder = json.JSONDecoder()
    selected = None
    start = 0
    while start < len(text):
        if text[start].isspace():
            start += 1
            continue
        row, end = decoder.raw_decode(text, start)
        if row.get("mnemonic") == "RattleVerdict":
            require(
                selected is None and row["targetLabel"] == "//app:hello" and row["cacheHit"] is False,
                "no unique uncached Hello verdict",
            )
            needle = '"cacheHit": false'
            require(text.count(needle, start, end) == 1, "ambiguous cache flag")
            changed = text[start:end].replace(needle, '"cacheHit": true')
            require(parse(changed) == {**row, "cacheHit": True}, "changed multiple fields")
            selected = text[:start] + changed + text[end:]
        start = end
    require(selected is not None, "no verdict launch")
    return selected.encode()


@contextmanager
def substitute(result, file, after, reason):
    before = direct(file).read_bytes()
    require(before != after, "ineffective mutation")
    note = {
        "path": file.relative_to(APP).as_posix(),
        "before": digest(before),
        "after": digest(after),
        "reason": reason,
    }
    result["controls"].append(note)
    independent.replace(file, after)
    try:
        require(sha(file) == note["after"], "fixture replacement failed")
        yield
    finally:
        independent.replace(file, before)
        note["restored"] = sha(file)
        require(note["restored"] == note["before"], "positive control was not restored")


def default_client(r):
    help_doc = r.cli("help", ["mcp", "--help"])
    require("proven mcp" in help_doc["data"]["help"], "missing installed help")
    info = r.cli("describe", ["describe"])
    view = info["description"]
    require(
        info["projectId"] == "hello"
        and sorted(view["operations"]) == ["hello", "openapi"]
        and view["writable"] == ["proofs/Lib.antt"]
        and not view["capabilities"]
        and sorted(view["paths"]) == sorted(r.plan["starter"]),
        "unexpected default policy",
    )
    contracts = r.cli("contracts", ["contracts", "--operation", "hello"])
    (row,) = contracts["contracts"]
    formula = direct(Path("/sdk/share/clauses/hello.txt")).read_text().rstrip()
    require(
        row["operationId"] == "hello"
        and row["propertyId"] == "ExactResponse"
        and row["formula"] == formula
        and row["sha256"] == digest(formula.encode())
        and row["dependencies"]
        and row["assumptions"],
        "unrelated installed contract",
    )
    before = independent.tree(APP)
    with r.child("default-mcp", ["mcp"]) as (proc, folder, event):
        client = Modern(proc, folder, event)
        client.discover()
        parity(info, client.call("describe"))
        parity(contracts, client.call("contracts", {"operationId": "hello"}))
        refusal = client.call("check", expected=3, cause="EXECUTION_DENIED")
        require(
            refusal["runId"] is None and refusal["elf"] is None and not refusal["artifacts"],
            "default check launched",
        )
    require(event["exit"] == 0 and independent.tree(APP) == before, "denied MCP request modified project")


def compare_check(r, broken, plan):
    with r.child("scoped-mcp", ["mcp"], grant="broken") as (proc, folder, event):
        client = Modern(proc, folder, event)
        client.discover()
        info = client.call("describe")
        require(
            info["description"]["capabilities"] == ["check"] and info["snapshot"] == broken["snapshot"],
            "different MCP authority or snapshot",
        )
        doc = client.call("check", {"only": "initial", "timeoutMs": 3600000}, expected=4, cause="OPEN_GOAL")
        r.result["timingsNs"]["broken-mcp"] = client.entries[-1]["elapsedNs"]
        diagnostic(doc, plan)
        parity(broken, doc, distinct=True)
        for response_doc in [broken, doc]:
            require(response_doc["artifacts"], "no comparable diagnostic artifacts")
            current = APP / "out" / token(response_doc["runId"])
            if "runRecord" in response_doc["data"]:
                ref = response_doc["data"]["runRecord"]
                require(
                    ref["path"] == "state.json" and sha(current / "state.json") == ref["sha256"],
                    "missing volatile run record",
                )
            state = read(current / "state.json")
            require(
                state["proof"] is None
                and tree(current / "source") == measure_inputs(APP)
                and state["diagnostics"] == response_doc["diagnostics"]
                and not (current / "bin").exists(),
                "diagnostic published or source changed",
            )
        goals = client.call("goals", {"runId": doc["runId"]})
        require(
            goals["data"]["goals"] == doc["diagnostics"] and goals["runId"] == doc["runId"],
            "mixed goal lookup",
        )
        refusal = client.call("prove", expected=3, cause="EXECUTION_DENIED")
        require(not refusal["runId"] and not refusal["elf"], "check grant escalated")
        r.result["parity"] = {
            "snapshot": doc["snapshot"],
            "checkRuns": [broken["runId"], doc["runId"]],
            "invocations": [broken["invocationId"], doc["invocationId"]],
            "artifacts": doc["artifacts"],
            "goal": plan["fixture"]["goal"],
        }
    require(event["exit"] == 0, "MCP server did not stop cleanly")
    view = r.cli("read-goals", ["goals", "--run-id", doc["runId"]], grant="broken")
    parity(view, goals)


def control(r, publication):
    run = APP / "out" / token(publication["runId"])
    file = APP / "policy/documentation.json"
    with substitute(r.result, file, file.read_bytes() + b"\n", "changed protected dependency"):
        drift = r.cli(
            "protected-change",
            ["test", "--run-id", publication["runId"]],
            3,
            "REVIEW_DRIFT",
            grant="restored",
        )
        require(
            any("policy/documentation.json" in d["protectedDependencies"] for d in drift["diagnostics"]),
            "missing protected dependency",
        )
    log = run / "build/link/program/spawns.json"
    with substitute(r.result, log, cache_change(log.read_bytes()), "altered verdict cacheHit field"):
        stale = r.cli("cache-change", ["dev"], 3, "EVIDENCE_DRIFT", grant="restored")
        require(
            not stale["elf"] and any("program/spawns.json" in d["message"] for d in stale["diagnostics"]),
            "unattributed stale cache control",
        )
    r.live(publication)


def application(r):
    supplement = read(CONTROLS / "another.json")
    authority = read(CONTROLS / "additional.json")
    bundle = Path(supplement["bundle"])
    rule = read(bundle / supplement["rules"])
    source = local(bundle, rule["baseline"])
    require(tree(source) == supplement["reviewed"], "foreign operator source")
    shutil.copytree(source, OTHER, copy_function=shutil.copyfile)
    require(measure_inputs(OTHER) == supplement["reviewed"], "operator project changed")
    description = r.cli("additional-describe", ["describe"], app=OTHER, grant="another")
    require(
        description["projectId"] == authority["project"]
        and sorted(description["description"]["operations"]) == sorted(authority["operations"]),
        "unexpected independently reviewed project",
    )
    proof = r.cli("additional-prove", ["prove", "--strict"], app=OTHER, grant="another")
    require(
        proof["projectId"] == authority["project"]
        and proof["proof"] == "PROVED"
        and proof["snapshot"] == description["snapshot"]
        and sha(local(OTHER, proof["elf"])) == proof["sha256"],
        "foreign secondary publication",
    )
    r.result["operatorProject"] = {
        "runId": token(proof["runId"]),
        "projectId": authority["project"],
        "sha256": proof["sha256"],
        "snapshot": proof["snapshot"],
    }


def exercise(r):
    plan = r.plan
    times = r.result["timingsNs"]
    r.cli("new", ["new", "my-api"])
    require(measure_inputs(APP) == plan["starter"], "wrong starter")
    default_client(r)
    independent.edit(APP, plan["fixture"]["edit"])
    corrected = read(CONTROLS / "restored.json")
    require(measure_inputs(APP) == corrected["reviewed"], "unexpected edited snapshot")
    baseline = r.cli("baseline-check", ["check", "--only", "initial"], grant="restored")
    require(
        baseline["result"] == "CHECKED" and baseline["proof"] is None and not baseline["elf"],
        "baseline recheck did not complete as a diagnostic",
    )
    proof = APP / "proofs/Lib.antt"
    before = proof.read_bytes()
    changed = plan["fixture"]["broken"]
    mark = now()
    independent.edit(APP, changed)
    r.result["editStartNs"] = mark
    require(measure_inputs(APP) == read(CONTROLS / "broken.json")["reviewed"], "changed diagnostic preimage")
    failure = r.cli("broken-cli", ["check", "--only", "initial"], 4, "OPEN_GOAL", grant="broken")
    diagnostic(failure, plan)
    times["editThroughDiagnostic"] = r.result["steps"][-1]["receivedNs"] - mark
    compare_check(r, failure, plan)
    rejected = r.cli(
        "broken-report", ["report", "--strict", "--run-id", failure["runId"]], 4, "OPEN_GOAL", grant="broken"
    )
    require(
        rejected["decision"] == "REJECTED"
        and not rejected["complete"]
        and rejected["runId"] == failure["runId"]
        and not rejected["proof"],
        "broken report returned approval",
    )
    repair = now()
    independent.replace(proof, before)
    require(measure_inputs(APP) == corrected["reviewed"], "failed to restore the single edited proof")
    success = r.cli("restored-check", ["check", "--only", "initial"], grant="restored")
    times["repairThroughCheck"] = r.result["steps"][-1]["receivedNs"] - repair
    times["editThroughCheckIncludingClientComparisons"] = r.result["steps"][-1]["receivedNs"] - mark
    require(
        success["result"] == "CHECKED"
        and not success["diagnostics"]
        and not success["elf"]
        and success["proof"] is None
        and success["snapshot"] == baseline["snapshot"] != failure["snapshot"]
        and success["runId"] != baseline["runId"],
        "stale or unsuccessful repair",
    )
    unfiltered = r.cli("restored-unfiltered", ["check"], grant="restored")
    require(
        unfiltered["result"] == "CHECKED"
        and not unfiltered["diagnostics"]
        and unfiltered["proof"] is None
        and not unfiltered["elf"]
        and unfiltered["snapshot"] == success["snapshot"],
        "unfiltered recovery failed",
    )
    r.cli("restored-openapi", ["openapi", "--check"], grant="restored")
    publication = r.cli("restored-prove", ["prove", "--strict"], grant="restored")
    require(
        publication["proof"] == "PROVED"
        and publication["snapshot"] == success["snapshot"]
        and sha(local(APP, publication["elf"])) == publication["sha256"],
        "missing or stale full-program proof",
    )
    r.result["publication"] = {
        k: publication[k] for k in ("runId", "snapshot", "sha256", "elf", "invocationId")
    }
    for action in ("test", "mutate", "report"):
        flags = ["--strict"] if action == "report" else []
        result = r.cli(
            "restored-" + action, [action, *flags, "--run-id", publication["runId"]], grant="restored"
        )
        require(
            result["complete"] is True
            and result["runId"] == publication["runId"]
            and result["snapshot"] == publication["snapshot"]
            and result["sha256"] == publication["sha256"]
            and (action != "report" or result["decision"] == "PASS"),
            "incomplete verification of repaired snapshot",
        )
    control(r, publication)
    if plan["custom"]:
        application(r)


def main():
    require(
        os.geteuid() > 0 and str(HERE) == "/operator/tools" and not Path("/.git").exists(),
        "run only in the credential-free private measurement guest",
    )
    os.umask(0o077)
    for p in (
        GUEST,
        GUEST / "cache",
        GUEST / "tmp",
        GUEST / "home",
        Path("/work/controller"),
        Path("/work/alternate"),
    ):
        fresh(p)
    plan = read(CONTROLS / "plan.json")
    require(
        sha(BINARY) == plan["cliSha256"]
        and sha(Path("/sdk/sdk.lock.json")) == plan["sdkLockSha256"]
        and not any(shutil.which(x, path=ENV["PATH"]) for x in ("python", "python3", "cargo", "rustc")),
        "unexpected toolchain",
    )
    host = independent.host()
    initial = independent.tree(GUEST)
    require(not any(row[1] for row in initial.values()), "preexisting cache")
    result = {
        "session": plan["session"],
        "cliSha256": plan["cliSha256"],
        "host": host,
        "steps": [],
        "controls": [],
        "initial": initial,
        "timingsNs": {},
        "status": "FAILED",
        "operatorProject": None,
        "cacheSha256": plan["cacheSha256"],
        "beginUtcNs": time.time_ns(),
    }
    try:
        exercise(Record(result, plan))
        result["status"] = "OBSERVED"
    except (
        OSError,
        ValueError,
        TypeError,
        KeyError,
        AttributeError,
        RuntimeError,
        IndexError,
        subprocess.TimeoutExpired,
    ) as error:
        with (RAW / "failure.log").open("x") as stream:
            traceback.print_exc(file=stream)
        print(f"Measurement failed. {error}", file=sys.stderr)
        return 6
    finally:
        result.update(endUtcNs=time.time_ns())
        write(RAW / "session.json", result)
    return 0


if __name__ == "__main__":
    sys.exit(main())
