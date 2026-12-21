"""Fixed developer workflow. The same script consumes live or archived frames."""

from probes import parse, require, response, sha, validate_oas
from subjects import (
    GOAL,
    PREFIX,
    PROOF,
    STALE,
    VERSION,
    checksum,
    digest,
    direct,
    encode,
    files,
    identity,
    local,
    read,
    token,
)

BUDGET_NS = 5_000_000_000


def over_budget(warm):
    require(
        all(type(v) is int and v > 0 for v in warm.values()), "invalid warm latency"
    )
    return sorted(k for k, v in warm.items() if v > BUDGET_NS)


def envelope(reply, command, status):
    require(
        reply["schemaVersion"] == 1
        and reply["command"] == command
        and type(reply["exit"]) is int
        and reply["exit"] == status
        and isinstance(reply["diagnostics"], list)
        and bool(reply["diagnostics"]) == bool(status)
        and all(row["exit"] == status for row in reply["diagnostics"]),
        "wrong command, schema, exit or diagnostics for " + command,
    )


def no_verdict(reply):
    require(
        all(
            reply[key] is None
            for key in ("proof", "elf", "sha256", "decision", "address", "port")
        )
        and reply["complete"] is not True
        and not reply["data"].get("servicePid"),
        "ineligible response references a proof, complete decision or service",
    )


def proof_hole(doc, run):
    require(doc["exit"] == 4 and doc["diagnostics"], "expected a real proof diagnostic")
    expected = GOAL + " known = ?"
    require(
        direct(run, "source/" + PROOF).read_text().splitlines()[8] == expected,
        "wrong submitted term",
    )
    for row in doc["diagnostics"]:
        require(
            row["code"] == "OPEN_GOAL"
            and row["severity"] == "error"
            and row["phase"] == "proof"
            and row["goal"] == GOAL
            and row["message"].startswith("this hole needs ")
            and row["facts"]
            and row["suggestedAction"]
            and row["permittedEdits"] == [PROOF]
            and STALE in row["protectedDependencies"]
            and row["sourceSpan"]["path"] == PROOF
            and row["generatedSpan"]["path"] == "app/" + PROOF
            and row["sourceSpan"]["line"] == row["generatedSpan"]["line"] == 9,
            "missing proof obligation, edit scope or source locations",
        )
        log = direct(run, row["logRef"]).read_text()
        require(
            row["message"] in log and expected in log,
            "diagnostic not in verifier transcript",
        )


def parity(cli, mcp):
    keys = (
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
    )
    for k in keys:
        require(encode(cli[k]) == encode(mcp[k]), "CLI and MCP disagree about " + k)
    require(
        cli["runId"] != mcp["runId"] and cli["invocationId"] != mcp["invocationId"],
        "replayed client",
    )


def frame(proc, label, method, params):
    meta = {
        PREFIX + "protocolVersion": VERSION,
        PREFIX + "clientCapabilities": {},
        PREFIX + "clientInfo": {"name": "installed-developer", "version": "1"},
    }
    index = len(proc.steps) + 1
    reply = proc.receive(
        label,
        {
            "jsonrpc": "2.0",
            "id": index,
            "method": method,
            "params": {**params, "_meta": meta},
        },
    )
    require(
        reply["jsonrpc"] == "2.0"
        and type(reply["id"]) is int
        and reply["id"] == index
        and "error" not in reply
        and reply["result"]["resultType"] == "complete",
        "invalid MCP envelope",
    )
    return reply["result"]


def tool(proc, name, args, status):
    body = frame(
        proc, name, "tools/call", {"name": "proven_" + name, "arguments": args}
    )
    doc = body["structuredContent"]
    require(
        body["isError"] is bool(status)
        and len(body["content"]) == 1
        and body["content"][0]["type"] == "text"
        and encode(parse(body["content"][0]["text"])) == encode(doc),
        "MCP error flag or text differs from structured reply",
    )
    envelope(doc, name, status)
    return doc


def rpc(tape, label, only, status):
    with tape.run(label, ["mcp"], tape.view) as proc:
        server = frame(proc, "discovery", "server/discover", {})
        require(
            VERSION in server["supportedVersions"]
            and "tools" in server["capabilities"],
            "discovery failed",
        )
        listing = frame(proc, "listing", "tools/list", {})
        require(
            listing["cacheScope"] == "private"
            and listing["ttlMs"] == 0
            and sum(x["name"] == "proven_check" for x in listing["tools"]) == 1,
            "missing check tool or non-private discovery",
        )
        info = tool(proc, "describe", {}, 0)
        require(
            info["description"]["capabilities"] == ["check"]
            and info["projectId"] == "hello"
            and info["snapshot"] == tape.subjects.source_id(tape.view),
            "wrong MCP capability, project or snapshot",
        )
        args = {
            "projectId": "hello",
            "snapshot": info["snapshot"],
            "timeoutMs": 3600000,
        }
        if only:
            args["only"] = "initial"
        doc = tool(proc, "check", args, status)
    require(proc.exit == 0, "MCP transport failed")
    return doc, proc.steps[-1]


def wire(folder, port, subjects, view):
    for target in ("hello", "openapi.json"):
        expected = f"GET /{target} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n".encode()
        require(
            direct(folder, target + ".request").read_bytes() == expected,
            "different HTTP request",
        )
        result, raw = response(direct(folder, target + ".response").read_bytes())
        initial = view == "starter"
        if target == "hello":
            message = "Hello, world!" if initial else "Hello, Proven!"
            require(result == {"message": message}, "wrong or stale /hello response")
        else:
            validate_oas(result)
            name = "hello" if initial else "hello-edited"
            require(
                digest(raw) == subjects.bundle["references/" + name + ".json"],
                "wrong live OpenAPI",
            )


class Exercise:
    def __init__(self, tape, app):
        self.tape = tape
        self.app = app
        self.runs = {}
        self.intervals = {}
        self.jobs = {}
        self.warm = {}
        self.refusals = {}

    def record(self, name, doc, step, command, *, only=False, background=None):
        view = self.tape.view
        subjects = self.tape.subjects
        run_id = token(doc["runId"])
        require(
            run_id not in self.runs and doc["projectId"] == "hello",
            "previous run returned",
        )
        token(doc["invocationId"])
        require(
            doc["snapshot"] == subjects.source_id(view), "different source identity"
        )
        failure = view == "broken"
        envelope(doc, command, 4 if failure else 0)
        run = local(self.app, "out/" + run_id)
        state = read(direct(run, "state.json"))
        require(
            state["runId"] == run_id
            and state["sourceId"] == doc["snapshot"]
            and files(local(run, "source")) == subjects.sources[view]
            and state["diagnostics"] == doc["diagnostics"],
            "stale run, source tree or diagnostics",
        )
        if command == "dev":
            require(
                doc["data"]["inputSha256"] == identity(state["inputs"]),
                "stale service generation inputs",
            )
        paths = set()
        for row in doc["artifacts"]:
            key = row["path"]
            require(
                key not in paths and sha(direct(run, key)) == row["sha256"],
                "different artifact " + key,
            )
            paths.add(key)
        if failure or command == "check":
            no_verdict(doc)
            require(
                not (run / "bin").exists() and state["proof"] is None,
                "diagnostic run published an executable or a proof",
            )
            if failure:
                proof_hole(doc, run)
            if command == "check":
                require(
                    doc["complete"] is False
                    and "diagnostics.jsonl" in paths
                    and (failure or doc["result"] == "CHECKED")
                    and not (run / "build").exists(),
                    "check skipped diagnostic evidence or attempted strict publication",
                )
        else:
            require(
                doc["proof"] == "PROVED"
                and doc["freshness"] == "CURRENT"
                and doc["elf"] == "out/" + run_id + "/bin/hello"
                and sha(direct(run, "bin/hello")) == checksum(doc["sha256"])
                and state["proof"]["identity"] == doc["sha256"]
                and {"bin/hello", "bin/publication.json", state["proof"]["receipt"]}
                <= paths,
                "incomplete, stale or mismatched publication",
            )
        self.runs[run_id] = {
            "name": name,
            "command": command,
            "view": view,
            "only": only,
            "snapshot": doc["snapshot"],
            "invocation": doc["invocationId"],
            "exit": doc["exit"],
            "file": step["file"],
            "elfSha256": doc["sha256"],
            "background": background,
            "stateSha256": sha(run / "state.json"),
            "receivedUtcNs": step["receivedUtcNs"],
        }

    def checks(self):
        tape = self.tape
        tape.edit("restored")
        for label, only in (("cold", False), ("baseline", True)):
            args = ["check", "--only", "initial"] if only else ["check"]
            doc, step = tape.cli(label, args, "restored")
            self.record(label, doc, step, "check", only=only)
            self.intervals[label] = step["elapsedNs"]
        # Each interface gets a first look at a real edit and repair, with both
        # clients using the exact same grant and the same changed proof.
        for only in (True, False):
            order = ("cli", "mcp") if only else ("mcp", "cli")
            for view in ("broken", "restored"):
                edit = tape.edit(view)
                replies = {}
                for interface in order:
                    label = f"{view}-{interface}" + ("" if only else "-full")
                    if interface == "mcp":
                        doc, step = rpc(tape, label, only, 4 if view == "broken" else 0)
                    else:
                        args = ["check", "--only", "initial"] if only else ["check"]
                        doc, step = tape.cli(label, args, view)
                    self.record(label, doc, step, "check", only=only)
                    replies[interface] = doc
                    self.warm[label] = step["elapsedNs"]
                    if interface == "mcp":
                        self.warm[label + "-including-startup"] = step["sinceLaunchNs"]
                    if interface == order[0]:
                        key = (
                            "editThroughDiagnostic"
                            if view == "broken"
                            else "repairThroughCheck"
                        )
                        self.intervals[key + ("" if only else "Mcp")] = (
                            step["receivedNs"] - edit
                        )
                parity(replies["cli"], replies["mcp"])
        self.intervals.update(self.warm)
        for key in (
            "editThroughDiagnostic",
            "repairThroughCheck",
            "editThroughDiagnosticMcp",
            "repairThroughCheckMcp",
        ):
            self.warm[key] = self.intervals[key]

    def dev(self):
        tape = self.tape
        prior = None
        with tape.run("watch", ["dev", "--json"]) as proc:
            for index, view in enumerate(
                ("starter", "restored", "broken", "restored"), 1
            ):
                label = "generation-" + str(index)
                if index == 1:
                    start = proc.start
                else:
                    start = tape.edit(view)
                    changing = proc.receive("reload-" + str(index))
                    require(
                        changing["result"] == "RELOADING"
                        and changing["data"]["generation"] == index,
                        "missing or reordered reload boundary",
                    )
                    no_verdict(changing)
                    tape.stopped(prior)
                doc = proc.receive(label)
                step = proc.steps[-1]
                self.intervals[label] = step["receivedNs"] - start
                require(doc["data"]["generation"] == index, "wrong dev generation")
                self.record(label, doc, step, "dev")
                if view == "broken":
                    require(
                        doc["result"] == "RELOAD_FAILED",
                        "broken edit not clearly identified",
                    )
                    prior = None
                    tape.stopped()
                    continue
                require(
                    doc["result"] == ("STARTING" if index == 1 else "RELOADED")
                    and doc["address"] == "127.0.0.1:8080"
                    and doc["port"] == 8080,
                    "wrong live event or loopback address",
                )
                folder = tape.live_elf(proc, doc, label)
                wire(folder, doc["port"], tape.subjects, view)
                prior = doc["data"]["servicePid"]
        require(proc.exit in (0, 130, -2), "unexpected watcher shutdown")
        tape.stopped(prior)

    def strict(self):
        self.tape.edit("restored")
        for label, view in (
            ("cold", "restored"),
            ("repeat", "restored"),
            ("broken", "broken"),
            ("repair", "restored"),
        ):
            if self.tape.view != view:
                self.tape.edit(view)
            doc, step = self.tape.cli(label, ["build", "--strict"])
            self.record(label, doc, step, "build")
            require(
                view == "broken" or doc["result"] == "PROVED",
                "strict build not verified",
            )
            self.intervals[label] = step["elapsedNs"]
        self.tape.edit("stale")
        refusal, _ = self.tape.cli("stale", ["build", "--strict"])
        envelope(refusal, "build", 3)
        no_verdict(refusal)
        require(
            any(row["code"] == "REVIEW_DRIFT" for row in refusal["diagnostics"]),
            "unreviewed dependency was not rejected by policy",
        )
        if refusal["runId"] is not None:
            key = token(refusal["runId"])
            run = local(self.app, "out/" + key)
            state = read(direct(run, "state.json"))
            require(
                key not in self.runs
                and state["runId"] == key
                and state["diagnostics"] == refusal["diagnostics"]
                and state["proof"] is None
                and not state["generated"]
                and not any(
                    (run / d).exists() for d in ("bin", "build", "check", "generated")
                ),
                "rejected snapshot launched work",
            )
            self.refusals[key] = sha(run / "state.json")
        self.tape.edit("restored")

    def exercise(self, suite):
        from jobs import background

        tape = self.tape
        created, first = tape.cli("new", ["new", "my-api"])
        envelope(created, "new", 0)
        require(
            created["result"] == "CREATED"
            and created["snapshot"] == tape.subjects.source_id("starter"),
            "wrong starter snapshot",
        )
        self.intervals["new"] = first["elapsedNs"]
        tape.snapshot("starter")
        if suite == "background":
            background(self)
        else:
            {"checks": self.checks, "dev": self.dev, "strict": self.strict}[suite]()
        tape.stopped()
        tape.snapshot("restored")
        require(
            files(self.app, True) == tape.subjects.sources["restored"],
            "final project not restored",
        )
        observed = set(self.runs) | set(self.jobs) | set(self.refusals)
        require(
            {p.name for p in local(self.app, "out").iterdir()} == observed,
            "unrelated or missing output from the isolated exercise",
        )
        return {
            "suite": suite,
            "eventsSha256": tape.done(),
            "frames": tape.steps,
            "runs": self.runs,
            "jobs": self.jobs,
            "intervalsNs": self.intervals,
            "budgetNs": BUDGET_NS,
            "overBudget": over_budget(self.warm),
            "refusals": self.refusals,
        }
