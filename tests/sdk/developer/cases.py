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
PREVIEW_NS = 3_000_000_000


def over_budget(warm, limit=BUDGET_NS):
    require(
        all(type(v) is int and v > 0 for v in warm.values()), "invalid warm latency"
    )
    return sorted(k for k, v in warm.items() if v > limit)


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


def unverified(reply, status):
    """No reader may take a preview event for a result about a proof."""
    envelope(reply, "dev", status)
    no_verdict(reply)
    require(
        reply["result"] == ("PREVIEW_FAILED" if status else "PREVIEW_UNVERIFIED")
        and reply["complete"] is False
        and reply["runId"] is reply["invocationId"] is None
        and reply["freshness"] == "UNKNOWN"
        and reply["artifacts"] == []
        and len(reply["limitations"]) == 1
        and reply["limitations"][0].startswith("Unverified preview."),
        "unlabelled preview",
    )
    row = reply["data"].get("preview")
    if status:
        require(row is None, "a failed preview names a program")
    else:
        require(
            row.keys() == {"verified", "address", "port", "pid", "sha256"}
            and row["verified"] is False
            and row["address"] == "127.0.0.1:8080"
            and row["port"] == 8080
            and checksum(row["sha256"]),
            "wrong preview identity or loopback address",
        )
    return row


class Watch:
    """One development session. The scenario calls these steps in order."""

    def __init__(self, exercise, proc):
        self.exercise = exercise
        self.tape = exercise.tape
        self.proc = proc
        self.generation = 1
        self.start = proc.start
        self.pending = True
        self.pid = self.shown = None
        self.working = []
        self.preview()

    def receive(self, label):
        doc = self.proc.receive(label)
        require(doc["data"]["generation"] == self.generation, "wrong dev generation")
        return doc

    def boundary(self, label, result):
        doc = self.receive(f"{label}-{self.generation}")
        envelope(doc, "dev", 0)
        no_verdict(doc)
        require(
            doc["result"] == result
            and doc["data"] == {"generation": self.generation}
            and doc["runId"] is None,
            "missing or reordered reload boundary",
        )

    def edit(self, view):
        self.start = self.tape.edit(view)
        if self.pending:
            self.boundary("superseded", "SUPERSEDED")
            if self.generation not in self.working:
                self.exercise.unopened.append(self.generation)
        self.generation += 1
        self.boundary("reload", "RELOADING")
        self.tape.stopped(self.pid)
        self.pid = self.shown = None
        self.pending = True

    def preview(self):
        label = f"preview-{self.generation}"
        self.previewed(label, self.receive(label))

    def previewed(self, label, doc):
        self.shown = unverified(doc, 0)
        require(
            doc["snapshot"] == self.tape.subjects.source_id(self.tape.view),
            "preview of another source",
        )
        self.pid = self.shown["pid"]
        folder, answered = self.tape.live_preview(self.proc, self.shown, label)
        wire(folder, self.shown["port"], self.tape.subjects, self.tape.view)
        self.exercise.intervals[label] = answered - self.start
        # The first preview of a session also compiles the standard library.
        if self.generation > 1:
            self.exercise.previews[label] = answered - self.start

    def save(self, view):
        self.edit(view)
        self.preview()

    def proving(self):
        self.tape.proving(self.proc)
        self.working.append(self.generation)

    def terminal(self):
        label = f"generation-{self.generation}"
        doc = self.receive(label)
        step = self.proc.steps[-1]
        self.exercise.intervals[label] = step["receivedNs"] - self.start
        self.exercise.record(label, doc, step, "dev")
        self.pending = False
        return label, doc

    def proved(self):
        label, doc = self.terminal()
        require(
            doc["result"] == ("STARTING" if self.generation == 1 else "RELOADED")
            and doc["address"] == "127.0.0.1:8080"
            and doc["port"] == 8080
            and "preview" not in doc["data"]
            and doc["data"]["servicePid"] != self.pid,
            "wrong live event or loopback address",
        )
        folder = self.tape.live_elf(self.proc, doc, label)
        wire(folder, doc["port"], self.tape.subjects, self.tape.view)
        self.pid = doc["data"]["servicePid"]
        self.shown = None

    def disproved(self):
        """The rejected program stays up as the same labelled preview."""
        _, doc = self.terminal()
        require(
            doc["result"] == "RELOAD_FAILED" and doc["data"]["preview"] == self.shown,
            "broken edit not clearly identified",
        )
        folder, _ = self.tape.live_preview(
            self.proc, self.shown, f"kept-{self.generation}"
        )
        wire(folder, self.shown["port"], self.tape.subjects, self.tape.view)

    def unreviewed(self, view):
        """No review covers this edit. It stays a preview and opens no run."""
        self.edit(view)
        starter, source = (self.tape.subjects.sources[n] for n in ("starter", view))
        paths = {path for path, _ in starter.items() ^ source.items()}
        docs = {}
        for index in (1, 2):
            label = f"unreviewed-{self.generation}-{index}"
            doc = self.receive(label)
            require(doc["result"] not in docs, "repeated event")
            docs[doc["result"]] = doc
            if doc["result"] == "PREVIEW_UNVERIFIED":
                self.previewed(label, doc)
        require(
            docs.keys() == {"PREVIEW_UNVERIFIED", "UNREVIEWED"},
            "missing preview or notice of an unreviewed source",
        )
        notice = docs["UNREVIEWED"]
        envelope(notice, "dev", 0)
        no_verdict(notice)
        row = notice["data"]["unreviewed"]
        require(
            notice["complete"] is False
            and notice["runId"] is notice["invocationId"] is None
            and notice["artifacts"] == []
            and len(notice["limitations"]) == 1
            and notice["snapshot"] == docs["PREVIEW_UNVERIFIED"]["snapshot"]
            and notice["data"].get("preview") in (None, self.shown)
            and (row["files"], row["first"]) == (len(paths), sorted(paths)[:8]),
            "an unreviewed source has a result about a proof",
        )
        self.pending = False


class Exercise:
    def __init__(self, tape, app):
        self.tape = tape
        self.app = app
        self.runs = {}
        self.intervals = {}
        self.jobs = {}
        self.warm = {}
        self.previews = {}
        self.refusals = {}
        self.stopped = {}
        self.unopened = []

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
        with tape.run("watch", ["dev", "--json"]) as proc:
            watch = Watch(self, proc)
            watch.proved()
            watch.save("restored")
            watch.proved()
            watch.save("broken")
            watch.disproved()
            watch.save("restored")
            # A daily edit usually arrives while the previous proof runs.
            watch.proving()
            watch.save("starter")
            tape.cleared(proc)
            # It can also arrive while the next proof still reads the SDK.
            watch.save("restored")
            watch.proved()
            watch.unreviewed("stale")
            watch.save("restored")
            watch.proving()
        require(proc.exit in (0, 130, -2), "unexpected watcher shutdown")
        tape.stopped(watch.pid)
        tape.quiet()
        self.abandoned(len(watch.working))

    def abandoned(self, count):
        """Runs that an edit or the final signal stopped hold no result.

        A proof that was stopped before it had opened the SDK leaves no run.
        The host seals only a run that matches the project. An edit therefore
        leaves a command record, and a state only if the old source returned
        before the host was done. Whether that run names the edit or the stop
        depends on the same moment. The signal changes no source, so the last
        run is always sealed as cancelled.
        """
        subjects = self.tape.subjects
        accepted = {subjects.source_id(view): view for view in ("starter", "restored")}
        left = {p.name for p in local(self.app, "out").iterdir()}
        left -= self.runs.keys() | self.refusals.keys()
        require(len(left) == count, "missing or unexplained stopped run")
        for key in sorted(left):
            run = local(self.app, "out/" + token(key))
            records = [p.name for p in local(run, "commands").iterdir()]
            require(len(records) == 1, "missing or repeated stopped command")
            path = direct(run, "commands/" + records[0])
            row = read(path)
            require(
                row["runId"] == key
                and row["command"] == "dev"
                and records[0] == token(row["invocation"]) + ".json"
                and row["source"] in accepted
                and row["exit"] in (3, 6),
                "different stopped command",
            )
            sealed = (run / "state.json").exists()
            if sealed:
                state = read(direct(run, "state.json"))
                require(
                    state["runId"] == key
                    and state["sourceId"] == row["source"]
                    and state["proof"] is None
                    and [d["code"] for d in state["diagnostics"]]
                    == ["INPUT_DRIFT" if row["exit"] == 3 else "CANCELLED"],
                    "a stopped run is sealed with a result",
                )
            require(not (run / "bin").exists(), "a stopped run published a program")
            self.stopped[key] = {
                "view": accepted[row["source"]],
                "invocation": row["invocation"],
                "exit": row["exit"],
                "commandSha256": sha(path),
                "stateSha256": sha(run / "state.json") if sealed else None,
            }
        require(
            any(
                (row["view"], row["exit"]) == ("restored", 6) and row["stateSha256"]
                for row in self.stopped.values()
            ),
            "the run that the signal stopped is not sealed",
        )

    def refused(self, reply):
        if reply["runId"] is None:
            return
        key = token(reply["runId"])
        run = local(self.app, "out/" + key)
        state = read(direct(run, "state.json"))
        require(
            key not in self.runs
            and state["runId"] == key
            and state["diagnostics"] == reply["diagnostics"]
            and state["proof"] is None
            and not state["generated"]
            and not any(
                (run / d).exists() for d in ("bin", "build", "check", "generated")
            ),
            "rejected snapshot launched work",
        )
        self.refusals[key] = sha(run / "state.json")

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
        self.refused(refusal)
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
        observed = {*self.runs, *self.jobs, *self.refusals, *self.stopped}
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
            "previewsNs": self.previews,
            "previewBudgetNs": PREVIEW_NS,
            "overBudget": over_budget(self.warm)
            + over_budget(self.previews, PREVIEW_NS - 1),
            "refusals": self.refusals,
            "stopped": self.stopped,
            "unopened": self.unopened,
        }
