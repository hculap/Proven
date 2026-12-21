"""Fixed scenarios shared between the clean guest and the read-only reader."""

from contextlib import contextmanager

from control import CLI, LOCK, OWNER, REV, RefusedStartup
from probes import require, response, sha, validate_oas
from records import (
    BUILD,
    CANCEL,
    CHECK,
    MOUNTS,
    PUBLISH,
    STAGE,
    USE,
    WORKER,
    Chain,
    envelope,
    kept,
    no_effect,
    no_verdict,
    refusal,
    single,
    unchanged_prior,
)
from subjects import APP, digest, direct, identity, local, read, token


def selected(plan, fault):
    if fault is None:
        return plan
    if fault in MOUNTS:
        return ()
    return plan[: plan.index(fault) + 1]


def wire(folder, subjects, view):
    for target in ("hello", "openapi.json"):
        expected = (
            f"GET /{target} HTTP/1.1\r\nHost: 127.0.0.1:8080\r\nConnection: close\r\n\r\n"
        ).encode()
        require(
            direct(folder, target + ".request").read_bytes() == expected,
            "different HTTP request",
        )
        result, raw = response(direct(folder, target + ".response").read_bytes())
        initial = view == "starter"
        if target == "hello":
            expected = "Hello, world!" if initial else "Hello, Proven!"
            require(result == {"message": expected}, "stale service reply")
        else:
            validate_oas(result)
            name = "hello" if initial else "hello-edited"
            require(
                digest(raw) == subjects.bundle["references/" + name + ".json"],
                "stale schema",
            )


class Exercise:
    def __init__(self, tape, app, replay=None):
        self.tape = tape
        self.chain = Chain(tape, app, replay)
        self.app = app
        self.subjects = tape.subjects
        self.generation = 0
        self.service = None
        self.terminal = {}
        self.last_check = None

    @contextmanager
    def loss(self, name, plan, fault):
        """Arm before starting the CLI, triggering an edit or launching the worker."""
        if self.tape.live:
            print(name, fault or "intact", flush=True)
        steps = selected(plan, fault)
        event = {"steps": steps, "lost": None}
        if fault is None or fault in MOUNTS:
            yield event
        else:
            stage = STAGE.get(fault, "authorize")
            ordinal = sum(STAGE.get(s, "authorize") == stage for s in steps)
            with self.tape.loss(stage, ordinal) as observer:
                yield event
                event["lost"] = self.tape.lost(name, observer, stage, ordinal)

    def start(self):
        tape = self.tape
        tape.mount("intact")
        doc, _ = tape.cli("new", ["new", "my-api"])
        envelope(doc, "new", 0)
        no_verdict(doc)
        require(
            doc["result"] == "CREATED"
            and doc["projectId"] == "hello"
            and doc["snapshot"] == self.subjects.source_id("starter")
            and doc["data"]["projectPath"] == str(APP)
            and doc["runId"] is None,
            "different starter",
        )
        tape.snapshot("starter")
        before, after = self.chain.observe("new")
        no_effect(before, after)
        actor = token(doc["invocationId"])
        self.chain.verify(
            "new",
            tape.view,
            before,
            after,
            "new",
            actor,
            ("copy-starter",),
            actor,
            requested=doc["data"]["request"],
        )
        self.chain.record("new", doc)

    def rejected(self, label):
        before, after = self.chain.observe(label)
        no_effect(before, after)
        require(
            before["requests"] == after["requests"]
            and before["previousSha256"] == after["previousSha256"],
            "unexpected checker call despite broken SDK",
        )

    def strict(self, name, fault=None):
        with self.loss(name, BUILD, fault) as event:
            doc, _ = self.tape.cli(name, ["build", "--strict"])
        if fault:
            refusal(doc, "build", fault, event["lost"])
        else:
            envelope(doc, "build", 0)
            require(doc["result"] == "PROVED", "no strict artifact")
        if fault in MOUNTS:
            self.rejected(name)
        else:
            self.chain.completed(name, doc, "build", self.tape.view, **event)
        self.chain.record(name, doc, fault, event["lost"])
        self.tape.stopped()

    def reload(self, proc, name, fault=None):
        self.generation += 1
        first = self.generation == 1
        tape = self.tape
        with self.loss(name, BUILD, fault) as event:
            if not first:
                tape.edit("restored" if tape.view == "starter" else "starter")
                changing = proc.receive(name + "-change")
                envelope(changing, "dev", 0)
                no_verdict(changing)
                require(
                    changing["data"] == {"generation": self.generation}
                    and changing["result"] == "RELOADING"
                    and changing["runId"] is None,
                    "missing stop boundary",
                )
                # Polling the live image also checks the SDK. Change the
                # mount only after the watcher has acknowledged retirement.
                tape.stopped(self.service)
                self.service = None
                if fault in MOUNTS:
                    tape.mount(fault)
            doc = proc.receive(name)
        require(doc["data"]["generation"] == self.generation, "generation changed")
        if fault:
            refusal(doc, "dev", fault, event["lost"], result="RELOAD_FAILED")
            tape.stopped()
        else:
            envelope(doc, "dev", 0)
            require(
                doc["result"] == ("STARTING" if first else "RELOADED")
                and doc["port"] == 8080
                and doc["address"] == "127.0.0.1:8080",
                "wrong service generation",
            )
            wire(tape.live_elf(proc, doc, name), self.subjects, tape.view)
            self.service = doc["data"]["servicePid"]
        if fault in MOUNTS:
            self.rejected(name)
        else:
            self.chain.completed(name, doc, "dev", tape.view, **event)
        self.chain.record(name, doc, fault, event["lost"])

    def diagnostic(self, name, fault=None):
        with self.loss(name, CHECK, fault) as event:
            doc, _ = self.tape.cli(name, ["check", "--only", "initial"])
        if fault:
            refusal(doc, "check", fault, event["lost"])
        else:
            envelope(doc, "check", 0)
            no_verdict(doc)
            require(
                doc["result"] == "CHECKED" and doc["complete"] is False,
                "incomplete or promoted filtered trial",
            )
        if fault in MOUNTS:
            self.rejected(name)
        else:
            self.chain.completed(name, doc, "check", self.tape.view, **event)
        if not fault:
            key = token(doc["runId"])
            run = local(self.app, "out/" + key)
            incremental = read(direct(run, "check/incremental.json"))
            trial = doc["data"]["development"]
            require(
                trial["only"] == "initial"
                and trial["phase"] == "trial"
                and trial["status"] == "PASSED"
                and not trial["diagnostics"]
                and trial["attempts"]
                and all(
                    a["only"] == "initial"
                    and a["exitCode"] == 0
                    and not a["timeout"]
                    and not a["truncated"]
                    and direct(run, "check/link/" + a["logRef"]).is_file()
                    and direct(run, "check/link/" + a["stdoutRef"]).is_file()
                    for a in trial["attempts"]
                )
                and incremental["format"] == "proven.incremental.v1"
                and incremental["runId"] == key
                and incremental["sourceSha256"] == doc["snapshot"]
                and incremental["compilerSha256"] == self.subjects.compiler
                and incremental["cliSha256"] == CLI
                and incremental["sdkSha256"] == LOCK
                and incremental["complete"] is incremental["strict"] is False
                and incremental["units"]
                and incremental["originRunId"] == self.last_check
                and incremental["mode"] == ("WARM" if self.last_check else "COLD")
                and incremental["missReason"] == (None if self.last_check else "EMPTY"),
                "unrelated or unfiltered diagnostic trial",
            )
            self.last_check = key
        self.chain.record(name, doc, fault, event["lost"])
        self.tape.stopped()

    def builds(self):
        self.strict("initial")
        self.diagnostic("diagnostic-cold")
        self.diagnostic("diagnostic-warm")
        for fault in MOUNTS:
            self.tape.mount(fault)
            self.diagnostic("diagnostic-" + fault, fault)
            self.strict("negative-" + fault, fault)
            self.tape.mount("intact")
            self.diagnostic("diagnostic-recovered-" + fault)
            self.strict("recovered-" + fault)
        for step in CHECK:
            self.diagnostic("diagnostic-loss-" + step, step)
            self.diagnostic("diagnostic-recovered-" + step)
        for step in BUILD:
            self.strict("negative-" + step, step)
            self.strict("recovered-" + step)

    def watch(self):
        with self.tape.run("watch", ["dev", "--json"]) as proc:
            self.reload(proc, "initial")
            # Leave both accepted snapshots in storage before the first refusal.
            self.reload(proc, "edited")
            for fault in (*MOUNTS, *BUILD):
                self.reload(proc, "negative-" + fault, fault)
                if fault in MOUNTS:
                    self.tape.mount("intact")
                self.reload(proc, "recovered-" + fault)
            self.reload(proc, "restored-starter")
        require(proc.exit in (0, 130, -2), "unexpected watcher shutdown")
        self.tape.stopped(self.service)

    def submit_denied(self, label, fault):
        with self.loss(label, WORKER, fault) as event:
            doc, _ = self.tape.cli(label, ["prove", "--background"])
        refusal(doc, "prove", fault, event["lost"])
        require(doc["runId"] is None, "submission was acknowledged")
        key = None
        if fault in MOUNTS:
            self.rejected(label)
        else:
            before, after = self.chain.observe(label)
            key = token(single(kept(before["runs"], after["runs"], "earlier job")))
            # Run::start reserves a directory before requesting submission permission.
            unchanged_prior(
                before, after, key, self.subjects.source_id(self.tape.view), False
            )
            require(after["runs"][key] == identity({}), "denied submission wrote files")
            self.chain.verify(
                label,
                self.tape.view,
                before,
                after,
                "prove",
                key,
                event["steps"],
                doc["invocationId"],
                lost=event["lost"],
            )
        self.chain.record(label, doc, fault, event["lost"], run=key)
        self.tape.stopped()

    def display(self, label, key, fault=None):
        with self.loss(label, ("read",), fault) as event:
            doc, _ = self.tape.cli(label, ["prove", "--status", key])
        row, state, denial = self.terminal[key]
        if fault:
            refusal(doc, "prove", fault, event["lost"])
            require(
                doc["runId"] is None and not doc["artifacts"],
                "unauthorized job details",
            )
        else:
            if denial:
                refusal(
                    doc, "prove", denial["steps"][-1], denial["lost"], result="FAILED"
                )
            else:
                envelope(doc, "prove", 0)
                self.chain.reply(
                    local(self.app, "out/" + key),
                    doc,
                    state,
                    self.chain.artifacts[key][1],
                )
            expected = {
                k: v
                for k, v in row.items()
                if k
                not in (
                    "owner",
                    "authority",
                    "latestAtSubmission",
                    "workerStart",
                    "challenge",
                    "result",
                    "diagnostics",
                )
            }
            require(
                doc["runId"] == key
                and doc["result"] == row["result"]
                and doc["snapshot"] == row["snapshot"]
                and doc["complete"] is (denial is None)
                and doc["diagnostics"] == row["diagnostics"] == state["diagnostics"]
                and doc["data"]["background"]
                == {
                    **expected,
                    "format": "proven.background.v1",
                    "activePublication": self.chain.previous["latest"].get(
                        row["snapshot"]
                    )
                    == key,
                },
                "display gave wrong job, verdict or latest state",
            )
        if fault in MOUNTS:
            self.rejected(label)
        else:
            before, after = self.chain.observe(label)
            no_effect(before, after)
            self.chain.verify(
                label,
                self.tape.view,
                before,
                after,
                "prove",
                key,
                event["steps"],
                doc["invocationId"],
                lost=event["lost"],
                requested=None if fault else doc["data"]["request"],
            )
        self.chain.record(label, doc, fault, event["lost"], run=key)

    def background(self, label, fault=None):
        with self.loss(label, WORKER, fault) as event:
            doc, _ = self.tape.cli(label, ["prove", "--background"])
            envelope(doc, "prove", 0)
            no_verdict(doc)
            key = token(doc["runId"])
            queued = doc["data"]["background"]
            require(
                doc["result"] == queued["phase"] == "QUEUED"
                and doc["complete"] is False
                and queued["jobId"] == key
                and queued["verdict"] is None
                and queued["activePublication"] is False
                and queued["workerInvocationId"] is None,
                "unexpected completed or unbound submission",
            )
            # Do not race a CLI poll against the observer. Wait on the real worker,
            # then request status via the independent display gate.
            status = self.tape.worker(key, queued["workerPid"])
            require(
                status == (6 if fault else 0), "worker status does not match the fault"
            )
        # No worker challenge leaves the namespace. Only the completed row is eligible.
        if self.tape.live:
            path = direct(self.tape.private, "background/" + key + ".json")
        else:
            path = direct(self.tape.journal, "background/" + key + ".json")
        row = read(path)
        view = self.tape.view
        prior = self.chain.previous["latest"].get(doc["snapshot"])
        state = self.chain.completed(label, doc, "prove", view, **event, terminal=row)
        require(
            sha(path) == self.chain.previous["jobs"][key]
            and row["owner"] == OWNER
            and row["jobId"] == key
            and row["authority"] == LOCK
            and row["challenge"] is None
            and row["phase"] == "DONE"
            and row["supersededBy"] is None
            and row["result"] == ("FAILED" if fault else "PROVED")
            and row["latestAtSubmission"] == prior
            and row["snapshot"] == doc["snapshot"]
            and row["revision"] == REV
            and row["submittedAtMs"] <= row["startedAtMs"] <= row["finishedAtMs"]
            and row["diagnostics"] == state["diagnostics"]
            and all(
                row[k] == queued[k]
                for k in (
                    "jobId",
                    "snapshot",
                    "revision",
                    "workerPid",
                    "submissionSha256",
                    "inputsSha256",
                    "submittedAtMs",
                )
            ),
            "unrelated terminal worker",
        )
        run = local(self.app, "out/" + key)
        submission = read(
            direct(run, "background/submission.json"), row["submissionSha256"]
        )
        require(
            submission
            == {
                "format": "proven.background.submission.v1",
                "runId": key,
                "invocation": doc["invocationId"],
                "command": "prove",
                "argv": ["prove", "--background"],
                "source": doc["snapshot"],
                "inputs": identity(self.subjects.inputs(view)),
                "cliSha256": CLI,
                "revision": REV,
                "submittedAtMs": row["submittedAtMs"],
                "authorization": state["checkerReceipts"][0],
            }
            and row["inputsSha256"] == submission["inputs"]
            and row["verdict"]
            == (None if fault else pin(run, state["proof"]["receipt"]))
            and row["incremental"]
            == (
                pin(run, "check/incremental.json")
                if fault in (None, "build", PUBLISH)
                else None
            ),
            "different background submission, trial or terminal receipt",
        )
        command = read(
            direct(run, "commands/" + token(row["workerInvocationId"]) + ".json")
        )
        require(
            command["argv"] == ["prove", "--worker", key, "--json"]
            and command["workerPid"] == row["workerPid"]
            and command["submittedAtMs"] == row["submittedAtMs"]
            and command["startedAtMs"] == row["startedAtMs"]
            and row["startedAtMs"] <= command["finishedAtMs"] <= row["finishedAtMs"],
            "worker command is not bound to the queued and terminal records",
        )
        self.terminal[key] = (row, state, event if fault else None)
        self.chain.record(label, doc, fault, event["lost"])
        self.display(label + "-status", key)
        self.tape.stopped()
        return key

    def restart(self, name, key, fault=None):
        args = ["dev", "--json"]
        pid = None
        with self.loss(name, (USE,), fault) as event:
            process = (
                RefusedStartup(self.tape, name, args, None)
                if fault
                else self.tape.run(name, args)
            )
            with process as proc:
                doc = proc.receive("first")
                if not fault:
                    envelope(doc, "dev", 0)
                    require(
                        doc["result"] == "STARTING"
                        and doc["data"]["generation"] == 1
                        and doc["port"] == 8080
                        and doc["address"] == "127.0.0.1:8080",
                        "expected first-generation service",
                    )
                    wire(
                        self.tape.live_elf(proc, doc, "service"),
                        self.subjects,
                        self.tape.view,
                    )
                    pid = doc["data"]["servicePid"]
        if fault:
            refusal(doc, "dev", fault, event["lost"])
            require(proc.exit == doc["exit"], "wrong refused startup exit")
        else:
            require(proc.exit in (0, 130, -2), "unexpected service shutdown")
        self.tape.stopped(pid)
        if fault in MOUNTS:
            self.rejected(name)
        else:
            self.chain.reuse(key, name, doc, event["lost"])
        self.chain.record(name, doc, fault, event["lost"], run=key)

    def cancel(self, name, key, fault=None):
        # Deliberately terminal. An intact authorization reaches JOB_FINISHED,
        # while denial must happen before the controller looks up the job.
        with self.loss(name, (CANCEL,), fault) as event:
            doc, _ = self.tape.cli(name, ["prove", "--cancel", key])
        if fault:
            refusal(doc, "prove", fault, event["lost"])
        else:
            envelope(doc, "prove", 3)
            no_verdict(doc)
            issue = doc["diagnostics"][0]
            require(
                doc["result"] == "REJECTED"
                and not doc["data"]
                and issue["code"] == "JOB_FINISHED"
                and issue["exit"] == 3
                and issue["severity"] == "error"
                and issue["phase"] == "policy"
                and issue["message"] == "The requested proof job has already stopped",
                "intact cancellation did not reach a terminal job",
            )
        require(
            doc["runId"] is None and not doc["artifacts"], "cancel returned job details"
        )
        if fault in MOUNTS:
            self.rejected(name)
        else:
            before, after = self.chain.observe(name)
            no_effect(before, after)
            self.chain.verify(
                name,
                self.tape.view,
                before,
                after,
                "prove",
                key,
                event["steps"],
                doc["invocationId"],
                lost=event["lost"],
            )
        self.chain.record(name, doc, fault, event["lost"], run=key)

    def jobs(self):
        current = self.background("initial")
        for fault in MOUNTS:
            self.restart(fault + "-prior-use", current)
            self.cancel(fault + "-prior-cancel", current)
            self.tape.mount(fault)
            self.restart(fault + "-use", current, fault)
            self.cancel(fault + "-cancel", current, fault)
            self.display(fault + "-display", current, fault)
            self.submit_denied(fault + "-submit", fault)
            self.tape.mount("intact")
            self.restart(fault + "-use-recovered", current)
            self.cancel(fault + "-cancel-recovered", current)
            self.display(fault + "-display-recovered", current)
            current = self.background(fault + "-recovered")
        self.cancel("cancel-prior", current)
        self.cancel("cancel-loss", current, CANCEL)
        self.cancel("cancel-recovered", current)
        self.restart("use-prior", current)
        self.restart("use-loss", current, USE)
        self.restart("use-recovered", current)
        self.display("display-loss", current, "read")
        self.display("display-recovered", current)
        self.submit_denied("submit-loss", "background-submit")
        current = self.background("submit-recovered")
        for step in WORKER[1:]:
            self.background("worker-loss-" + step, step)
            self.display("prior-still-active-" + step, current)
            current = self.background("worker-recovered-" + step)

    def run(self, suite):
        self.start()
        if suite == "dev":
            self.watch()
        elif suite == "strict":
            self.builds()
        else:
            require(suite == "background", "unsupported consumer")
            self.jobs()
        self.tape.stopped()
        self.tape.snapshot("starter")
        return self.chain.end(suite)


def pin(run, path):
    return {"path": path, "sha256": sha(direct(run, path))}
