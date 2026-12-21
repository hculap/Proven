"""The fixed cases are used twice, once live and once against retained inert data."""

from cases import envelope, no_verdict
from jobs import ACTIVE, PHASES, Jobs, status
from limits import SUITES, VIEWS, missed, outcome, uncertainty, window
from observe import Service, start_published, stop_published
from probes import require, sha
from subjects import (
    GOAL,
    PROOF,
    STALE,
    checksum,
    direct,
    encode,
    files,
    identity,
    local,
    read,
    token,
    write,
)


def rejection(fixture, run, reply, state):
    no_verdict(reply)
    require(
        not (run / "bin").exists() and state["proof"] is None, "published broken proof"
    )
    require(len(reply["diagnostics"]) == 1, "wrong or ambiguous failure")
    row = reply["diagnostics"][0]
    src, dest = row["sourceSpan"], row["generatedSpan"]
    require(
        row["code"] == "OPEN_GOAL"
        and row["severity"] == "error"
        and row["phase"] == "proof"
        and row["goal"] == GOAL
        and row["message"].startswith("this hole needs ")
        and row["suggestedAction"]
        and row["facts"]
        and STALE in row["protectedDependencies"]
        and row["permittedEdits"] == [PROOF]
        and src["path"] == PROOF
        and dest["path"] == "app/" + PROOF
        and src["line"] == dest["line"] == fixture.line
        and src["column"] == dest["column"] == 1
        and src["endLine"] == dest["endLine"] == fixture.line + 1
        and src["endColumn"] == dest["endColumn"] == 1,
        "failure not attributed to the exact broken edit",
    )
    log = direct(run, row["logRef"]).read_text()
    require(
        row["message"] in log
        and GOAL + " known = ?" in log
        and f"--> app/{PROOF}:{fixture.line}:{fixture.column}"
        in {line.strip() for line in log.splitlines()},
        "failure absent from raw proof log",
    )


def confirm(fixture, app, command, view, reply):
    """Stop only on a final verdict and published bytes, or the real expected rejection."""
    broken = view == "broken"
    envelope(reply, command, 4 if broken else 0)
    key = token(reply["runId"])
    require(
        reply["projectId"] == fixture.name
        and reply["snapshot"] == fixture.source_id(view),
        "wrong run, policy or project",
    )
    run = local(app, "out/" + key)
    state = read(direct(run, "state.json"))
    require(
        state["runId"] == key
        and state["sourceId"] == reply["snapshot"]
        and files(local(run, "source")) == fixture.sources[view]
        and encode(reply["diagnostics"]) == encode(state["diagnostics"]),
        "stale run evidence",
    )
    if command == "dev":
        require(
            reply["data"]["inputSha256"] == identity(state["inputs"]),
            "stale generation",
        )
    if broken:
        rejection(fixture, run, reply, state)
    else:
        elf = "bin/" + fixture.publication
        pin = checksum(reply["sha256"])
        proofer = state["proof"]
        require(
            reply["freshness"] == "CURRENT"
            and reply["proof"] == "PROVED"
            and reply["elf"] == "out/" + key + "/" + elf
            and proofer["identity"] == pin
            and sha(direct(run, elf)) == pin,
            "incomplete or stale publication",
        )
        paths = {row["path"]: row["sha256"] for row in reply["artifacts"]}
        require(
            len(paths) == len(reply["artifacts"])
            and paths[elf] == pin
            and all(
                sha(direct(run, path)) == paths[path]
                for path in ("bin/publication.json", proofer["receipt"])
            ),
            "wrong verdict, publication receipt or ELF",
        )
    return run, state


def require_delta(view, service, previous):
    primary = service.targets[0][0]
    require(
        primary in service.results and service.results[primary]["status"] == 200,
        "missing response",
    )
    if view != "baseline":
        prior = previous[primary]
        require(
            prior["valueSha256"] != service.results[primary]["valueSha256"],
            "unchanged response",
        )


class Exercise:
    def __init__(self, tape, app, suite):
        self.tape, self.app, self.suite = tape, app, suite
        self.command = SUITES[suite][1]
        self.runs, self.jobs, self.intervals = {}, {}, {}
        self.windows, self.extra, self.previous = [], [], {}
        self.frames = set()
        self.active = {}
        self.subjects = tape.subjects

    def close(self, mark, reply, step, *, watcher=None):
        tape = self.tape
        view = tape.view
        result = outcome(self.suite, view)
        require(
            reply["result"] == result
            and reply["runId"] not in self.runs
            and reply["invocationId"] not in self.frames,
            "unexpected outcome or replayed identifiers",
        )
        self.frames.add(token(reply["invocationId"]))
        key = token(reply["runId"])
        run, state = confirm(self.subjects, self.app, self.command, view, reply)
        if view != "broken":
            self.active[reply["snapshot"]] = key
        tape.latest(self.active)
        pid = service = None
        if watcher is not None and view != "broken":
            require(
                reply["address"] == "127.0.0.1:8080" and reply["port"] == 8080,
                "endpoint mismatch",
            )
            pid = reply["data"]["servicePid"]
            service = Service(tape, view, reply, pid, watcher)
            service.request(0)
            require_delta(view, service, self.previous)
        elif view == "broken":
            tape.stopped()
        if self.suite == "background":
            job = self.jobs[key]["final"]
            require(
                job["activePublication"] is (view != "broken"),
                "wrong active worker publication",
            )
        stop = tape.instant("checked-" + view)
        start = mark["atNs"]
        elapsed = window(
            self.suite,
            view,
            start,
            stop,
            result,
            key,
            reply["sha256"],
            pid,
            self.windows,
        )
        require(
            step["receivedNs"] <= stop
            and step["receivedNs"] > start
            and (watcher is not None or step["startNs"] >= start),
            "command or completion predates save",
        )
        self.windows.append(elapsed)
        upper = uncertainty(elapsed, mark["startNs"])
        self.extra.append(upper)
        if tape.live:
            write(
                tape.root / (view + ".window.json"),
                {"window": elapsed, "bracket": upper},
            )
        else:
            require(
                encode(read(direct(tape.root, view + ".window.json")))
                == encode({"window": elapsed, "bracket": upper}),
                "altered timing record",
            )
        paths = {}
        for artifact in reply["artifacts"]:
            path = artifact["path"]
            require(
                path not in paths and sha(direct(run, path)) == artifact["sha256"],
                "incorrect evidence file",
            )
            paths[path] = artifact["sha256"]
        if view != "broken":
            if watcher is not None:
                service.rest()
            else:
                child = []
                try:
                    service = start_published(tape, view, reply, child)
                    service.request(0)
                    require_delta(view, service, self.previous)
                    service.rest()
                    stop_published(tape, service, child)
                finally:
                    if tape.live and child and child[0].poll() is None:
                        child[0].kill()
                        child[0].wait(timeout=10)
            self.previous = service.results
        self.runs[key] = {
            "name": view,
            "view": view,
            "command": self.command,
            "file": step["file"],
            "invocation": reply["invocationId"],
            "receivedUtcNs": step["receivedUtcNs"],
            "snapshot": reply["snapshot"],
            "inputsSha256": identity(state["inputs"]),
            "proof": state["proof"],
            "elfSha256": reply["sha256"],
            "exit": reply["exit"],
            "stateSha256": sha(direct(run, "state.json")),
            "artifacts": paths,
            "background": self.jobs[key]["final"] if key in self.jobs else None,
            "listenerPid": service.pid if service else None,
            "wire": service.results if service else {},
        }
        tape.snapshot(view)
        return pid

    def watch(self):
        tape = self.tape
        prior = None
        with tape.run("watch", ["dev", "--json"]) as proc:
            for index, view in enumerate(VIEWS, 1):
                if index == 1:
                    mark = {"atNs": proc.start, "startNs": proc.start}
                else:
                    mark = tape.edit(view)
                    changing = proc.receive(f"reload-{index}")
                    envelope(changing, "dev", 0)
                    no_verdict(changing)
                    require(
                        changing["result"] == "RELOADING"
                        and changing["data"]["generation"] == index,
                        "missing or reordered reload boundary",
                    )
                    tape.stopped(prior)
                reply = proc.receive(f"generation-{index}")
                require(reply["data"]["generation"] == index, "wrong generation number")
                prior = self.close(mark, reply, proc.steps[-1], watcher=proc.pid)
        require(proc.exit in (0, -2, 130), "watcher shutdown failure")
        tape.stopped(prior)

    def poll(self, jobs, key):
        item = self.jobs[key]
        name = item["name"]
        expected = outcome(self.suite, name)
        last = 0
        for poll in range(10000):
            doc, step = self.tape.cli(
                f"{name}-status-{poll}", ["prove", "--status", key]
            )
            require(
                step["receivedNs"] - jobs.since[key] <= 3_600_000_000_000,
                "background timeout",
            )
            jobs.fresh(doc)
            active = doc["result"] in ACTIVE
            job = status(doc, item["queued"], doc["result"] if active else expected)
            phase = PHASES.index(job["phase"])
            require(
                phase >= last
                and job["activePublication"] is (doc["result"] == "PROVED"),
                "phase regression or wrong active publication",
            )
            last = phase
            if active:
                continue
            run = local(self.app, "out/" + key)
            require(
                job["submittedAtMs"] <= job["startedAtMs"] <= job["finishedAtMs"]
                and token(job["workerInvocationId"]) != doc["invocationId"]
                and job["incremental"]
                == {
                    "path": "check/incremental.json",
                    "sha256": sha(direct(run, "check/incremental.json")),
                },
                "unattributed worker or diagnostic trial",
            )
            if expected == "PROVED":
                receipt = read(direct(run, "state.json"))["proof"]["receipt"]
                require(
                    job["verdict"]
                    == {"path": receipt, "sha256": sha(direct(run, receipt))},
                    "unrelated terminal worker receipt",
                )
            item["final"] = job
            return doc, step
        raise TimeoutError("no terminal job reply")

    def strict(self):
        tape = self.tape
        jobs = Jobs(self)
        for index, view in enumerate(VIEWS):
            if index:
                mark = tape.edit(view)
            if self.suite == "background":
                key = jobs.start(view)
                start = jobs.since[key]
                reply, step = self.poll(jobs, key)
            else:
                reply, step = tape.cli(view, [self.command, "--strict"])
                start = step["startNs"]
            if index:
                require(mark["atNs"] <= start, "command issued before save")
            else:
                mark = {"atNs": start, "startNs": start}
            self.close(mark, reply, step)

    def measure(self):
        tape = self.tape
        tape.stopped()
        start = tape.instant("setup")
        tape.latest({})
        tape.edit("baseline")
        tape.snapshot("baseline")
        ready = tape.instant("ready")
        if self.command == "dev":
            self.watch()
        else:
            self.strict()
        tape.stopped()
        tape.snapshot("repair")
        require(
            files(self.app, True) == self.subjects.sources["repair"]
            and {p.name for p in local(self.app, "out").iterdir()} == self.runs.keys()
            and files(local(self.app.parent, "previous"))
            == {
                view + "/" + k: v
                for view in VIEWS[:-1]
                for k, v in self.subjects.sources[view].items()
            },
            "unrelated or missing final source or run",
        )
        return {
            "suite": self.suite,
            "eventsSha256": tape.done(),
            "frames": tape.steps,
            "runs": self.runs,
            "jobs": self.jobs,
            "windows": self.windows,
            "brackets": self.extra,
            "setupNs": ready - start,
            "overBudget": missed(self.suite, self.windows),
            "ambiguous": [r["view"] for r in self.extra if r["ambiguous"]],
        }
