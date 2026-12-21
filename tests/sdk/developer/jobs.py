"""Exercise the CLI job protocol through the installed launcher and fresh status requests."""

import os
import time
from pathlib import Path

from cases import envelope, no_verdict
from probes import native, require, sha, tracer
from subjects import BINARY, checksum, direct, local, read, token

ACTIVE = ("QUEUED", "RUNNING")
PHASES = ("QUEUED", "PREPARING", "INCREMENTAL", "STRICT", "DONE")
STABLE = (
    "jobId",
    "snapshot",
    "revision",
    "workerPid",
    "submissionSha256",
    "inputsSha256",
    "submittedAtMs",
)


def status(reply, original, expected, *, by=None, cancel=False):
    code = {"CANCELLED": 0 if cancel else 6, "SUPERSEDED": 6, "FAILED": 4}.get(
        expected, 0
    )
    envelope(reply, "prove", code)
    job = reply["data"]["background"]
    require(
        reply["result"] == expected
        and reply["runId"] == job["jobId"]
        and reply["snapshot"] == job["snapshot"]
        and job["format"] == "proven.background.v1"
        and all(job[k] == original[k] for k in STABLE)
        and job["phase"] in PHASES
        and job["supersededBy"] == by
        and reply["complete"] is (expected == "PROVED"),
        "mismatched job, completion state or replacement",
    )
    if expected in ACTIVE:
        require(
            job["phase"] != "DONE"
            and job["finishedAtMs"] is None
            and (expected == "QUEUED") == (job["phase"] == "QUEUED"),
            "invalid active job",
        )
    else:
        require(
            job["phase"] == "DONE" and job["finishedAtMs"] >= job["submittedAtMs"],
            "missing terminal timing",
        )
    if code in (4, 6):
        reason = "OPEN_GOAL" if expected == "FAILED" else expected
        require(
            all(d["code"] == reason for d in reply["diagnostics"]),
            "different stop cause",
        )
    if expected != "PROVED":
        no_verdict(reply)
        require(job["verdict"] is None, "non-affirmative job carries a verdict")
    return job


def worker(tape, meta):
    pid = meta["workerPid"]
    require(type(pid) is int and pid > 1, "unidentified job process")
    expected = [str(BINARY), "prove", "--worker", meta["jobId"], "--json"]

    def inspect():
        root = Path("/proc", str(pid))
        exe = root / "exe"
        return {
            "path": os.readlink(exe),
            "sha256": native(exe),
            "tracerPid": tracer(root),
            "args": (root / "cmdline").read_bytes().decode().split("\0"),
            "atNs": time.monotonic_ns(),
        }

    obs = tape.event({"kind": "worker", "pid": pid, "runId": meta["jobId"]}, inspect)
    require(
        obs["path"] == str(BINARY)
        and obs["sha256"] == tape.subjects.cli
        and obs["tracerPid"] == 0
        and obs["args"] == [*expected, ""],
        "wrong background worker",
    )


class Jobs:
    def __init__(self, exercise):
        self.exercise = exercise
        self.tape = exercise.tape
        self.requests = set()
        self.since = {}

    def fresh(self, reply):
        request = reply["data"]["request"]
        require(
            isinstance(request, str)
            and request.isdigit()
            and 0 < int(request) < 2**64
            and request not in self.requests,
            "missing or replayed checker request",
        )
        self.requests.add(request)

    def start(self, name):
        tape = self.tape
        doc, step = tape.cli(name, ["prove", "--background"])
        self.fresh(doc)
        job = status(doc, doc["data"]["background"], "QUEUED")
        key = token(doc["runId"])
        require(
            key not in self.exercise.jobs
            and doc["snapshot"] == tape.subjects.source_id(tape.view)
            and job["revision"] == tape.subjects.revision,
            "wrong queued run",
        )
        worker(tape, job)
        run = local(self.exercise.app, "out/" + key)
        submission = read(
            direct(run, "background/submission.json"), job["submissionSha256"]
        )
        require(
            submission["format"] == "proven.background.submission.v1"
            and submission["runId"] == key
            and submission["invocation"] == token(doc["invocationId"])
            and submission["command"] == "prove"
            and submission["argv"] == ["prove", "--background"]
            and submission["source"] == job["snapshot"]
            and submission["inputs"] == checksum(job["inputsSha256"])
            and submission["cliSha256"] == tape.subjects.cli
            and submission["revision"] == job["revision"]
            and submission["submittedAtMs"] == job["submittedAtMs"]
            and submission["authorization"]
            == "acceptance/" + doc["data"]["request"] + "/receipt.json",
            "different submission or authorization",
        )
        self.exercise.jobs[key] = {"name": name, "view": tape.view, "queued": job}
        self.since[key] = step["startNs"]
        self.exercise.intervals[name + "-submit"] = step["elapsedNs"]
        return key

    def stop(self, key, reason, *, by=None, repeat=False):
        item = self.exercise.jobs[key]
        original = item["queued"]
        name = item["name"] + ("-late" if repeat else "")
        if reason == "CANCELLED" and not repeat:
            ack, _ = self.tape.cli(name + "-cancel", ["prove", "--cancel", key])
            self.fresh(ack)
            status(ack, original, reason, cancel=True)
        doc, _ = self.tape.cli(name + "-end", ["prove", "--status", key])
        self.fresh(doc)
        job = status(doc, original, reason, by=by)
        if repeat:
            require(item["final"] == job, "stopped job subsequently changed")
        else:
            item["final"] = job
        run = local(self.exercise.app, "out/" + key)
        require(
            not (run / "bin").exists()
            and read(direct(run, "state.json"))["proof"] is None,
            "stopped job published a verdict",
        )

    def wait(self, key, result):
        item = self.exercise.jobs[key]
        name = item["name"]
        last = 0
        for poll in range(1200):
            if self.tape.live and poll:
                time.sleep(min(4, poll))
            reply, step = self.tape.cli(
                f"{name}-poll-{poll}", ["prove", "--status", key]
            )
            self.fresh(reply)
            elapsed = step["receivedNs"] - self.since[key]
            require(elapsed <= 3_600_000_000_000, "background job timed out")
            outcome = reply["result"]
            job = status(
                reply, item["queued"], outcome if outcome in ACTIVE else result
            )
            phase = PHASES.index(job["phase"])
            require(phase >= last, "background phase regression")
            last = phase
            if outcome in ACTIVE:
                continue
            require(
                job["submittedAtMs"] <= job["startedAtMs"] <= job["finishedAtMs"]
                and token(job["workerInvocationId"]) != reply["invocationId"],
                "missing worker invocation or timing",
            )
            run = local(self.exercise.app, "out/" + key)
            require(
                job["incremental"]
                == {
                    "path": "check/incremental.json",
                    "sha256": sha(direct(run, "check/incremental.json")),
                },
                "missing or changed incremental trial",
            )
            if result == "PROVED":
                receipt = read(direct(run, "state.json"))["proof"]["receipt"]
                require(
                    job["verdict"]
                    == {"path": receipt, "sha256": sha(direct(run, receipt))},
                    "wrong proof receipt",
                )
            item["final"] = job
            self.exercise.intervals[name] = elapsed
            self.exercise.record(name, reply, step, "prove", background=job)
            return
        raise TimeoutError("no terminal background status")

    def stale(self, key):
        self.tape.edit("stale")
        stale, _ = self.tape.cli("stale-status", ["prove", "--status", key])
        envelope(stale, "prove", 3)
        no_verdict(stale)
        # A protected dependency mismatch can prevent even opening the job.
        for row in stale["diagnostics"]:
            code = row["code"]
            if code == "STALE_INPUTS":
                require(
                    stale["result"] == "STALE" and stale["runId"] == key,
                    "wrong stale job",
                )
                require(stale["data"]["background"]["verdict"] is None, "stale verdict")
            elif code == "CHECKER_REJECTED":
                require(
                    any(f.startswith("kind Refused") for f in row["facts"]),
                    "checker infrastructure failure",
                )
            else:
                require(code == "REVIEW_DRIFT", "unexplained stale refusal")
        refusal, _ = self.tape.cli("stale-submit", ["prove", "--background"])
        envelope(refusal, "prove", 3)
        no_verdict(refusal)
        require(
            refusal["runId"] is None
            and all(row["code"] == "REVIEW_DRIFT" for row in refusal["diagnostics"]),
            "unauthorized dependency received a job",
        )
        self.tape.edit("restored")


def background(exercise):
    jobs = Jobs(exercise)
    tape = exercise.tape
    tape.edit("restored")
    jobs.wait(jobs.start("cold"), "PROVED")
    tape.edit("broken")
    jobs.wait(jobs.start("broken"), "FAILED")
    tape.edit("restored")
    repaired = jobs.start("repair")
    jobs.wait(repaired, "PROVED")
    jobs.stale(repaired)
    cancelled = jobs.start("cancelled")
    jobs.stop(cancelled, "CANCELLED")
    superseded = jobs.start("superseded")
    replacement = jobs.start("replacement")
    jobs.stop(superseded, "SUPERSEDED", by=replacement)
    jobs.wait(replacement, "PROVED")
    # Terminal denials are checked again after another complete build.
    jobs.stop(cancelled, "CANCELLED", repeat=True)
    jobs.stop(superseded, "SUPERSEDED", by=replacement, repeat=True)
