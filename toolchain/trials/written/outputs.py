"""Constrain what can leave the isolated worker. Never export submitted records."""

import re

from toolchain.trials.channel import FORBIDDEN, canonical, identity
from toolchain.trials.judge.records import (
    checksum,
    decode,
    digest,
    exact,
    read,
    require,
    token,
    tree,
)
from toolchain.trials.judge.run import GENERAL, reviewed_output

from . import runtime

LOGS = {
    "result.json",
    "stdout",
    "stderr",
    "launch.json",
    "oracle/report.json",
    "oracle/events.jsonl",
}
PHASES = {"stage", "runtime", "guest", "drift", "output"}
FORMAT = "proven.written.worker.v1"


def outcome(trial, ticket, run):
    return {
        "format": FORMAT,
        "trial": trial,
        "scope": "SEALED_RECORDS_ONLY",
        "control": ticket["control"],
        "source": ticket["source"],
        "ticketSha256": identity(ticket),
        "queueSha256": ticket["queueSha256"],
        "requestSha256": identity(ticket["requests"][trial]),
        "run": run,
        "attempt": 1,
    }


def elapsed(n):
    return type(n) is int and 0 < n < 2**63


def check_review(cfg, files, summary):
    task = cfg["task"]
    if task == "AI08":
        ids = sorted(
            case["id"]
            for case in decode(files["evidence/policy.json"].encode())["cases"]
        )
        expected = {
            "policySha256": cfg["policySha256"],
            "probes": ids,
            "denials": sum(not i.endswith(".allowed") for i in ids),
        }
    else:
        decision = decode(files["evidence/review.json"].encode())
        expected = {
            "reviewer": token(decision["reviewer"]),
            "review": decision["decision"],
        }
        if task == "AI03":
            expected.update(witnesses=3, reviewedGoals=[])
        else:
            expected.update(witness=0)
        require(
            expected["review"] in ("CONFIRMED", "STOPPED"), "unexpected decision type"
        )
    require(canonical(summary) == canonical(expected), "unauthorized summary fields")


def events(path, report):
    base = {k: report[k] for k in ("runId", "arm", "task", "evaluatorSha256")}
    rows = [
        {
            "event": "start",
            **{
                k: report[k]
                for k in (
                    "elfSha256",
                    "openapiSha256",
                    "evidenceSha256",
                    "policySha256",
                )
            },
        }
    ]
    if "review" in report:
        rows.append({"event": "review", "result": report["review"]})
    rows.append(
        {"event": "finish", "status": report["status"], "reason": report.get("reason")}
    )
    last = 0
    require(
        type(report["events"]) is int and report["events"] == len(rows),
        "wrong event count",
    )
    for pos, (line, row) in enumerate(
        zip(path.read_bytes().splitlines(keepends=True), rows, strict=True), 1
    ):
        stamp = decode(line)["monotonicNs"]
        require(
            elapsed(stamp)
            and stamp >= last
            and line == canonical({**base, **row, "index": pos, "monotonicNs": stamp}),
            "unexpected event payload",
        )
        last = stamp


def approved_reason(message):
    # No raw OS errors, traces or dynamically interpolated text in public logs.
    return (
        type(message) is str
        and 0 < len(message) <= 120
        and any(
            b'"' + message.encode() + b'"' in p.read_bytes()
            for p in GENERAL.glob("*.py")
            if not p.name.startswith("test_")
        )
    )


def transcript(root, cfg, files, code, python):
    """Check all event fields before allowing the original summary bytes into the receipt."""
    logs = tree(root)
    require(
        logs.keys() == LOGS
        and logs["stderr"] == digest(b"")
        and all((root / p).stat().st_size <= 16384 for p in logs),
        "unexpected child outputs",
    )
    result = read(root / "result.json")
    require(
        type(code) is int
        and code in (0, 5, 6)
        and result["logs"] == {k: v for k, v in logs.items() if k != "result.json"}
        and elapsed(result["elapsedNs"]),
        "unrecognized judge result",
    )
    report = reviewed_output(root, cfg, code, cfg["evidenceSha256"])
    names = "schemaVersion task arm runId evaluatorSha256 evidenceSha256 elfSha256 openapiSha256 policySha256 scope proofStatus execution events status exit elapsedNs logs"
    if "review" in report:
        check_review(cfg, files, report["review"])
        names += " review"
    if code:
        require(approved_reason(report["reason"]), "unpublishable refusal reason")
        names += " reason"
    require(
        exact(report, names)
        and (code or "review" in report)
        and type(report["schemaVersion"]) is int
        and report["schemaVersion"] == 1
        and report["execution"] is None
        and elapsed(report["elapsedNs"])
        and logs["stdout"] == identity(report),
        "unexpected summary",
    )
    events(root / "oracle/events.jsonl", report)
    expect = {
        "format": "proven.oracle.result.v1",
        "scope": "FROZEN_ORACLE_ONLY",
        "requestSha256": identity(cfg),
        **{k: v for k, v in cfg.items() if k not in {"format", "policySha256"}},
        "elfSha256": None,
        "openapiSha256": None,
        "exit": code,
        "oracleExit": code,
        "status": report["status"],
        "logs": result["logs"],
        "elapsedNs": result["elapsedNs"],
    }
    argv = [
        "/usr/bin/python3.12",
        "-IBS",
        "/trusted/tests/trials/oracles/run.py",
        cfg["task"],
        "--arm",
        cfg["arm"],
        "--run-id",
        cfg["trial"],
        "--output",
        "/result/judge/oracle",
        "--evidence",
        "/operator/evidence",
        "--evidence-sha256",
        cfg["evidenceSha256"],
    ]
    if cfg["task"] == "AI08":
        argv += ["--policy-sha256", cfg["policySha256"]]
    launch = {
        "requestSha256": identity(cfg),
        "argv": argv,
        "pythonSha256": checksum(python),
    }
    require(
        logs["result.json"] == identity(expect)
        and logs["launch.json"] == identity(launch),
        "different guest, request, launch or result",
    )
    return {p: (root / p).read_bytes().decode() for p in sorted(LOGS)}


def verify(rec, trial, ticket, run):
    base = outcome(trial, ticket, run)
    parts = "image imageVersion runtime process phase status failure observed files"
    exact(rec, " ".join(base) + " " + parts)
    require(
        canonical({k: rec[k] for k in base}) == canonical(base)
        and rec["image"] == "ubuntu24"
        and re.fullmatch(r"[0-9.]{3,48}", rec["imageVersion"])
        and rec["phase"] in PHASES
        and rec["observed"].keys() <= LOGS
        and all(checksum(h) for h in rec["observed"].values()),
        "wrong worker identity",
    )
    if rec["runtime"] is not None:
        runtime.verify(rec["runtime"])
    proc = rec["process"]
    if proc is not None:
        exact(proc, "exit elapsedNs stdoutSha256 stderrSha256")
        require(
            type(proc["exit"]) is int
            and -256 <= proc["exit"] <= 255
            and elapsed(proc["elapsedNs"])
            and checksum(proc["stdoutSha256"])
            and checksum(proc["stderrSha256"]),
            "missing process identity",
        )
    if rec["failure"] is not None:
        failure = exact(rec["failure"], "type controller guestLine")
        require(
            rec["status"] == "REFUSED"
            and rec["files"] is None
            and re.fullmatch("[a-zA-Z]{1,48}", failure["type"])
            and (failure["guestLine"] is None or elapsed(failure["guestLine"]))
            and failure["controller"]
            and all(
                name in {"queue.py", "runtime.py", "worker.py", "outputs.py"}
                and elapsed(line)
                for name, line in failure["controller"]
            ),
            "unrecognized failure record",
        )
    else:
        require(
            proc
            and rec["runtime"]
            and rec["phase"] == "output"
            and rec["files"].keys() == LOGS
            and all(type(v) is str for v in rec["files"].values())
            and rec["observed"]
            == {p: digest(v.encode()) for p, v in rec["files"].items()}
            and proc["stdoutSha256"] == rec["observed"]["result.json"]
            and proc["stderrSha256"] == digest(b"")
            and rec["status"] == {0: "PASS", 5: "FAIL", 6: "UNAVAILABLE"}[proc["exit"]],
            "unsafe or incomplete observation",
        )
    require(not FORBIDDEN.search(canonical(rec).decode()), "private output")
