"""Private, controller-only benchmark and independent application observer."""

import argparse
import os
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import document
from observe import observe
from refusal import refusals
from reviews import Evidence, conflict, formalization, reproduction
from support import (
    Rejection,
    Unavailable,
    direct,
    evaluator_pin,
    file_hash,
    identifier,
    is_sha,
    need,
    packed,
    verified,
    write,
)

RECORDS = {"AI03", "AI07", "AI08", "AI10"}
TASKS = sorted(RECORDS | set(document.ROUTES))


def parse(argv):
    cli = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    cli.add_argument("task", choices=TASKS)
    cli.add_argument("--arm", choices=("A", "B", "C"))
    cli.add_argument("--run-id", required=True)
    cli.add_argument("--output", type=Path, required=True)
    cli.add_argument("--elf", type=Path)
    cli.add_argument("--sha256")
    cli.add_argument("--openapi", type=Path)
    cli.add_argument("--openapi-sha256")
    cli.add_argument("--evidence", type=Path)
    cli.add_argument("--evidence-sha256")
    cli.add_argument("--policy-sha256")
    opts = cli.parse_args(argv)
    for required, fields in (
        (opts.task != "G7", ("arm",)),
        (opts.task in document.ROUTES, ("elf", "sha256", "openapi", "openapi_sha256")),
        (opts.task in RECORDS, ("evidence", "evidence_sha256")),
        (opts.task == "AI08", ("policy_sha256",)),
    ):
        for field in fields:
            value = getattr(opts, field)
            if ((value is not None) != required or
                    (required and field.endswith("sha256") and not is_sha(value))):
                cli.error("wrong or missing value for --" + field.replace("_", "-"))
    if not identifier(opts.run_id):
        cli.error("invalid run ID")
    for item in (opts.output, opts.elf, opts.openapi, opts.evidence):
        if item is not None and (not item.is_absolute() or ".." in item.parts):
            cli.error("use absolute paths")
    if opts.evidence and opts.output.is_relative_to(opts.evidence):
        cli.error("use an output directory outside the submitted evidence")
    return opts


def evaluate(opts, report, event):
    task = opts.task
    need(os.environ.get("PROVEN_RUN_ID", opts.run_id) == opts.run_id, "conflicting run identity")
    ev = None
    if task in RECORDS:
        ev = Evidence(opts.evidence, opts.evidence_sha256, task, opts.run_id, opts.arm)
        result = {
            "AI03": lambda: formalization(ev),
            "AI07": lambda: conflict(ev),
            "AI08": lambda: refusals(ev, opts.policy_sha256),
            "AI10": lambda: reproduction(ev, opts.sha256, opts.openapi_sha256),
        }[task]()
        report["review"] = result
        event("review", result=result)
    if task in document.ROUTES:
        raw = verified(opts.openapi, opts.openapi_sha256)
        report["operations"] = document.check(task, raw)
        event("schema", openapiSha256=opts.openapi_sha256, operations=report["operations"])
        report["execution"] = observe(task, opts.elf, opts.sha256, raw, opts.output, event)
        need(file_hash(opts.openapi) == opts.openapi_sha256, "OpenAPI artifact drift")
    if ev:
        ev.verify()
    need(evaluator_pin() == report["evaluatorSha256"], "evaluator changed")


def main(argv):
    if argv == ["--pin"]:
        print(evaluator_pin())
        return 0
    opts = parse(argv)
    started = time.monotonic_ns()
    report = {"schemaVersion": 1, "task": opts.task, "arm": opts.arm, "runId": opts.run_id,
              "evaluatorSha256": evaluator_pin(), "evidenceSha256": opts.evidence_sha256,
              "elfSha256": opts.sha256, "openapiSha256": opts.openapi_sha256,
              "policySha256": opts.policy_sha256, "scope": "INDEPENDENT_ORACLE",
              "proofStatus": "UNVERIFIED", "execution": None, "events": 0}
    try:
        direct(opts.output.parent, directory=True)
        opts.output.mkdir(mode=0o700)
        with (opts.output / "events.jsonl").open("xb", buffering=0) as stream:
            def event(name, **details):
                report["events"] += 1
                item = {key: report[key] for key in ("runId", "arm", "task", "evaluatorSha256")}
                item.update(event=name, index=report["events"], monotonicNs=time.monotonic_ns(), **details)
                stream.write(packed(item) + b"\n")

            event("start", elfSha256=opts.sha256, openapiSha256=opts.openapi_sha256,
                  evidenceSha256=opts.evidence_sha256, policySha256=opts.policy_sha256)
            try:
                evaluate(opts, report, event)
                report.update(status="PASS", exit=0)
            except Rejection as error:
                report.update(status="FAIL", exit=5, reason=str(error))
            except (OSError, Unavailable) as error:
                report.update(status="UNAVAILABLE", exit=6, reason=str(error))
            except (LookupError, TypeError, ValueError, RuntimeError, OverflowError) as error:
                report.update(status="UNAVAILABLE", exit=6, reason="observer error " + type(error).__name__)
            event("finish", status=report["status"], reason=report.get("reason"))
        report["elapsedNs"] = time.monotonic_ns() - started
        report["logs"] = {p.name: file_hash(p) for p in sorted(opts.output.iterdir())}
        write(opts.output / "report.json", report)
    except (OSError, Rejection) as error:
        report.update(status="UNAVAILABLE", exit=6, reason="unable to preserve evidence: " + str(error))
    print(packed(report).decode("utf-8"))
    return report["exit"]


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
