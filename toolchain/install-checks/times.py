"""Reconstruct SI05 timing scopes from completed, authenticated SDK captures."""

import argparse
import calendar
import datetime as dt
import os
import re
import sys
import traceback
from pathlib import Path

HERE = Path(__file__).absolute().parent
sys.path.insert(0, str(HERE))

import audit
import ledger
import measure
import proofs
import reproduce
import timing
from common import (
    REPO,
    checksum,
    digest,
    direct,
    local,
    read,
    require,
    sha,
    token,
    tree,
    write,
)


def instant(raw):
    match = re.fullmatch(r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:[.,](\d{1,9}))?(?:\+00:00|Z)", raw)
    require(match, "expected an observed UTC clock value")
    stamp = dt.datetime.fromisoformat(match[1])
    return calendar.timegm(stamp.timetuple()) * 1_000_000_000 + int((match[2] or "").ljust(9, "0"))


def scheduling(jobs, identity):
    parts = identity["runId"].split("-")
    require(len(parts) == 3 and parts[0] == "gh", "unrecognized hosted run ID")
    matches = [
        row
        for row in jobs["jobs"]
        if row["name"] == identity["job"]
        and row["run_id"] == int(parts[1])
        and row["run_attempt"] == int(parts[2])
        and row["head_sha"] == identity["controller"]
    ]
    require(len(matches) == 1, "missing or duplicate hosted job")
    item = matches[0]
    start, created, finish = (instant(item[name + "_at"]) for name in ("started", "created", "completed"))
    require(
        item["status"] == "completed"
        and item["conclusion"] in ("success", "failure")
        and created <= start <= finish
        and start <= identity["timeNs"] < finish + 1_000_000_000,
        "inconsistent hosted times",
    )
    record = {
        key: item[key] for key in ("id", "name", "created_at", "started_at", "completed_at", "conclusion")
    }
    record.update(createdToStartedNs=start - created)
    return record


def clocks(root, out, jobs, identity, signed):
    job = scheduling(jobs, identity)
    raw = [direct(out / ("download-" + part)) for part in ("start", "end")]
    start, end = (instant(file.read_text().strip()) for file in raw)
    require(instant(job["started_at"]) <= start < end <= identity["timeNs"], "missing or out-of-job transfer")
    install = out / ("install" if signed else "extract-preflight")
    event = audit.sample(install)
    process = read(install / "invocation.json")
    require(identity["timeNs"] <= process["startUtcNs"] and event["exit"] == 0, "bad installation clock")
    return {
        "job": job,
        "transferUtcNs": end - start,
        "downloadEvents": [ledger.reference(root, file) for file in raw],
        "installation": ledger.reference(root, install / "process.json"),
        "installationNs": event["elapsedNs"],
        "installerPeakKiB": event["peakProcessKiB"],
        "installationScope": "verified installation" if signed else "authenticated CI extraction only",
    }


def launch(root, out, action):
    paths = {name: local(out, ref["file"]) for name, ref in action["files"].items()}
    state = read(paths["state"], action["files"]["state"]["sha256"])
    metrics = read(paths["metrics"], action["files"]["metrics"]["sha256"])
    require(
        state["runId"] == action["runId"]
        and metrics["processGroupPeakKiB"] > 0
        and metrics["samples"] > 0
        and metrics["elapsedSeconds"] > 0
        and not metrics["timeout"],
        "missing launch measurements",
    )
    result = {
        "runId": state["runId"],
        "invocation": action["events"]["invocation"]["id"],
        "clock": ledger.reference(root, paths["metrics"]),
        "state": ledger.reference(root, paths["state"]),
        "launchElapsedSeconds": metrics["elapsedSeconds"],
        "sampledPeakKiB": metrics["processGroupPeakKiB"],
        "samplingPeriodSeconds": metrics["samplingPeriodSeconds"],
        "exit": metrics["exitCode"],
    }
    proof = state["proof"]
    if proof:
        require(
            proof["elapsedMs"] > 0
            and metrics["exitCode"] == 0
            and proof["identity"] == action["events"]["invocation"]["elfSha256"],
            "different publication or absent elapsed time",
        )
        result.update(fullProofAndPublicationMs=proof["elapsedMs"], elfSha256=proof["identity"])
    else:
        require(action["proofRejected"] is True and metrics["exitCode"] != 0, "unexplained missing proof")
        result["goal"] = action["goal"]
    return result


def cold(root, out, result):
    session_file = out / "exercise/result/capture/session.json"
    subject = read(session_file, result["sessionSha256"])
    steps = reproduce.rows(subject["steps"], "name")
    first = steps["dev"]
    observed = {
        "newThroughFirstResponse": first["firstResponseNs"] - steps["new"]["startNs"],
        "editedDevThroughResponse": steps["edited"]["firstResponseNs"] - steps["edited"]["startNs"],
        **{
            name: steps[name]["finishNs"] - steps[name]["startNs"]
            for name in ("build", "repeat", "prove", "repaired")
        },
    }
    require(
        observed == subject["timingsNs"] == result["timingsNs"]
        and all(duration > 0 for duration in observed.values())
        and not any(entry[1] for entry in subject["initial"].values())
        and steps["new"]["startNs"]
        < steps["new"]["finishNs"]
        <= first["startNs"]
        < first["firstResponseNs"]
        <= first["finishNs"]
        <= steps["build"]["startNs"],
        "different cold session or preexisting guest files",
    )
    actions = read(out / "actions.json", result["actionsSha256"])
    return {
        "host": subject["host"],
        "session": ledger.reference(root, session_file),
        "controller": ledger.reference(root, out / "controller.json"),
        "driverPeakKiB": result["driver"]["peakProcessKiB"],
        "intervalsNs": observed,
        "coldDevThroughResponseNs": first["firstResponseNs"] - first["startNs"],
        "builds": {name: launch(root, out, action) for name, action in actions.items()},
        "nonzeroStatuses": {name: s["status"] for name, s in steps.items() if s["status"] != 0},
    }


def rejections(raw, state, session):
    cli = read(raw / "broken-cli/stdout")
    mcp = read(raw / "scoped-mcp/check.output")["result"]["structuredContent"]
    timing.parity(cli, mcp, distinct=True)
    require(
        session["parity"]["checkRuns"] == [cli["runId"], mcp["runId"]]
        and session["parity"]["artifacts"] == cli["artifacts"]
        and cli["artifacts"]
        and cli["exit"] == 4
        and not cli["complete"]
        and not cli["proof"]
        and not cli["elf"]
        and cli["diagnostics"]
        and all(
            row["code"] == "OPEN_GOAL"
            and row["goal"] == session["parity"]["goal"]
            and row["sourceSpan"]["path"] == "proofs/Lib.antt"
            for row in cli["diagnostics"]
        ),
        "diagnostic lost or mismatched across client observations",
    )
    for response in (cli, mcp):
        run = state / "out" / token(response["runId"])
        subject = read(run / "state.json", response["data"]["runRecord"]["sha256"])
        require(
            subject["runId"] == response["runId"]
            and not subject["proof"]
            and not (run / "bin").exists()
            and subject["diagnostics"] == response["diagnostics"]
            and all(sha(local(run, row["path"])) == row["sha256"] for row in response["artifacts"]),
            "missing or altered diagnostic record",
        )
    expected = {
        "protected-change": ("REVIEW_DRIFT", "policy/documentation.json"),
        "cache-change": (
            "EVIDENCE_DRIFT",
            "out/" + token(session["publication"]["runId"]) + "/build/link/program/spawns.json",
        ),
    }
    changes = reproduce.rows(session["controls"], "path")
    require(changes.keys() == {pair[1] for pair in expected.values()}, "missing or additional controls")
    for name, (code, rel) in expected.items():
        doc = timing.final(direct(raw / name / "stdout").read_bytes(), name == "cache-change")
        require(
            doc["exit"] == 3 and any(d["code"] == code for d in doc["diagnostics"]),
            "missing stale-data response",
        )
        raw_file = direct(local(state, rel))
        before = raw_file.read_bytes()
        after = timing.cache_change(before) if name == "cache-change" else before + b"\n"
        record = changes[rel]
        require(
            record["before"] == record["restored"] == digest(before)
            and record["after"] == digest(after) != record["before"],
            "wrong or unrestored control",
        )


def proof(out, record, session, release, authority):
    state = out / "measurement-state/guest/my-api"
    run_id = token(record["publication"]["runId"])
    directory = state / "out" / run_id
    source = tree(directory / "source")
    require(source == ledger.sub(authority, "examples/hello-edited/"), "different subject after repair")
    result = read(directory / "state.json")
    scope = ledger.compare_world(result, run_id, release, authority, source, tree(directory / "generated"))
    expected = record["publication"]["sha256"]
    seen = set()
    events, files, _ = ledger.verify_run(
        directory, ledger.EXERCISE / "out" / run_id, scope, result, authority, expected, None, seen
    )
    checked = read(out / "actions.json", record["actionsSha256"])
    strict = read(directory / "report.json")
    reproduce.bind_actions(strict["build"], events["actions"])
    receipt = strict["checks"]["checkerReceipt"]
    ledger.receipt(directory, receipt, scope, expected, seen, "strict")
    files["strict"] = local(directory, receipt)
    reproduce.decision(strict, result, run_id, expected, strict_receipt=receipt)
    require(
        session["publication"] == record["publication"]
        and checked
        == {
            "events": events,
            "runId": run_id,
            "files": {key: ledger.reference(out, path) for key, path in files.items()},
        }
        and read(out / "samples/restored-report/stdout")["data"]["report"] == strict,
        "repaired publication and strict verdict diverged",
    )
    return checked


def repaired(root, out, record, release, build, fixture):
    controller = read(out / "controller.json")
    raw = out / "samples"
    session = read(raw / "session.json", record["sessionSha256"])
    require(
        record["status"] == session["status"] == "OBSERVED"
        and record["job"] == controller["job"]
        and record["session"] == controller["session"] == session["session"]
        and all(sha(local(REPO, path)) == hash_ for path, hash_ in controller["sources"].items())
        and session["cliSha256"] == release["cliSha256"]
        and record["driver"] == audit.sample(out / "driver")
        and record["driver"]["exit"] == 0
        and not any(entry[1] for entry in session["initial"].values()),
        "timing installation or controller does not match",
    )
    require(
        read(out / "installed.json")
        == read(out / "installed-after.json")
        == {
            "sourceRevision": build["revision"],
            "members": release["archive"]["members"],
            "sdkLockSha256": release["sdkLockSha256"],
            "cliSha256": release["cliSha256"],
            "compilerSha256": release["origin"]["compilerSha256"],
        },
        "different package after timing",
    )
    controls = out / "controls"
    plan = read(controls / "plan.json")
    manifest = read(out / "sdk.lock.json", release["sdkLockSha256"])
    authority = ledger.share(manifest)
    cache = measure.sub_cache(manifest)
    require(
        session["cacheSha256"] == plan["cacheSha256"] == proofs.PIN["cacheSha256"]
        and cache
        and cache == plan["cacheContents"]
        and plan["fixture"] == fixture
        and plan["release"] == release["source"]
        and plan["starter"] == ledger.sub(authority, "examples/hello/")
        and plan["cliSha256"] == session["cliSha256"]
        and plan["session"] == session["session"]
        and tree(controls) == read(out / "controls.json"),
        "changed cache, fixture or grants",
    )
    baseline = ledger.sub(authority, "examples/hello-edited/")
    broken = {**baseline, "proofs/Lib.antt": digest(fixture["broken"]["proofs/Lib.antt"]["text"].encode())}
    for label, inputs in (("broken", broken), ("restored", baseline)):
        permit = read(controls / (label + ".json"))
        require(
            permit == measure.grant(build, release, authority, "reviews/hello-edited.json", inputs),
            "different execution scope",
        )
    state = out / "measurement-state/guest/my-api"
    measure.samples(raw, session)
    rejections(raw, state, session)
    publication = proof(out, record, session, release, authority)
    steps = reproduce.rows(session["steps"], "name")
    timings = session["timingsNs"]
    repair = steps["restored-check"]["receivedNs"] - timings["repairThroughCheck"]
    require(
        timings == record["timingsNs"]
        and steps["baseline-check"]["endNs"] <= session["editStartNs"] <= steps["broken-cli"]["startNs"]
        and steps["broken-cli"]["inputs"] == broken
        and steps["restored-check"]["inputs"] == baseline
        and timings["editThroughDiagnostic"] == steps["broken-cli"]["receivedNs"] - session["editStartNs"]
        and timings["editThroughCheckIncludingClientComparisons"]
        == steps["restored-check"]["receivedNs"] - session["editStartNs"]
        and steps["broken-report"]["endNs"] <= repair <= steps["restored-check"]["startNs"]
        and timings["repairThroughCheck"] >= timings["restored-check"] > 0
        and all(type(value) is int and value > 0 for value in timings.values()),
        "altered timing window",
    )
    return {
        "session": ledger.reference(root, raw / "session.json"),
        "controller": ledger.reference(root, out / "controller.json"),
        "driverPeakKiB": record["driver"]["peakProcessKiB"],
        "host": session["host"],
        "intervalsNs": timings,
        "operatorInputs": ledger.reference(root, controls / "plan.json"),
        "cacheOrigin": proofs.PIN["artifact"],
        "cacheSha256": proofs.PIN["cacheSha256"],
        "cacheFiles": len(cache),
        "cacheInventorySha256": ledger.canonical(cache),
        "diagnostics": session["parity"],
        "controls": session["controls"],
        "restoredLaunch": launch(root, out, publication),
        "nonzeroStatuses": {key: item["exit"] for key, item in steps.items() if item["exit"] != 0},
        "processPeakKiB": {key: item["peakProcessKiB"] for key, item in steps.items()},
    }


def summarize(args):
    root = direct(args.root, True)
    timing_output = direct(local(root, args.timing), True)
    jobs = read(args.jobs, args.jobs_sha256)
    result = read(root / "audit-result.json", args.audit_sha256)
    require(result["status"] == "CROSS_CHECKED", "the cold SDK runs require a complete observer replay")
    ref = result["controllerResults"]["exercise"]
    out = local(root, ref["file"]).parent
    original = read(out / "result.json", ref["sha256"])
    trial = read(timing_output / "result.json", args.timing_sha256)
    require(
        out != timing_output
        and original["session"] != trial["session"]
        and trial["job"]["job"] != original["job"]["job"]
        and trial["job"]["runId"] == original["job"]["runId"]
        and trial["job"]["controller"] == original["job"]["controller"]
        and all(
            trial[key] == original[key]
            for key in ("signedInstall", "sourceRevision", "archive", "buildReceiptSha256", "package")
        )
        and trial["archive"] == result["archiveSha256"]
        and sha(timing_output / "build.json") == result["buildReceiptSha256"]
        and all(
            sha(timing_output / name) == sha(out / name)
            for name in ("manifest.json", "sbom.json", "sdk.lock.json")
        ),
        "mixed controller, package or timing subjects",
    )
    signed = original["signedInstall"]
    release = read(out / "manifest.json")
    exercise = cold(root, out, original)
    exercise.update(clocks(root, out, jobs, original["job"], signed))
    record = repaired(
        root,
        timing_output,
        trial,
        release,
        result["build"],
        read(out / "fixture.json", result["fixtureSha256"]),
    )
    record.update(clocks(root, timing_output, jobs, trial["job"], signed))
    return {
        "format": "proven.timing.v1",
        "scope": "observed release" if signed else "unsigned preflight only",
        "package": trial["package"],
        "archiveSha256": trial["archive"],
        "cliSha256": release["cliSha256"],
        "sdkLockSha256": release["sdkLockSha256"],
        "revision": trial["sourceRevision"],
        "compilerSha256": release["origin"]["compilerSha256"],
        "jobsSha256": args.jobs_sha256,
        "auditSha256": args.audit_sha256,
        "timingResultSha256": args.timing_sha256,
        "bootstrap": {
            "run": release["origin"]["bootstrapRun"],
            "includedInInstallation": False,
            "lockSha256": release["origin"]["bootstrapLockSha256"],
        },
        "exercise": exercise,
        "diagnostics": record,
        "interpretation": [
            "All guest durations use CLOCK_MONOTONIC. Download boundaries use UTC around the artifact transfer step.",
            "The hosted creation-to-start interval is from job metadata and can include waits on prerequisite jobs.",
            "Cold means no populated user cache. Both guests receive the same authenticated upstream standard library.",
            "The first full proof and ELF publication are inside dev. Subsequent build, repeat and prove are separate invocations.",
            "Warm observations follow other commands in the same guest. Every credited verdict requires fresh execution.",
            "Edit through repair includes diagnostic comparisons and refusal probes. Repair through check excludes those probes.",
            "MCP measures one request from write to complete frame on a discovered server. CLI includes process startup.",
            "Process peaks are wait4/GNU time maxima in KiB. Sampled build group RSS can miss peaks or double count shared pages.",
            "Expected refusals, controlled stops and their raw return codes are retained in the session records.",
        ],
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for name in ("root", "jobs"):
        parser.add_argument("--" + name, required=True, type=Path)
    parser.add_argument("--timing", required=True)
    for name in ("jobs", "audit", "timing"):
        parser.add_argument("--" + name + "-sha256", required=True, type=checksum)
    args = parser.parse_args()
    os.umask(0o077)
    try:
        result = summarize(args)
        print(write(args.root / "timings.json", result))
        return 0
    except (OSError, ValueError, TypeError, KeyError, AttributeError, RuntimeError, IndexError):
        traceback.print_exc()
        return 6


if __name__ == "__main__":
    sys.exit(main())
