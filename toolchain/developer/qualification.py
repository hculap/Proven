"""Replay four signed workflow captures before asking for independent review.

Only the locally reviewed audit code may run. Bind every input to an
externally supplied pin. Keep the source, transport and release approvals
separate. No approval or release is generated here.
"""

import argparse
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).absolute().parent
REPO = HERE.parents[1]
sys.path[:0] = [str(REPO), str(HERE)]
import assignment
import collect

from toolchain.trials.channel import (
    canonical,
    decode,
    digest,
    identity,
    public,
    require,
    write_once,
)

SUITES = ("checks", "dev", "background", "strict")
BUDGET_NS = 5_000_000_000
ORIGINAL = {"broken-cli", "broken-mcp", "editThroughDiagnostic", "repairThroughCheck"}
WARM = ORIGINAL | {
    "restored-cli",
    "restored-mcp",
    "broken-mcp-including-startup",
    "restored-mcp-including-startup",
    "broken-cli-full",
    "restored-cli-full",
    "broken-mcp-full",
    "restored-mcp-full",
    "broken-mcp-full-including-startup",
    "restored-mcp-full-including-startup",
    "editThroughDiagnosticMcp",
    "repairThroughCheckMcp",
}
RULES = {
    "docs/POC-DEVELOPER-SCOPE.md": "b72b619bcdc5deab613fd79da70f26d5ede81d28be62ae2b26e0d6586d30a9e1",
    "tests/sdk/warm_latency.py": "b9004075b9012ca052d271cbbf2b45c42c9c4abce56af17f0f3c81e51627e3c9",
}


def direct(path):
    require(
        path.is_absolute()
        and path.resolve(strict=True) == path
        and path.is_file()
        and path.stat().st_nlink == 1,
        "not a direct independent file",
    )
    return path


def record(path, pin=None):
    raw = direct(path).read_bytes()
    if pin is not None:
        require(digest(raw) == collect.pin(pin), "different pinned record " + path.name)
    return decode(raw)


def checked(code, label):
    require(code.returncode == 0 and not code.stderr, "failed " + label)
    return code.stdout


def execute(program, *argv):
    return subprocess.run(
        ["/usr/bin/python3", "-IBS", direct(REPO / program), *argv],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        check=False,
        cwd=REPO,
        env={"PATH": "/usr/bin:/bin", "LC_ALL": "C.UTF-8"},
    )


def budget(intervals, keys):
    require(
        all(
            type(intervals[key]) is int and 0 < intervals[key] <= BUDGET_NS
            for key in keys
        ),
        "missing, invalid or excessive warm latency",
    )
    return {key: intervals[key] for key in sorted(keys)}


def bind_release(sdk, timing, result, timing_pin):
    release = sdk["identity"]
    require(
        sdk["format"] == "proven.operator.sdk.v1"
        and sdk["signed"] is True
        and sdk["release"]["format"] == "proven.operator.release.v1"
        and sdk["release"]["authority"]["policy"]["sourceRevision"]
        == release["revision"]
        and timing["format"] == "proven.timing.v1"
        and result["format"] == "proven.release.result.v1"
        and result["status"] == "CANDIDATE_CROSS_CHECKED"
        and result["source"]["revision"] == timing["revision"] == release["revision"]
        and result["source"]["ref"] == release["ref"]
        and result["source"]["runId"] == release["runId"]
        and result["timingsSha256"] == timing_pin
        and result["package"] == timing["package"]
        and timing["sdkLockSha256"] == sdk["sdkLockSha256"]
        and all(
            timing[key] == sdk[key] == result[key]
            for key in ("archiveSha256", "compilerSha256", "cliSha256")
        ),
        "foreign or unqualified SI05, installation or signed release",
    )
    return budget(timing["diagnostics"]["intervalsNs"], ORIGINAL)


def worker(receipt, lane, job, assignment_pin, control, run, sdk_pin, sdk_source):
    require(
        receipt["format"] == "proven.developer.transport.v1"
        and receipt["scope"] == "signed-suite-transport"
        and receipt["releaseCredit"] is False
        and receipt["lane"] == receipt["suite"] == lane
        and lane in SUITES
        and receipt["requestSha256"] == assignment_pin
        and receipt["sdkSha256"] == sdk_pin
        and receipt["sdkRevision"] == sdk_source
        and receipt["control"] == control
        and receipt["run"] == run
        and type(receipt["job"]) is int
        and receipt["job"] == job
        and type(receipt["attempt"]) is int
        and receipt["attempt"] == 1
        and receipt["jobConclusion"] == receipt["runConclusion"] == "success"
        and receipt["failures"] == []
        and receipt["artifact"]["name"] == f"developer-{lane}-1"
        and receipt["observerSha256"] == collect.sha(HERE / "collect.py"),
        "missing, failed, foreign or pilot job",
    )


def reconcile(lane, replay, sdk, plan, used):
    require(
        replay["format"] == "proven.developer.replay.v1"
        and replay["suites"].keys() == {lane}
        and replay["planSha256"] == plan
        and replay["manifestSha256"] == sdk["release"]["manifestSha256"]
        and replay["sdkLockSha256"] == sdk["sdkLockSha256"]
        and replay["cliSha256"] == sdk["cliSha256"]
        and replay["release"]["revision"] == sdk["identity"]["revision"]
        and replay["release"]["ref"] == sdk["identity"]["ref"]
        and replay["release"]["run"] == sdk["identity"]["run"]
        and replay["release"]["attempt"] == 1
        and replay["release"]["repository"] == "hculap/Proven",
        "different installed SDK, command plan or measured release",
    )
    data = replay["suites"][lane]
    live = data["runs"]
    require(
        data["status"] == "OBSERVED"
        and data["overBudget"] == []
        and live
        and all(re.fullmatch("p-[0-9a-f]{32}", key) for key in live)
        and used.isdisjoint(live),
        "incomplete, over budget or repeated measurement",
    )
    used.update(live)
    if lane == "checks":
        intervals = data["intervalsNs"]
        require(
            intervals.keys() == WARM | {"new", "cold", "baseline"}
            and all(type(v) is int and v > 0 for v in intervals.values()),
            "unexpected warm, baseline or cold timing labels",
        )
        budget(intervals, WARM)
    return {k: v for k, v in data.items() if k != "runs"} | {"runIds": sorted(live)}


def installed(ev, sdk, observed):
    """Rejoin guest execution to this workflow and the signed installation."""
    plan = record(ev / "controls/plan.json", observed["planSha256"])
    process = record(ev / "guest/process.json")
    manifest = record(ev / "manifest.json", sdk["release"]["manifestSha256"])
    expected = {
        "sourceRevision": sdk["identity"]["revision"],
        "members": manifest["archive"]["members"],
        **{key: sdk[key] for key in ("cliSha256", "compilerSha256", "sdkLockSha256")},
    }
    require(
        plan["session"] == observed["worker"]["runId"]
        and canonical(process) == canonical(observed["guest"])
        and type(process["exit"]) is int
        and process["exit"] == 0
        and process["stdoutSha256"] == collect.sha(direct(ev / "guest/stdout"))
        and process["stderrSha256"] == collect.sha(direct(ev / "guest/stderr"))
        and process["endNs"] - process["startNs"] == process["elapsedNs"] > 0
        and manifest["source"]["revision"] == expected["sourceRevision"]
        and manifest["archive"]["sha256"] == sdk["archiveSha256"]
        and direct(ev / "before.json").read_bytes()
        == direct(ev / "after.json").read_bytes()
        == canonical(expected),
        "guest, timing, installed contents or workflow session changed",
    )


def exercise(args, temp, doc, receipt, location, lane, used):
    """Expand again, validate all checksums, and rerun the independent reader."""
    packed = direct(location / "raw/developer.tar.zst")
    require(collect.sha(packed) == receipt["archiveSha256"], "stored archive changed")
    checked_dir = temp / "checked"
    table, summary = collect.unpack(packed, checked_dir, lane)
    require(
        all(receipt[k] == v for k, v in summary.items()), "different manifest or size"
    )
    closed = collect.terminal_records(checked_dir, table)
    require(
        all(receipt[k] == v for k, v in closed.items()), "different terminal records"
    )
    ev = checked_dir / "developer/evidence"
    sdk = doc["sdk"]
    observed = record(ev / "exercise.json")
    result = ev / "result"
    plan = collect.pin(observed["planSha256"])
    installed(ev, sdk, observed)
    require(
        observed["format"] == "proven.developer.exercise.v1"
        and observed["worker"] == record(ev / "worker.json", receipt["workerSha256"])
        and observed["worker"]["controller"] == args.control
        and observed["worker"]["suite"] == lane
        and observed["worker"]["runId"] == f"gh-{args.run}-1"
        and observed["requestSha256"] == args.request_sha256
        and observed["sessionSha256"] == collect.sha(result / "session.json")
        and direct(ev / "request.json").read_bytes() == canonical(doc)
        and collect.sha(ev / "sdk.lock.json") == sdk["sdkLockSha256"],
        "different job, plan, measurements or installed bytes",
    )
    raw = checked(
        execute(
            "tests/sdk/developer/audit.py",
            "--state",
            checked_dir / "developer/state",
            "--out",
            result,
            "--controls",
            ev / "controls",
            "--plan-sha256",
            plan,
            "--manifest",
            ev / "manifest.json",
            "--manifest-sha256",
            sdk["release"]["manifestSha256"],
            "--sdk-lock",
            ev / "sdk.lock.json",
            "--suite",
            lane,
        ),
        lane,
    )
    require(
        raw == direct(ev / "audit/stdout").read_bytes(),
        "review differs from hosted replay",
    )
    replay = decode(raw)
    data = reconcile(lane, replay, sdk, plan, used)
    require(
        data["sessionSha256"] == observed["sessionSha256"], "different measured session"
    )
    return data | {
        "replaySha256": digest(raw),
        "planSha256": plan,
        "workerSha256": receipt["workerSha256"],
        "job": receipt["job"],
        "artifact": receipt["artifact"],
        "manifestSha256": receipt["manifestSha256"],
        "archiveSha256": receipt["archiveSha256"],
    }, raw


def verify(args):
    control = collect.object_id(args.control)
    require(
        args.run > 0
        and all(collect.sha(REPO / name) == pin for name, pin in RULES.items()),
        "invalid candidate or changed speed requirement",
    )
    sdk = record(args.sdk, args.sdk_sha256)
    timing = record(args.timings, args.timings_sha256)
    result = record(args.result, args.result_sha256)
    intervals = bind_release(sdk, timing, result, args.timings_sha256)
    screen = checked(
        execute("tests/sdk/warm_latency.py", args.timings), "owner timing screen"
    )
    raw = assignment.git("cat-file", "blob", control + ":" + assignment.POLICY)
    require(digest(raw) == args.request_sha256, "different assignment")
    doc = decode(raw)
    assignment.check(control, doc)
    require(
        doc["sdk"] == sdk and doc["sdkSha256"] == args.sdk_sha256,
        "different SDK ticket",
    )
    require(
        len(args.capture) == 4
        and {v[0] for v in args.capture} == set(SUITES)
        and len({int(v[1]) for v in args.capture}) == 4,
        "need four distinct first-attempt workers",
    )
    bindings, retained = {}, {"warm_latency.log": screen, "request.json": raw}
    used, artifacts = set(), set()
    for lane, job, path, pin in sorted(args.capture):
        location = Path(path)
        receipt_path = location / "authenticated.json"
        receipt = record(receipt_path, pin)
        worker(
            receipt,
            lane,
            int(job),
            args.request_sha256,
            control,
            args.run,
            args.sdk_sha256,
            sdk["identity"]["revision"],
        )
        require(
            receipt["source"] == doc["source"]
            and receipt["workflowSha256"] == doc["workflowSha256"]
            and receipt["artifact"]["id"] not in artifacts,
            "wrong source, workflow or repeated artifact",
        )
        artifacts.add(receipt["artifact"]["id"])
        with tempfile.TemporaryDirectory(dir=args.work) as temp:
            row, replay = exercise(args, Path(temp), doc, receipt, location, lane, used)
        bindings[lane] = row | {"acquisitionSha256": pin}
        retained[lane + "/replay.json"] = replay
        retained[lane + "/authenticated.json"] = receipt_path.read_bytes()
        require(
            digest(retained[lane + "/authenticated.json"]) == pin, "receipt changed"
        )
    require(
        all(
            collect.sha(path) == pin
            for path, pin in (
                (args.sdk, args.sdk_sha256),
                (args.timings, args.timings_sha256),
                (args.result, args.result_sha256),
            )
        ),
        "release measurements changed",
    )
    return {
        "format": "proven.developer.observations.v1",
        "decision": "NEEDS_INDEPENDENT_REVIEW",
        "releaseCredit": False,
        "requirements": RULES,
        "run": args.run,
        "control": control,
        "source": doc["source"],
        "revision": sdk["identity"]["revision"],
        "cliSha256": sdk["cliSha256"],
        "archiveSha256": sdk["archiveSha256"],
        "sdkLockSha256": sdk["sdkLockSha256"],
        "sdkSha256": args.sdk_sha256,
        "resultSha256": args.result_sha256,
        "timingsSha256": args.timings_sha256,
        "requestSha256": args.request_sha256,
        "limitNs": BUDGET_NS,
        "ownerIntervalsNs": intervals,
        "suites": bindings,
        "files": {k: digest(v) for k, v in retained.items()},
    }, retained


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for name in ("sdk", "result", "timings", "work", "out"):
        parser.add_argument("--" + name, type=Path, required=True)
    for name in ("sdk", "result", "timings", "request"):
        parser.add_argument("--" + name + "-sha256", required=True)
    parser.add_argument("--control", required=True)
    parser.add_argument("--run", type=int, required=True)
    parser.add_argument(
        "--capture",
        action="append",
        nargs=4,
        required=True,
        metavar=("SUITE", "JOB", "ABSOLUTE_DIRECTORY", "RECEIPT_SHA256"),
    )
    args = parser.parse_args()
    require(
        args.work.is_absolute()
        and args.work.resolve(strict=True) == args.work
        and args.out.is_absolute()
        and args.out.resolve() == args.out
        and not args.out.exists(),
        "use absolute operator paths and fresh output",
    )
    observation, retained = verify(args)
    for key, raw in retained.items():
        write_once(args.out / key, raw)
    write_once(args.out / "observations.json", public(observation))
    print("NEEDS_INDEPENDENT_REVIEW", identity(observation))


if __name__ == "__main__":
    os.umask(0o077)
    main()
