"""Replay all five sealed iteration guests without ever launching captured code."""

import argparse
import os
import sys
import tempfile
from pathlib import Path
from types import SimpleNamespace

REPO = Path(__file__).absolute().parents[2]
sys.path.insert(0, str(REPO))
from toolchain.ci.admission import git, object_id
from toolchain.developer import collect as transport
from toolchain.developer import qualification as developer
from toolchain.iteration import assignment, collect, eligibility
from toolchain.trials.channel import (
    canonical,
    digest,
    identity,
    public,
    require,
    write_once,
)


def received(path, pin):
    raw = developer.direct(path).read_bytes()
    require(digest(raw) == transport.pin(pin), "independently selected bytes changed")
    return raw


def installed(ev, doc, receipt):
    signed = doc["sdk"]
    observed = developer.record(ev / "exercise.json")
    worker = developer.record(ev / "worker.json", receipt["workerSha256"])
    plan = received(ev / "controls/plan.json", receipt["planSha256"])
    developer.installed(ev, signed, observed)
    require(
        observed["format"] == "proven.iteration.exercise.v1"
        and observed["worker"] == worker
        and worker["job"] == "iteration"
        and worker["controller"] == receipt["control"]
        and worker["suite"] == receipt["lane"]
        and worker["runId"] == f"gh-{receipt['run']}-1"
        and observed["requestSha256"] == receipt["requestSha256"]
        and observed["sessionSha256"]
        == transport.sha(developer.direct(ev / "result/session.json"))
        and observed["planSha256"] == digest(plan)
        and transport.sha(developer.direct(ev / "before.json"))
        == receipt["installedVerificationSha256"]
        and developer.direct(ev / "request.json").read_bytes() == canonical(doc)
        and transport.sha(developer.direct(ev / "sdk.lock.json"))
        == signed["sdkLockSha256"],
        "different suite, controls, measurements or installed bytes",
    )
    return plan


def exercise(args, folder, doc, receipt, location, suite):
    role = SimpleNamespace(
        lane="lat-" + suite,
        source=doc["source"],
        control=args.control,
        run=args.run,
        job=receipt["job"],
        sdk_sha256=doc["sdkSha256"],
        workflow_sha256=doc["workflowSha256"],
        request_sha256=args.request_sha256,
    )
    local, tracked = transport.source(role, folder)
    selected, initial = None, None
    for phase in ("metadata", "after"):
        meta = {}
        for name in ("run", "job", "jobs", "artifacts", "commit"):
            rel = f"{phase}/{name}.json"
            meta[name] = transport.decode(
                received(location / rel, receipt["metadataSha256"][rel])
            )
        measured = transport.verify_host(role, local, meta)
        require(
            selected is None or measured == selected,
            "changed remote custody during acquisition",
        )
        if initial is None:
            initial = meta
        else:
            require(
                initial["job"] == meta["job"]
                and initial["jobs"] == meta["jobs"]
                and initial["run"]["check_suite_id"] == meta["run"]["check_suite_id"],
                "changed guest history during acquisition",
            )
        selected = measured
    require(
        receipt["runConclusion"] == receipt["jobConclusion"] == "success"
        and receipt["failures"] == []
        and receipt["releaseCredit"] is False
        and receipt["attempt"] == 1
        and receipt["job"] == role.job
        and receipt["artifact"]["digest"]
        == "sha256:"
        + transport.sha(
            developer.direct(location / (receipt["artifact"]["name"] + ".zip"))
        ),
        "failed or unbound acquisition",
    )
    packed = folder / "iteration.tar.zst"
    archive = developer.direct(location / (receipt["artifact"]["name"] + ".zip"))
    require(
        transport.unzip(archive, receipt["artifact"], packed)
        == receipt["archiveSha256"]
        == transport.sha(developer.direct(location / "raw/iteration.tar.zst")),
        "stored archive changed or different ZIP member",
    )
    checked = folder / "checked"
    table, summary = transport.unpack(packed, checked, role.lane)
    binding = transport.bind(role, local, selected, tracked, checked, table)
    closed = transport.terminal_records(checked, table)
    reproduced = collect.binding(
        role,
        {
            "scope": "signed-suite-transport",
            "releaseCredit": False,
            "archiveSha256": receipt["archiveSha256"],
            "metadataSha256": receipt["metadataSha256"],
            **local,
            **selected,
            **binding,
            **summary,
            **closed,
        },
        checked,
        table,
        tracked,
    )
    require(
        canonical(receipt) == canonical(reproduced),
        "changed transport, source, worker or summary",
    )
    ev = checked / "iteration/evidence"
    plan = installed(ev, doc, receipt)
    raw = developer.checked(
        developer.execute(
            "tests/sdk/iteration/audit.py",
            "--state",
            checked / "iteration/state",
            "--out",
            ev / "result",
            "--controls",
            ev / "controls",
            "--plan-sha256",
            digest(plan),
            "--manifest",
            ev / "manifest.json",
            "--manifest-sha256",
            doc["sdk"]["release"]["manifestSha256"],
            "--sdk-lock",
            ev / "sdk.lock.json",
            "--suite",
            suite,
        ),
        suite,
    )
    require(
        raw == received(ev / "audit/stdout", receipt["replaySha256"]),
        "independent replay differs from hosted audit",
    )
    return raw, plan


def verify(args):
    control = object_id(args.control)
    tools = eligibility.trusted_tools()
    sdk = eligibility.release(
        received(args.sdk, args.sdk_sha256), object_id(args.revision)
    )
    raw = git("cat-file", "blob", control + ":" + assignment.POLICY)
    doc = eligibility.record(raw)
    require(
        digest(raw) == args.request_sha256
        and doc["sdk"] == sdk
        and args.run > 0
        and doc["sdkSha256"] == args.sdk_sha256
        and doc["source"] == args.revision,
        "different assignment, revision or signed SDK",
    )
    assignment.check(control, doc)
    require(
        len(args.capture) == len(assignment.SUITES)
        and {e[0] for e in args.capture} == set(assignment.SUITES)
        and len({int(e[1]) for e in args.capture}) == len(assignment.SUITES),
        "require every independent clean guest exactly once",
    )
    data = {"request.json": raw}
    observed = {
        "format": "proven.iteration.observations.v1",
        "decision": "NEEDS_INDEPENDENT_REVIEW",
        "releaseCredit": False,
        "source": args.revision,
        "revision": args.revision,
        "control": control,
        "run": args.run,
        "author": doc["author"],
        "sdkSha256": args.sdk_sha256,
        "requestSha256": args.request_sha256,
        "requirementsSha256": doc["requirementsSha256"],
        "oracleSha256": doc["oracleSha256"],
        "suites": {},
    }
    receipts, suites = [], {}
    for suite, job, directory, pin in args.capture:
        location = Path(directory)
        receipt_raw = received(location / "authenticated.json", pin)
        auth = eligibility.record(receipt_raw)
        require(
            auth["job"] == int(job)
            and auth["artifact"]["name"] == f"iteration-{suite}-1"
            and auth["control"] == control
            and auth["run"] == args.run,
            "different suite job or artifact",
        )
        with tempfile.TemporaryDirectory(dir=args.work) as temp:
            replay, plan_raw = exercise(args, Path(temp), doc, auth, location, suite)
        require(
            data.setdefault("plan.json", plan_raw) == plan_raw,
            "different controls across suites",
        )
        plan = eligibility.record(plan_raw)
        eligibility.assignment(doc, plan, observed, sdk, tools)
        data[suite + "/replay.json"] = replay
        data[suite + "/authenticated.json"] = receipt_raw
        observed["suites"][suite] = {
            "job": int(job),
            "artifact": auth["artifact"],
            "acquisitionSha256": pin,
            "archiveSha256": auth["archiveSha256"],
            "manifestSha256": auth["manifestSha256"],
            "replaySha256": digest(replay),
            "planSha256": digest(plan_raw),
        }
        suites[suite] = eligibility.replay(eligibility.record(replay), suite, sdk, plan)
        receipts.append(auth)
    observed["files"] = {k: digest(v) for k, v in data.items()}
    for auth in receipts:
        suite = auth["suite"]
        eligibility.transport(
            auth,
            suite,
            observed,
            tools,
            digest(data["plan.json"]),
            digest(data[suite + "/replay.json"]),
            suites[suite]["checkerRecords"]["count"],
        )
    eligibility.cross_check(receipts, suites)
    return observed, data


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for name in ("sdk", "work", "out"):
        parser.add_argument("--" + name, type=Path, required=True)
    for name in ("revision", "sdk-sha256", "control", "request-sha256"):
        parser.add_argument("--" + name, required=True)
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
        and not args.out.exists()
        and not args.out.is_symlink(),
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
