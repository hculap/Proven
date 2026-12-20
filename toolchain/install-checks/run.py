"""Controller for isolated SDK rehearsals on disposable hosted runners."""

import argparse
import os
import shutil
import sys
import time
import traceback
from pathlib import Path

HERE = Path(__file__).absolute().parent
sys.path.insert(0, str(HERE))
import ledger
import package
from common import (
    OBSERVE,
    REPO,
    capture,
    checksum,
    direct,
    fresh,
    hosted,
    read,
    require,
    sha,
    token,
    write,
)


def runner(args, kind, tail):
    output = args.out / kind
    guest = args.out / (kind + "-state")
    command = ["/bin/bash", OBSERVE, kind, output, guest, *tail]
    observed = capture(args.out, kind + "-driver", command, allow=(0, 3, 5, 6), markers=True)
    records = output / "result/capture"
    session = read(records / "session.json")
    require(session["session"] == args.session and session["mode"] == kind, "different observed session")
    require(session["exit"] == 0, f"{kind} capture failed: {session.get('error', 'unknown')}")
    report = read(output / "observation.json")
    require(
        report["runnerExit"] == 0
        and not report["preflight"]
        and report["lost"] == 0
        and report["sessionSha256"] == sha(records / "session.json")
        and "error" not in report
        and report["exit"] == observed["exit"] == (6 if report["needsReview"] else 0),
        f"incomplete or inconsistent {kind} observation",
    )
    return {
        "session": session["session"],
        "folder": kind,
        "observationId": checksum(report["observationId"]),
        "sessionSha256": report["sessionSha256"],
        "needsReview": report["needsReview"],
        "clock": "CLOCK_MONOTONIC",
        "timingsNs": session.get("timingsNs", {}),
        "driver": observed,
    }


def exercise(args):
    sdk, release = package.install(args)
    before = package.inspect(sdk, release, args.out / "sdk.lock.json")
    write(args.out / "installed.json", before)
    plan = package.plan(args, sdk, release)
    shutil.copyfile(args.fixture, args.out / "fixture.json")
    require(sha(args.out / "fixture.json") == args.fixture_sha256, "changed controlled edits")
    try:
        record = runner(args, "exercise", [sdk, plan, args.session, "bin/proven"])
        logs = args.out / "exercise/result/capture"
        session = read(logs / "session.json")
        steps = {step["name"]: step for step in session["steps"]}
        exported = sha(logs / "application")
        require(
            session["planSha256"] == sha(plan)
            and session["binarySha256"] == release["cliSha256"]
            and session["release"] == read(plan)["release"]
            and exported == steps["build"]["elfSha256"]
            and session["starter"]
            and steps["new"]["status"] == 0
            and steps["dev"]["status"] in (0, -2, 130),
            "unrelated quickstart export",
        )
        actions = ledger.actions(args.out)
        digest = write(args.out / "actions.json", actions)
    finally:
        after = package.inspect(sdk, release, args.out / "sdk.lock.json")
        require(after == before, "SDK changed during capture")
        write(args.out / "installed-after.json", after)
    write(
        args.out / "export.json",
        {
            "session": args.session,
            "sha256": exported,
            "file": "exercise/result/capture/application",
            "archive": release["archive"]["sha256"],
            "actionsSha256": digest,
            "buildReceiptSha256": args.receipt_sha256,
        },
    )
    return {
        **record,
        "signedInstall": args.policy is not None,
        "exported": exported,
        "actionsSha256": digest,
        "sourceRevision": release["source"]["revision"],
        "package": release["package"],
        "archive": release["archive"]["sha256"],
        "buildReceiptSha256": args.receipt_sha256,
    }


def standalone(args):
    require(token(args.source_session) != args.session, "distinct standalone session required")
    require(sha(args.application) == checksum(args.sha256), "different exported ELF")
    # Transfer artifacts can lose executable permission. Restore it only on a
    # private copy after comparing the independently supplied digest.
    app = args.work / "application"
    shutil.copyfile(args.application, app)
    app.chmod(0o500)
    require(sha(app) == args.sha256, "bad private ELF copy")
    record = runner(args, "standalone", [app, args.sha256, args.source_session, args.session])
    replay = read(args.out / "standalone/result/capture/session.json")
    require(
        replay["sourceSession"] == args.source_session
        and len(replay["steps"]) == 1
        and replay["steps"][0]["live"]["sha256"] == args.sha256 == sha(app) == sha(args.application),
        "different standalone application",
    )
    return {**record, "applicationSha256": args.sha256, "sourceSession": args.source_session}


def update(args):
    for name in ("old_policy", "policy", "roots", "other_roots"):
        direct(getattr(args, name))
    for name in ("old_downloads", "downloads"):
        direct(getattr(args, name), True)
    output = args.out / "signed-update"
    params = []
    for name in ("old_policy", "policy", "roots", "other_roots", "old_downloads", "downloads"):
        params.extend(["--" + name.replace("_", "-"), getattr(args, name)])
    capture(
        args.out,
        "update-driver",
        [HERE / "offline.sh", "update", *params, "--prefix", args.work / "prefix", "--output", output],
        markers=True,
    )
    verdict = read(output / "observations.json")
    require(verdict["status"] == "OBSERVED", "missing independent update control")
    return {"observed": verdict, "reviewRequired": verdict["reviewRequired"]}


def cli():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    modes = parser.add_subparsers(dest="mode", required=True)
    sdk = modes.add_parser("exercise", allow_abbrev=False)
    elf = modes.add_parser("standalone", allow_abbrev=False)
    signed = modes.add_parser("update", allow_abbrev=False)
    for mode in (sdk, elf, signed):
        mode.add_argument("--out", type=Path, required=True)
        mode.add_argument("--work", type=Path, required=True)
        mode.add_argument("--session", required=True, type=token)
    for key in ("assets", "fixture", "receipt"):
        sdk.add_argument("--" + key, type=Path, required=True)
    for key in ("fixture-sha256", "receipt-sha256"):
        sdk.add_argument("--" + key, type=checksum, required=True)
    for key in ("policy", "roots"):
        sdk.add_argument("--" + key, type=Path)
    elf.add_argument("--application", type=Path, required=True)
    elf.add_argument("--sha256", type=checksum, required=True)
    elf.add_argument("--source-session", type=token, required=True)
    for key in ("old-policy", "old-downloads", "policy", "downloads", "roots", "other-roots"):
        signed.add_argument("--" + key, type=Path, required=True)
    return parser.parse_args()


def main():
    args = cli()
    context = hosted()
    os.umask(0o022)
    require(
        not args.out.is_relative_to(args.work) and not args.work.is_relative_to(args.out),
        "separate evidence and working roots required",
    )
    fresh(args.out)
    fresh(args.work)
    controls = {
        str(path.relative_to(REPO)): sha(path)
        for folder in (HERE, REPO / "release", REPO / "tests/sdk")
        for path in folder.rglob("*")
        if path.is_file() and path.suffix in {".py", ".sh", ".c"}
    }
    for path in (
        "toolchain/actions.py",
        "toolchain/edges.json",
        "toolchain/stdlib.json",
        "toolchain/cycle/acceptance.lock.json",
        "toolchain/library.lock.json",
        "toolchain/compiler.lock.json",
        ".bazelrc",
        ".bazelversion",
        "MODULE.bazel",
        "MODULE.bazel.lock",
    ):
        controls[path] = sha(REPO / path)
    write(
        args.out / "controller.json",
        {"job": context, "sources": controls, "argv": sys.argv, "session": args.session},
    )
    started = time.monotonic_ns()
    report = {"session": args.session, "mode": args.mode, "job": context, "status": "FAILED"}
    code = 6
    try:
        result = {"exercise": exercise, "standalone": standalone, "update": update}[args.mode](args)
        report.update(result)
        if result.get("needsReview"):
            report["status"] = "NEEDS_PURPOSE_REVIEW"
        else:
            report["status"] = "OBSERVED"
            code = 0
    except (OSError, ValueError, KeyError, TypeError, AttributeError, IndexError, RuntimeError) as error:
        with (args.out / "failure.log").open("x") as stream:
            traceback.print_exc(file=stream)
        print(f"Capture failed. {error}", file=sys.stderr)
        if isinstance(error, ValueError):
            code = 5
    finally:
        report.update(elapsedNs=time.monotonic_ns() - started, exit=code, endedUtcNs=time.time_ns())
        write(args.out / "result.json", report)
    print(f"{args.mode} {report['status']}", flush=True)
    return code


if __name__ == "__main__":
    sys.exit(main())
