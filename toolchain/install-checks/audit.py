"""Replay both authenticated capture bundles against the independent SDK observer."""

import argparse
import os
import re
import sys
import traceback
from pathlib import Path

HERE = Path(__file__).absolute().parent
sys.path.insert(0, str(HERE))

import ledger
import package
from common import (
    COMPILER,
    REPO,
    capture,
    checksum,
    direct,
    local,
    read,
    require,
    sha,
    token,
    write,
)


def sample(folder):
    event = read(folder / "process.json")
    invocation = read(folder / "invocation.json")
    require(
        invocation["clock"] == "CLOCK_MONOTONIC"
        and invocation["argv"]
        and event["endNs"] - event["startNs"] == event["elapsedNs"] > 0
        and event["peakProcessKiB"] == int((folder / "peak-kib").read_text().splitlines()[-1]) > 0
        and event["stdoutSha256"] == sha(folder / "stdout")
        and event["stderrSha256"] == sha(folder / "stderr"),
        f"changed process observation at {folder}",
    )
    return event


def controller(root, folder, role):
    subject = direct(local(root, folder), True)
    record = read(subject / "result.json")
    source = read(subject / "controller.json")
    job = record["job"]
    token(record["session"])
    require(
        source["job"] == job
        and source["session"] == record["session"]
        and job["job"]
        and job["image"]
        and re.fullmatch(r"[a-f0-9]{40}", job["controller"])
        and re.fullmatch(r"gh-[0-9]+-[0-9]+", job["runId"])
        and job["kernel"][0] == "Linux"
        and job["kernel"][4] == "x86_64"
        and record["mode"] == role == record["folder"]
        and record["status"] == ("NEEDS_PURPOSE_REVIEW" if record["needsReview"] else "OBSERVED")
        and record["exit"] == (6 if record["needsReview"] else 0)
        and record["elapsedNs"] > 0
        and record["clock"] == "CLOCK_MONOTONIC",
        f"invalid {role} controller or incomplete capture",
    )
    files = source["sources"]
    required = {
        "toolchain/install-checks/" + key
        for key in ("run.py", "package.py", "common.py", "install.sh", "offline.sh", "ledger.py", "proofs.py")
    } | {
        "tests/sdk/" + str(path.relative_to(REPO / "tests/sdk"))
        for path in (REPO / "tests/sdk").rglob("*")
        if path.is_file() and path.suffix in {".c", ".py", ".sh"}
    }
    require(required <= files.keys(), "missing operator source identities")
    for path, digest in files.items():
        require(sha(local(REPO, path)) == checksum(digest), f"changed operator source {path}")
    capture_dir = subject / role
    session = read(capture_dir / "result/capture/session.json", record["sessionSha256"])
    report = read(capture_dir / "observation.json")
    require(
        session["session"] == record["session"]
        and session["mode"] == role
        and session["exit"] == 0
        and session["host"]["tracerPid"] == 0
        and session["host"]["clock"] == "CLOCK_MONOTONIC"
        and session.get("timingsNs", {}) == record["timingsNs"]
        and report["sessionSha256"] == record["sessionSha256"]
        and report["observationId"] == checksum(record["observationId"])
        and report["runnerExit"] == 0
        and report["lost"] == 0
        and not report["preflight"]
        and "error" not in report
        and report["exit"] == record["exit"] == record["driver"]["exit"]
        and report["needsReview"] == record["needsReview"]
        and sample(subject / (role + "-driver")) == record["driver"],
        f"changed {role} observation",
    )
    return record


def reference(root, role, folder, record, review, pin):
    entry = {
        "folder": folder + "/" + role,
        "observationId": record["observationId"],
    }
    require((review is None) == (pin is None), f"supply both {role} review and independently verified digest")
    if review is not None:
        approved = read(local(root, review), pin)
        require(
            approved["observationId"] == entry["observationId"]
            and approved["reviewer"].strip()
            and set(record["needsReview"]) <= approved["decisions"].keys(),
            "unrelated or incomplete purpose review",
        )
        entry["review"] = {"file": review, "sha256": pin}
    elif record["needsReview"]:
        raise PermissionError(f"unresolved {role} purpose review, observation {entry['observationId']}")
    return entry


def authenticate(out, assets, receipt_pin, fixture_pin, record):
    signed = record["signedInstall"]
    require(type(signed) is bool and record["buildReceiptSha256"] == receipt_pin, "different build receipt")
    release = package.identify(assets, out / "build.json", receipt_pin, signed)
    archive = release["archive"]["sha256"]
    source = release["source"]["revision"]
    build = read(out / "build.json", receipt_pin)
    identity = build["identity"]
    require(
        release == read(out / "manifest.json", sha(assets / (release["package"] + ".manifest.json")))
        and sha(out / "sbom.json") == release["sbom"]["sha256"]
        and record["sourceRevision"] == source
        and record["archive"] == archive
        and record["package"] == release["package"]
        and (not signed or record["job"]["controller"] == source),
        "different package or release source",
    )
    install = sample(out / ("install" if signed else "extract-preflight"))
    require(install["exit"] == 0, "installation failed")
    if signed:
        require(
            sha(out / "installed-manifest.json") == sha(out / "manifest.json")
            and sha(out / "installed-sbom.json") == sha(out / "sbom.json")
            and sha(out / "installed-sigstore.json") == sha(assets / (release["package"] + ".sigstore.json"))
            and read(out / "installed-verification.json")
            and checksum((out / "installed-policy.sha256").read_text().strip()),
            "missing signed installation evidence",
        )
    entries = package.locks(release, out / "sdk.lock.json")
    package.operator_binding(build, entries=entries)
    require(
        read(out / "installed-after.json")
        == read(out / "installed.json")
        == {
            "sourceRevision": source,
            "members": len(entries),
            "sdkLockSha256": release["sdkLockSha256"],
            "cliSha256": release["cliSha256"],
            "compilerSha256": entries[COMPILER]["sha256"],
        },
        "package installation differs from its manifest",
    )
    fixture = read(out / "fixture.json", fixture_pin)
    plan = read(out / "plan.json")
    package.fixture(out / "exercise/result/capture/starter", fixture)
    require(
        all(fixture[key] == plan[key] for key in ("edit", "broken", "editedMessage", "goal"))
        and plan["release"]
        == {
            "version": release["origin"]["version"],
            "revision": source,
            "archiveSha256": archive,
            "compilerSha256": entries[COMPILER]["sha256"],
            "cliSha256": release["cliSha256"],
        }
        and plan["observerImages"]
        == {
            "/sdk/" + key: {"kind": "native", "sha256": entries[key]["sha256"]}
            for key in ("bin/bazel", COMPILER, "share/checker/program", "lib/zig/zig", "lib/llvm/bin/llvm-ar")
        },
        "altered quickstart inputs or executable allowlist",
    )
    export = read(out / "export.json")
    require(
        export
        == {
            "session": record["session"],
            "file": "exercise/result/capture/application",
            "sha256": record["exported"],
            "archive": archive,
            "actionsSha256": record["actionsSha256"],
            "buildReceiptSha256": receipt_pin,
        }
        and sha(out / export["file"]) == checksum(record["exported"]),
        "mixed application or exported identity",
    )
    return release, identity


def merged(args):
    root = direct(args.root, True)
    sdk = local(root, args.exercise)
    standalone = local(root, args.standalone)
    require(not sdk.is_relative_to(standalone) and not standalone.is_relative_to(sdk), "overlapping captures")
    observations = {}
    links = {}
    for role in ("exercise", "standalone"):
        name = getattr(args, role)
        data = controller(root, name, role)
        observations[role] = data
        links[role] = reference(
            root, role, name, data, getattr(args, role + "_review"), getattr(args, role + "_review_sha256")
        )
    start, replay = observations["exercise"], observations["standalone"]
    require(
        start["session"] != replay["session"]
        and start["session"] == replay["sourceSession"]
        and start["exported"] == replay["applicationSha256"]
        and start["job"]["controller"] == replay["job"]["controller"]
        and (start["job"]["runId"], start["job"]["job"]) != (replay["job"]["runId"], replay["job"]["job"]),
        "unrelated or repeated standalone job",
    )
    release, build = authenticate(
        sdk, direct(args.assets, True), args.receipt_sha256, args.fixture_sha256, start
    )
    actions = ledger.actions(sdk)
    require(read(sdk / "actions.json", start["actionsSha256"]) == actions, "changed action projection")
    for action in actions.values():
        for ref in action["files"].values():
            ref["file"] = args.exercise + "/" + ref["file"]
    links["actions"] = actions
    index = root / "ledger.json"
    binding = write(index, links)
    audit = REPO / "tests/sdk/audit.py"
    recorded = capture(
        root,
        "audit-transcript",
        [
            "/usr/bin/python3",
            "-IB",
            audit,
            sdk / "plan.json",
            sdk / "exercise/result/capture",
            standalone / "standalone/result/capture",
            index,
        ],
        allow=(0, 5),
    )
    result = read(root / "audit-transcript/stdout", recorded["stdoutSha256"])
    require(recorded["exit"] == 0 and result["exit"] == 0, f"SDK replay rejected: {result.get('error')}")
    require(
        result["sessions"] == [start["session"], replay["session"]]
        and result["observations"] == [start["observationId"], replay["observationId"]]
        and result["ledgerSha256"] == binding == sha(index)
        and result["elfSha256"] == start["exported"],
        "audit returned a different subject",
    )
    return {
        "status": "CROSS_CHECKED",
        "sourceRevision": release["source"]["revision"],
        "signedInstall": start["signedInstall"],
        "archiveSha256": release["archive"]["sha256"],
        "package": release["package"],
        "build": build,
        "buildReceiptSha256": args.receipt_sha256,
        "fixtureSha256": args.fixture_sha256,
        "audit": result,
        "auditProgramSha256": sha(audit),
        "controllers": {role: r["job"] for role, r in observations.items()},
        "controllerResults": {
            role: ledger.reference(root, local(root, getattr(args, role)) / "result.json")
            for role in observations
        },
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for name in ("root", "assets"):
        parser.add_argument("--" + name, type=Path, required=True)
    for role in ("exercise", "standalone"):
        parser.add_argument("--" + role, required=True)
        parser.add_argument("--" + role + "-review")
        parser.add_argument("--" + role + "-review-sha256", type=checksum)
    for name in ("fixture", "receipt"):
        parser.add_argument("--" + name + "-sha256", type=checksum, required=True)
    args = parser.parse_args()
    os.umask(0o077)
    try:
        result = merged(args)
        digest = write(args.root / "audit-result.json", result)
        print(f"Cross-checked {result['package']} {result['audit']['elfSha256']} audit={digest}")
        return 0
    except (OSError, ValueError, TypeError, KeyError, AttributeError, RuntimeError, IndexError):
        traceback.print_exc()
        return 6


if __name__ == "__main__":
    sys.exit(main())
