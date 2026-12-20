"""Bind two isolated SDK builds to one manifest before the signer runs."""

import argparse
import hashlib
import os
import shutil
import subprocess
import sys
import traceback
from pathlib import Path

HERE = Path(__file__).absolute().parent
sys.path[:0] = [str(HERE), str(HERE.parent / "install-checks")]
import package
import trust
from common import (
    REPO,
    checksum,
    digest,
    direct,
    fresh,
    hosted,
    local,
    parse,
    read,
    require,
    sha,
    tree,
    write,
)

LANES = ("build", "repeat")


def job_output(key, value):
    require(
        value and value.isascii() and all(c.isalnum() or c in ".-_" for c in value),
        "nonliteral action output",
    )
    with Path(os.environ["GITHUB_OUTPUT"]).open("a") as out:
        print(f"{key}={value}", file=out)


def copy(src, dst, pin):
    require(sha(src) == checksum(pin) and not dst.exists() and not dst.is_symlink(), "unrelated input")
    shutil.copyfile(src, dst)
    require(sha(dst) == pin, "copied input changed")


def same_release(policy, manifest):
    require(
        manifest["source"]["revision"] == policy["sourceRevision"] == policy["signerRevision"]
        and manifest["source"]["ref"] == policy["sourceRef"]
        and manifest["sequence"] == policy["sequence"]
        and manifest["compatibility"] == policy["compatibility"]
        and all(
            manifest["origin"][k] == policy[k]
            for k in ("compilerSha256", "bazelSha256", "bootstrapLockSha256")
        ),
        "unapproved release inputs",
    )


def measured(logs, build):
    # These hashes point to the original build evidence retained outside the transport.
    data = {}
    for name, key, kind in (
        ("measure", "measurementToolSha256", "example"),
        ("proven-prepare", "operatorSha256", "bin"),
        ("proven", "cliSha256", "bin"),
    ):
        path = logs / (name + ".build.json")
        result = read(path)
        env = read(logs / (name + ".environment.json"), result["environmentSha256"])
        executable = result["event"]
        log = logs.parent / "rust" / (name + ".jsonl")
        transcript = sha(log)
        events = [parse(line) for line in log.read_bytes().splitlines()]
        metrics = read(logs / ("compile-" + name + ".metrics.json"))
        lock = build["sdkLockSha256"] if name == "proven" else None
        require(
            transcript == result["transcriptSha256"] == metrics["stdoutSha256"]
            and events[-1] == {"reason": "build-finished", "success": True}
            and [
                event
                for event in events
                if event["reason"] == "compiler-artifact"
                and event.get("executable")
                and event["target"]["name"] == name
            ]
            == [executable]
            and executable["reason"] == "compiler-artifact"
            and executable["fresh"] is False
            and executable["target"]["name"] == name
            and executable["target"]["kind"] == [kind]
            and Path(executable["executable"]).name == name
            and result["sha256"] == build[key]
            and result["cargoLockSha256"] == sha(REPO / "tools/proven/Cargo.lock")
            and result["sdkLockSha256"] == lock == env.get("PROVEN_SDK_DIGEST")
            and env["CARGO_NET_OFFLINE"] == "true",
            "different Rust build or SDK seal",
        )
        data[name] = {"build": sha(path), "compilation": transcript}
    for step in build["steps"]:
        name = step["name"]
        metrics = read(logs / (name + ".metrics.json"), step["metricsSha256"])
        require(
            metrics["exitCode"] == step["exit"] == step["expectedExit"]
            and metrics["timeout"] is False
            and metrics["elapsedSeconds"] == step["elapsedSeconds"] > 0
            and metrics["logSha256"] == sha(logs / (name + ".log")),
            "altered build measurements",
        )
    return data


def chunks(archive, folder):
    stream = hashlib.sha256()
    count = 0
    paths = []
    for suffix in (".part01", ".part02"):
        path = direct(local(folder, archive["file"] + suffix))
        length = path.stat().st_size
        require(0 < length < 2**31, "unsupported transport part")
        with path.open("rb") as file:
            while block := file.read(1024 * 1024):
                stream.update(block)
        count += length
        paths.append(path.name)
    require(
        count == archive["bytes"] and stream.hexdigest() == archive["sha256"],
        "different reconstructed archive",
    )
    return paths


def stage(args, policy, context):
    job = hosted()
    lane = job["job"]
    require(lane in LANES and job["controller"] == context["revision"], "wrong build stage")
    logs = REPO / "out/build/evidence/distribution"
    assets = REPO / "out/build/distribution/assets"
    receipt = logs / "result.json"
    pin = sha(receipt)
    build = read(receipt, pin)
    manifest = package.identify(assets, receipt, pin, True)
    same_release(policy, manifest)
    require(build["identity"]["runId"] == context["runId"], "other workflow run")
    entries = package.locks(manifest, logs / "sdk.lock.json")
    package.operator_binding(build, entries=entries)
    transfer = fresh(args.out)
    copy(receipt, transfer / "result.json", pin)
    copy(logs / "sdk.lock.json", transfer / "sdk.lock.json", manifest["sdkLockSha256"])
    payload = transfer / "payload"
    archive = manifest["archive"]
    subprocess.run(
        [REPO / "release/transport.sh", local(assets, archive["file"]), archive["sha256"], payload],
        check=True,
    )
    for name in ("manifest", "sbom"):
        asset = build["assets"][name]
        copy(local(assets, asset["file"]), local(payload, asset["file"]), asset["sha256"])
    chunks(archive, payload)
    record = {
        "format": "proven.release.build.v1",
        "job": job,
        "source": context,
        "anchorSha256": args.anchor_sha256,
        "buildReceiptSha256": pin,
        "runnerBootSha256": digest(Path("/proc/sys/kernel/random/boot_id").read_bytes()),
        "native": measured(logs, build),
        "payload": tree(payload),
    }
    proof = write(transfer / "lane.json", record)
    copy(transfer / "lane.json", logs / "lane.json", proof)
    job_output("lane", proof)


def inspect(lane, folder, pin, context, anchor, policy):
    row = read(folder / "lane.json", pin)
    require(
        row["format"] == "proven.release.build.v1"
        and row["job"]["job"] == lane
        and row["job"]["runId"] == context["runId"]
        and row["job"]["controller"] == context["revision"]
        and row["source"] == context
        and row["anchorSha256"] == anchor
        and checksum(row["runnerBootSha256"]),
        "foreign builder",
    )
    receipt = folder / "result.json"
    build = read(receipt, row["buildReceiptSha256"])
    identity = build["identity"]
    require(
        identity["runId"] == context["runId"]
        and identity["revision"] == context["revision"]
        and identity["ref"] == context["ref"]
        and set(row["native"]) == {"measure", "proven", "proven-prepare"},
        "different build session",
    )
    payload = folder / "payload"
    manifest = package.metadata(payload, receipt, row["buildReceiptSha256"], True)
    same_release(policy, manifest)
    entries = package.locks(manifest, folder / "sdk.lock.json")
    package.operator_binding(build, entries=entries)
    parts = chunks(manifest["archive"], payload)
    require(
        set(row["payload"]) == set(parts + [build["assets"][k]["file"] for k in ("manifest", "sbom")])
        and tree(payload) == row["payload"],
        "altered transport",
    )
    return row, build


def agreement(both):
    left, right = both
    require(
        left[0]["runnerBootSha256"] != right[0]["runnerBootSha256"]
        and left[0]["job"]["job"] != right[0]["job"]["job"],
        "not independent hosted environments",
    )

    # Keep both exact receipts. A wall clock, duration or process identifier
    # cannot change any signed bytes or the tool and application identities.
    def relevant(row, build):
        return {
            "inputs": build["identity"],
            "assets": build["assets"],
            "payload": row["payload"],
            **{
                name: build[name]
                for name in (
                    "cliSha256",
                    "operatorSha256",
                    "compilerSha256",
                    "sdkLockSha256",
                    "measurementToolSha256",
                )
            },
        }

    first, second = relevant(*left), relevant(*right)
    require(first == second, "different builds: " + ",".join(k for k in first if first[k] != second[k]))
    return first


def compare(args, policy, context):
    builds = [
        inspect(key, getattr(args, key), getattr(args, key + "_sha256"), context, args.anchor_sha256, policy)
        for key in LANES
    ]
    twin = agreement(builds)
    report = fresh(args.out)
    for lane, (item, _) in zip(LANES, builds, strict=True):
        folder = getattr(args, lane)
        copy(folder / "result.json", report / (lane + ".json"), item["buildReceiptSha256"])
        copy(folder / "lane.json", report / (lane + ".lane.json"), getattr(args, lane + "_sha256"))
    subject = twin["assets"]["manifest"]
    copy(local(args.build / "payload", subject["file"]), report / subject["file"], subject["sha256"])
    data = {
        "format": "proven.release.comparison.v1",
        "status": "IDENTICAL",
        "source": context,
        "anchorSha256": args.anchor_sha256,
        "inputs": tree(report),
        "matched": twin,
        "fixtureSha256": sha(REPO / "toolchain/cli/hello-control.json"),
    }
    comparison = write(report / "comparison.json", data)
    job_output("comparison", comparison)
    job_output("manifest", subject["sha256"])
    job_output("subject", subject["file"])


def reviewed(folder, pin, context, anchor):
    record = read(folder / "comparison.json", pin)
    require(
        record["format"] == "proven.release.comparison.v1"
        and record["status"] == "IDENTICAL"
        and record["source"] == context
        and record["anchorSha256"] == anchor
        and record["fixtureSha256"] == sha(REPO / "toolchain/cli/hello-control.json")
        and tree(folder) == {**record["inputs"], "comparison.json": pin},
        "changed reviewed inputs",
    )
    pairs = []
    for name in LANES:
        row = read(folder / (name + ".lane.json"))
        require(
            row["job"]["job"] == name and row["source"] == context and row["anchorSha256"] == anchor,
            "changed builder",
        )
        pairs.append((row, read(folder / (name + ".json"), row["buildReceiptSha256"])))
    require(agreement(pairs) == record["matched"], "changed release match")
    return record


def authenticate(args, policy, context):
    record = reviewed(args.review, args.comparison, context, args.anchor_sha256)
    subject = record["matched"]["assets"]["manifest"]
    manifest = read(local(args.review, subject["file"]), subject["sha256"])
    same_release(policy, manifest)
    require(tree(args.payload) == record["matched"]["payload"], "publication differs from signed inputs")
    downloads = fresh(args.out)
    stem = manifest["package"]
    signed = stem + ".sigstore.json"
    copy(args.bundle, downloads / signed, args.bundle_sha256)
    for item in (manifest["sbom"], subject):
        copy(local(args.payload, item["file"]), local(downloads, item["file"]), item["sha256"])
    archive = manifest["archive"]
    with local(downloads, archive["file"]).open("xb") as target:
        for name in chunks(archive, args.payload):
            with local(args.payload, name).open("rb") as source:
                shutil.copyfileobj(source, target)
    require(sha(local(downloads, archive["file"])) == archive["sha256"], "signed download changed")
    path = downloads.parent / "verified"
    subprocess.run(
        [
            HERE.parent / "install-checks/offline.sh",
            "signed",
            args.anchor / "policy.json",
            args.anchor / "trusted_root.jsonl",
            downloads,
            path,
        ],
        check=True,
    )
    receipts = path / "releases" / stem
    require(
        (path / "current").resolve(strict=True) == receipts / "sdk"
        and sha(receipts / "manifest.json") == subject["sha256"]
        and sha(receipts / "sigstore.json") == args.bundle_sha256
        and sha(receipts / "sdk/bin/proven") == manifest["cliSha256"]
        and sha(receipts / "sdk/bin/proven-prepare") == record["matched"]["operatorSha256"],
        "different verified package",
    )
    evidence = fresh(downloads.parent / "verified-release")
    copy(receipts / "verification.json", evidence / "verification.json", sha(receipts / "verification.json"))
    result = {
        "format": "proven.release.verified.v1",
        "intent": "candidate",
        "source": context,
        "anchorSha256": args.anchor_sha256,
        "comparisonSha256": args.comparison,
        "subject": subject,
        "bundle": signed,
        "verificationSha256": sha(evidence / "verification.json"),
        "tag": context["ref"].removeprefix(trust.REF),
        "payload": {**record["matched"]["payload"], signed: args.bundle_sha256},
    }
    job_output("verified", write(evidence / "verified.json", result))


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--anchor", type=Path, required=True)
    parser.add_argument("--anchor-sha256", type=checksum, required=True)
    parser.add_argument("--out", type=Path, required=True)
    jobs = parser.add_subparsers(dest="job", required=True)
    jobs.add_parser("stage")
    compara = jobs.add_parser("compare")
    auth = jobs.add_parser("authenticate")
    for field in LANES:
        compara.add_argument("--" + field, type=Path, required=True)
        compara.add_argument("--" + field + "-sha256", type=checksum, required=True)
    for name in ("review", "payload", "bundle"):
        auth.add_argument("--" + name, type=Path, required=True)
    for name in ("comparison", "bundle-sha256"):
        auth.add_argument("--" + name, type=checksum, required=True)
    args = parser.parse_args()
    os.umask(0o077)
    try:
        context = trust.identity()
        policy = trust.verify(args.anchor, args.anchor_sha256, context=context)
        {"stage": stage, "compare": compare, "authenticate": authenticate}[args.job](args, policy, context)
    except (ValueError, TypeError, KeyError, AttributeError, OSError, subprocess.CalledProcessError):
        traceback.print_exc()
        return 6
    return 0


if __name__ == "__main__":
    sys.exit(main())
