"""A fresh timing capture after an authenticated connection reset during public download.

The original SDK, timing fixture, installer, guest and measurements come from
the signed tag. The new job has its own controller, run, boot and artifact.
This tool can neither sign nor publish nor change an existing release run.
"""

import argparse
import os
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).absolute().parent
sys.path.insert(0, str(HERE))
import qualification as q
from common import (
    checksum,
    digest,
    direct,
    fresh,
    hosted,
    read,
    require,
    sha,
    tree,
    write,
)

r = q.release
FLOW = ".github/workflows/sdk-timing.yml"
REF = "refs/heads/ci/proven-timing"
POLICY = "policy/timing-supplement.json"
FORMAT = "proven.release.timing.supplement.v1"
SCRIPT = "toolchain/release/supplement.py"
ORIGINAL = (
    r.trust.WORKFLOW,
    "release/download.sh",
    "release/install.sh",
    "toolchain/swap.sh",
    "toolchain/release/capture.sh",
    "toolchain/release/observe.py",
    "toolchain/cli/hello-control.json",
    "toolchain/install-checks",
    "tests/sdk",
)


def original(sdk):
    source = sdk["identity"]
    return r.context(sdk["release"]["authority"], source["run"], source["attempt"])


def artifact(item, name, number, revision):
    ref = item["workflow_run"]
    require(
        item["name"] == name
        and ref["id"] == number
        and ref["head_sha"] == revision
        and ref["head_repository_id"] == ref["repository_id"] == 1503483368
        and not item["expired"]
        and r.trust.number(item["id"])
        and r.trust.number(item["size_in_bytes"])
        and item["digest"].startswith("sha256:")
        and checksum(item["digest"][7:]),
        "unrelated timing artifact",
    )
    return {k: item[k] for k in ("name", "id", "digest", "size_in_bytes")}


def failed_job(sdk, jobs, artifacts):
    """Only the timing job is eligible. A refusal after installation is never eligible."""
    origin = sdk["identity"]
    number, attempt = origin["run"], origin["attempt"]
    job = r.review.reproduce.rows(jobs["jobs"], "name")["timing"]
    require(
        jobs["total_count"] == len(jobs["jobs"])
        and artifacts["total_count"] == len(artifacts["artifacts"])
        and job["head_sha"] == origin["revision"]
        and job["run_id"] == number
        and job["run_attempt"] == attempt
        and r.trust.number(job["id"])
        and job["status"] == "completed"
        and job["conclusion"] == "failure"
        and [row["name"] for row in job["steps"] if row["conclusion"] != "success"]
        == [
            "Record actual public transfer, installation and the isolated command history"
        ],
        "require the original failed timing job and successful preservation",
    )
    key = f"observation-timing-{attempt}"
    row = r.review.reproduce.rows(artifacts["artifacts"], "name")[key]
    return job, artifact(row, key, number, origin["revision"])


def failure(folder, sdk, job, published):
    """An incomplete first transport half, with no installer, runner or test records."""
    inventory = r.review.originals(folder)
    evidence = folder / "evidence"
    require(
        tree(evidence).keys()
        == {
            "host.json",
            "download-start",
            "download-end",
            "download.json",
            "download.stdout",
            "download.stderr",
        },
        "only a pre-install download interruption can receive a new measurement",
    )
    host = read(evidence / "host.json")
    task = host["job"]
    scheduled = r.review.times.scheduling({"jobs": [job]}, task)
    start, end = [
        r.review.times.instant((evidence / ("download-" + k)).read_text().strip())
        for k in ("start", "end")
    ]
    call = read(evidence / "download.json")
    policy = sdk["release"]["authority"]["policy"]
    version = r.trust.policy_fields(policy)
    stem = f"proven-{version}-r{policy['sequence']}-{r.trust.PLATFORM}"
    args = call["argv"]
    require(
        host["source"] == original(sdk)
        and task["job"] == "timing"
        and task["controller"] == host["source"]["revision"]
        and task["runId"] == host["source"]["runId"]
        and scheduled["conclusion"] == "failure"
        and task["timeNs"]
        <= start
        < end
        < r.review.times.instant(job["completed_at"]) + 10**9
        and call["exit"] == 56
        and call["clock"] == "CLOCK_MONOTONIC"
        and call["reader"] == "anonymous HTTPS"
        and call["endNs"] - call["startNs"] == call["elapsedNs"] > 0
        and call["scriptSha256"]
        == digest(q.git("show", task["controller"] + ":release/download.sh"))
        and Path(args[0]).parts[-2:] == ("release", "download.sh")
        and args[1:-1] == [sdk["release"]["tag"], version, str(policy["sequence"])]
        and Path(args[-1]).name == "assets"
        and all(
            sha(evidence / ("download." + k)) == call[k + "Sha256"]
            for k in ("stdout", "stderr")
        )
        and (evidence / "download.stderr").read_bytes()
        == b"curl: (56) Recv failure: Connection reset by peer\n",
        "cannot attribute failure to the original public transfer",
    )
    rows = (evidence / "download.stdout").read_text().splitlines()
    sizes = {item["name"]: item["size"] for item in published["assets"]}
    names = [
        stem + "." + k
        for k in ("manifest.json", "sigstore.json", "sbom.json", "tar.zst.part01")
    ]
    measured = []
    for expected, line in zip(names, rows, strict=True):
        name, status, count, elapsed = line.split()
        require(
            name == expected and status == "200" and float(elapsed) > 0,
            "wrong failed download",
        )
        measured.append(int(count))
    require(
        measured[:-1] == [sizes[k] for k in names[:-1]]
        and 0 < measured[-1] < sizes[names[-1]],
        "expected the precise incomplete first archive part",
    )
    return {
        "job": scheduled,
        "inventorySha256": inventory,
        "host": checksum(host["runnerBootSha256"]),
        "exit": call["exit"],
        "elapsedNs": call["elapsedNs"],
        "received": measured[-1],
        "expected": sizes[names[-1]],
        "downloadSha256": sha(evidence / "download.json"),
    }


def original_archive(folder, sdk, published):
    source = sdk["identity"]
    base = f"actions/runs/{source['run']}"
    jobs = r.api(f"{base}/attempts/{source['attempt']}/jobs?per_page=100")
    artifacts = r.api(base + "/artifacts?per_page=100")
    job, record = failed_job(sdk, jobs, artifacts)
    r.records({"archive": record}, folder)
    capture = folder / "capture"
    r.collect.unpack(folder / "archive/timing.tar.zst", capture)
    return {"failure": failure(capture, sdk, job, published), "artifact": record}


def check(ticket):
    require(
        ticket.keys() == {"format", "source", "sdk", "published", "failure", "artifact"}
        and ticket["format"] == FORMAT,
        "unsupported supplemental assignment",
    )
    sdk = r.signed_descriptor(ticket)
    source = q.object_id(ticket["source"])
    revision = q.object_id(sdk["identity"]["revision"])
    require(
        not q.git("diff", "--name-only", revision, source, "--", *ORIGINAL)
        and ticket["published"]["id"] == sdk["release"]["publication"]["id"]
        and ticket["artifact"]["name"]
        == f"observation-timing-{sdk['identity']['attempt']}"
        and ticket["failure"]["exit"] == 56
        and ticket["failure"]["job"]["name"] == "timing"
        and ticket["failure"]["job"]["conclusion"] == "failure",
        "different measurement dependencies, candidate or failure",
    )
    return sdk


def verified(control):
    raw = q.git("show", q.object_id(control) + ":" + POLICY)
    ticket = q.parse(raw)
    check(ticket)
    source = ticket["source"]
    require(
        q.public(ticket) == raw
        and source in q.git("show", "-s", "--format=%P", control).decode().split()
        and q.inventory(control)[POLICY][0] == "100644"
        and q.git("diff", "--name-status", source, control)
        == ("A\t" + POLICY + "\n").encode(),
        "changed measurement ticket or controller",
    )
    return ticket


def prepare(args):
    sdk = r.signed_descriptor({"sdk": read(args.sdk, args.sdk_sha256)})
    require(sha(args.sdk) == q.identity(sdk), "noncanonical descriptor")
    authority = r.authority(args.trust)
    src = sdk["identity"]
    source = q.object_id(args.source)
    require(
        POLICY not in q.inventory(source)
        and not args.out.exists()
        and not args.out.is_symlink()
        and q.git("rev-parse", "HEAD").decode().strip() == source
        and not q.git("status", "--porcelain", "--", FLOW, SCRIPT, *ORIGINAL),
        "review and submit from the exact source",
    )
    direct(args.out.parent, True)
    with tempfile.TemporaryDirectory() as tmp:
        folder = Path(tmp)
        restored, _, _ = r.acquire(
            folder / "signed", authority, src["run"], src["attempt"], sdk["release"]
        )
        require(q.canonical(restored) == q.canonical(sdk), "candidate changed")
        published = read(folder / "signed/identity.json")["published"]
        ticket = {
            "format": FORMAT,
            "source": source,
            "sdk": sdk,
            "published": published,
            **original_archive(folder, sdk, published),
        }
    check(ticket)
    record = q.public(ticket)
    control = q.overlay(
        source, POLICY, record, "ci: capture supplemental signed SDK timing", source
    )
    require(verified(control) == ticket, "different submission")
    q.write_once(
        args.out,
        q.canonical(
            {"control": control, "assignment": ticket, "sha256": digest(record)}
        ),
    )
    print(control, "ticket", sha(args.out), "assignment", digest(record))


def authorize(mode):
    job = hosted()
    control = job["controller"]
    require(
        os.environ["GITHUB_REPOSITORY"] == r.trust.NAME
        and os.environ["GITHUB_REPOSITORY_ID"] == "1503483368"
        and os.environ["GITHUB_REPOSITORY_OWNER_ID"] == "2321124"
        and os.environ["GITHUB_REF"] == REF
        and os.environ["GITHUB_WORKFLOW_REF"] == f"{r.trust.NAME}/{FLOW}@{REF}"
        and os.environ["GITHUB_WORKFLOW_SHA"] == control
        and os.environ["GITHUB_EVENT_NAME"] == "push"
        and os.environ["GITHUB_ACTOR"]
        == os.environ["GITHUB_TRIGGERING_ACTOR"]
        == "hculap"
        and os.environ["GITHUB_RUN_ATTEMPT"] == "1"
        and job["job"] == "timing"
        and bool(os.environ.get("GH_TOKEN")) == (mode == "fetch")
        and not os.getenv("ACTIONS_ID_TOKEN_REQUEST_TOKEN")
        and not os.getenv("GITHUB_TOKEN")
        and q.git("rev-parse", "HEAD").decode().strip() == control
        and not q.git("status", "--porcelain"),
        "supplement requires a dedicated read-only worker",
    )
    return verified(control), job


def capture(mode):
    ticket, job = authorize(mode)
    sdk = ticket["sdk"]
    candidate = sdk["identity"]
    source = candidate["revision"]
    approval = sdk["release"]["authority"]
    work = Path(os.environ["RUNNER_TEMP"]) / "proven-supplement"
    tag = work / "signer"
    signed = work / "signed"
    if mode == "fetch":
        fresh(work)
        record, _, _ = r.acquire(
            signed, approval, candidate["run"], candidate["attempt"], sdk["release"]
        )
        require(q.canonical(record) == q.canonical(sdk), "wrong candidate")
        failed = original_archive(work, sdk, ticket["published"])
        require(
            all(ticket[k] == v for k, v in failed.items()), "changed transfer failure"
        )
        q.inventory(source)
        q.git("worktree", "add", "--quiet", "--detach", str(tag), source)
        write(work / "ticket.json", ticket)
        return 0
    require(
        ticket == read(work / "ticket.json")
        and q.git("rev-parse", "HEAD", repo=tag).decode().strip() == source
        and not q.git("status", "--porcelain", repo=tag),
        "not the signed checkout",
    )
    meta = read(signed / "identity.json")
    record, comparison, verified_package = r.authenticated(
        approval, candidate["run"], candidate["attempt"], meta, signed
    )
    require(
        q.canonical(record) == q.canonical(sdk)
        and meta["published"] == ticket["published"],
        "changed release materials",
    )
    if not r.observe.OUT.exists():
        fresh(r.observe.OUT)
    out = fresh(r.observe.ROOT)
    write(
        out / "host.json",
        {
            "job": job,
            "source": original(sdk),
            "ticketSha256": q.identity(ticket),
            "runnerBootSha256": digest(
                Path("/proc/sys/kernel/random/boot_id").read_bytes()
            ),
        },
    )
    assets = r.observe.download(approval["policy"], "assets")
    r.observe.public_files(assets, comparison, verified_package)
    lane = read(signed / "review/build.lane.json")
    write(out / "lane.json", lane)
    command = [
        "/usr/bin/python3",
        "-IB",
        tag / "toolchain/install-checks/measure.py",
        "--out",
        r.observe.EVIDENCE,
        "--work",
        r.observe.WORK,
        "--session",
        job["runId"] + "-timing",
        "--policy",
        signed / "anchor/policy.json",
        "--roots",
        signed / "anchor/trusted_root.jsonl",
        "--assets",
        assets,
        "--receipt",
        signed / "review/build.json",
        "--receipt-sha256",
        lane["buildReceiptSha256"],
        "--fixture",
        tag / "toolchain/cli/hello-control.json",
        "--fixture-sha256",
        sdk["fixtureSha256"],
    ]
    return subprocess.run(
        command, cwd=tag, stdin=subprocess.DEVNULL, check=False
    ).returncode


def main():
    os.umask(0o077)
    cli = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    sub = cli.add_subparsers(dest="action", required=True)
    action = sub.add_parser("prepare", allow_abbrev=False)
    action.add_argument("--source", required=True)
    action.add_argument("--sdk", type=Path, required=True)
    action.add_argument("--sdk-sha256", type=checksum, required=True)
    action.add_argument("--trust", type=Path, required=True)
    action.add_argument("--out", type=Path, required=True)
    sub.add_parser("fetch")
    sub.add_parser("measure")
    args = cli.parse_args()
    if args.action == "prepare":
        prepare(args)
        return 0
    return capture(args.action)


if __name__ == "__main__":
    sys.exit(main())
