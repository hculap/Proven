"""Anonymous downloads and isolated observations on a clean worker. No signing or write token."""

import os
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).absolute().parent
sys.path[:0] = [str(HERE), str(HERE.parent / "install-checks")]
import products
import trust
from common import (
    REPO,
    checksum,
    digest,
    fresh,
    hosted,
    read,
    require,
    sha,
    token,
    tree,
    write,
)

CHECKS = HERE.parent / "install-checks"
OUT = REPO / "out"
ROOT = OUT / "rehearsal"
EVIDENCE = ROOT / "evidence"
WORK = ROOT / "work"
ANCHOR = OUT / "anchor"
REVIEW = OUT / "review"
PUBLIC = OUT / "verified-release"


def download(policy, role):
    tag = policy["sourceRef"].removeprefix(trust.REF)
    version = trust.policy_fields(policy)
    target = ROOT / role
    argv = [str(REPO / "release/download.sh"), tag, version, str(policy["sequence"]), str(target)]
    command = {
        "argv": argv,
        "scriptSha256": sha(Path(argv[0])),
        "reader": "anonymous HTTPS",
        "clock": "CLOCK_MONOTONIC",
    }
    prefix = ROOT / ("download" if role == "assets" else "previous")
    stamp = lambda label: Path(str(prefix) + "-" + label).write_text(
        subprocess.check_output(["date", "--utc", "-Ins"], text=True)
    )
    with prefix.with_suffix(".stdout").open("xb") as out, prefix.with_suffix(".stderr").open("xb") as err:
        stamp("start")
        start = time.monotonic_ns()
        child = subprocess.run(
            argv,
            env={"PATH": "/usr/local/bin:/usr/bin:/bin"},
            stdin=subprocess.DEVNULL,
            stdout=out,
            stderr=err,
            check=False,
        )
        end = time.monotonic_ns()
        stamp("end")
    command.update(
        startNs=start,
        endNs=end,
        elapsedNs=end - start,
        exit=child.returncode,
        stdoutSha256=sha(prefix.with_suffix(".stdout")),
        stderrSha256=sha(prefix.with_suffix(".stderr")),
    )
    write(prefix.with_suffix(".json"), command)
    child.check_returncode()
    return target


def verified(context, anchor):
    comparison = checksum(os.environ["COMPARISON"])
    info = products.reviewed(REVIEW, comparison, context, anchor)
    result = read(PUBLIC / "verified.json", os.environ["VERIFIED"])
    require(
        result["format"] == "proven.release.verified.v1"
        and result["intent"] == "candidate"
        and result["anchorSha256"] == anchor
        and result["comparisonSha256"] == comparison
        and result["source"] == context
        and result["verificationSha256"] == sha(PUBLIC / "verification.json")
        and result["subject"] == info["matched"]["assets"]["manifest"],
        "signature and build references do not agree",
    )
    return info, result


def public_files(assets, info, verified):
    expected = {row["file"]: row["sha256"] for row in info["matched"]["assets"].values()}
    signed = verified["bundle"]
    expected[signed] = checksum(verified["payload"][signed])
    require(tree(assets) == expected, "published bytes differ from the qualified transport")


def drive(job, context):
    session = token(context["runId"] + "-" + job)
    common = ["--out", EVIDENCE, "--work", WORK, "--session", session]
    runner = ["/usr/bin/python3", "-IB", CHECKS / "run.py"]
    if job in ("standalone", "replay"):
        partner = "installed" if job == "standalone" else "second"
        return [
            *runner,
            "standalone",
            *common,
            "--application",
            OUT / "capture/application",
            "--sha256",
            checksum(os.environ["APPLICATION"]),
            "--source-session",
            context["runId"] + "-" + partner,
        ]
    anchor = checksum(os.environ["ANCHOR"])
    policy = trust.verify(ANCHOR, anchor, context=context)
    info, signed = verified(context, anchor)
    assets = download(policy, "assets")
    public_files(assets, info, signed)
    shared = ["--policy", ANCHOR / "policy.json", "--roots", ANCHOR / "trusted_root.jsonl"]
    if job == "update":
        prior = read(ANCHOR / "previous.json")
        old = download(prior, "prior")
        return [
            *runner,
            "update",
            *common,
            *shared,
            "--downloads",
            assets,
            "--other-roots",
            ANCHOR / "other.jsonl",
            "--old-policy",
            ANCHOR / "previous.json",
            "--old-downloads",
            old,
        ]
    lane = {"installed": "build", "second": "repeat", "timing": "build"}[job]
    stamp = read(REVIEW / (lane + ".lane.json"))
    write(ROOT / "lane.json", stamp)
    launch = ["/usr/bin/python3", "-IB", CHECKS / "measure.py"] if job == "timing" else [*runner, "exercise"]
    return [
        *launch,
        *common,
        *shared,
        "--assets",
        assets,
        "--receipt",
        REVIEW / (lane + ".json"),
        "--receipt-sha256",
        stamp["buildReceiptSha256"],
        "--fixture",
        REPO / "toolchain/cli/hello-control.json",
        "--fixture-sha256",
        info["fixtureSha256"],
    ]


def upgrades():
    """Keep both authenticated generations' public installer records for replay."""
    data = read(EVIDENCE / "signed-update/observations.json")
    evidence = fresh(EVIDENCE / "signatures")
    for role, name, policy in (("initial", "prior", "previous.json"), ("updated", "assets", "policy.json")):
        active = read(ANCHOR / policy)
        version = trust.policy_fields(active)
        stem = f"proven-{version}-r{active['sequence']}-{trust.PLATFORM}"
        old = WORK / "prefix/releases" / stem
        out = fresh(evidence / role)
        manifest = read(old / "manifest.json")
        products.same_release(active, manifest)
        require(
            data[role]["active"] == "releases/" + stem + "/sdk"
            and data[role]["lockSha256"] == manifest["sdkLockSha256"]
            and data[role]["cliSha256"] == manifest["cliSha256"]
            and (old / "policy.sha256").read_text().strip() == sha(ANCHOR / policy),
            "wrong authenticated installation",
        )
        for key in ("manifest.json", "sbom.json", "sigstore.json", "verification.json", "policy.sha256"):
            pin = (
                sha(ROOT / name / (stem + "." + key))
                if key in ("manifest.json", "sbom.json", "sigstore.json")
                else sha(old / key)
            )
            products.copy(old / key, out / key, pin)
        archive = manifest["archive"]
        require(
            archive["file"] == stem + ".tar.zst"
            and sha(ROOT / name / (stem + ".tar.zst")) == archive["sha256"],
            "downloaded archive changed",
        )


def export(job, code):
    if job == "update" and code == 0:
        upgrades()
        return
    if job not in ("installed", "second"):
        return
    record = read(EVIDENCE / "result.json")
    if record["status"] == "FAILED":
        return
    require(
        code == record["exit"] == (6 if record["needsReview"] else 0)
        and record["status"] == ("NEEDS_PURPOSE_REVIEW" if record["needsReview"] else "OBSERVED")
        and record["signedInstall"] is True,
        "inconsistent capture status",
    )
    app = EVIDENCE / "exercise/result/capture/application"
    digest = sha(app)
    require(
        digest == record["exported"] == read(EVIDENCE / "export.json")["sha256"],
        "unrelated standalone application",
    )
    products.job_output("application", digest)
    subprocess.run(
        [
            "/usr/bin/python3",
            "-IB",
            CHECKS / "purpose.py",
            "--exercise",
            EVIDENCE,
            "--receipt-sha256",
            record["buildReceiptSha256"],
            "--observation-sha256",
            sha(EVIDENCE / "exercise/observation.json"),
            "--bazel",
            (WORK / "prefix/current/bin/bazel").resolve(strict=True),
            "--out",
            ROOT / "purpose",
        ],
        check=True,
    )


def main():
    job = os.environ["GITHUB_JOB"]
    require(
        job in {"installed", "second", "standalone", "replay", "timing", "update"}
        and all(
            not os.environ.get(k) for k in ("GH_TOKEN", "GITHUB_TOKEN", "ACTIONS_ID_TOKEN_REQUEST_TOKEN")
        ),
        "invalid observation authority",
    )
    context = trust.identity()
    fresh(ROOT)
    write(
        ROOT / "host.json",
        {
            "job": hosted(),
            "source": context,
            "runnerBootSha256": digest(Path("/proc/sys/kernel/random/boot_id").read_bytes()),
        },
    )
    argv = drive(job, context)
    code = subprocess.run(argv, cwd=REPO, check=False).returncode
    export(job, code)
    if code == 6:
        print("Incomplete observation. Inspect the retained error and any unresolved process purposes.")
    return code


if __name__ == "__main__":
    sys.exit(main())
