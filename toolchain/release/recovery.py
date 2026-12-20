"""Verify the independently scheduled timing job without rewriting the signed run.

The only eligible interruption is the original pre-install connection reset
checked by supplement.failure. All signed inputs and every original archive
are still required. The additional job and its clock use their own API rows.
"""

import hashlib
import subprocess
import sys
import zipfile
from pathlib import Path
from types import SimpleNamespace

HERE = Path(__file__).absolute().parent
sys.path.insert(0, str(HERE))
import qualification as q
import supplement as s
import times
from common import digest, direct, local, read, require, sha, token

r = q.release
KEY = "timing-supplement"
EXTRA = "first/supplement"
FORMAT = "proven.release.replay.supplement.v1"
SCRIPT = "toolchain/release/recovery.py"


def live(number):
    require(r.trust.number(number), "expected independent timing run ID")
    root = f"actions/runs/{number}"
    return {
        "run": r.api(root),
        "jobs": r.api(root + "/attempts/1/jobs?per_page=100"),
        "artifacts": r.api(root + "/artifacts?per_page=100"),
    }


def completed(records, control, interrupted):
    """Require one reviewed checkout, fresh attempt, complete measurement and sole artifact."""
    run, jobs, artifacts = (records[k] for k in ("run", "jobs", "artifacts"))
    number = run["id"]
    require(
        r.trust.number(number)
        and run["status"] == "completed"
        and run["conclusion"] == "success"
        and run["run_attempt"] == 1
        and run["event"] == "push"
        and run["head_sha"] == q.object_id(control)
        and run["actor"]["login"] == run["triggering_actor"]["login"] == "hculap"
        and run["path"] == s.FLOW
        and run["repository"]["id"] == run["head_repository"]["id"] == 1503483368
        and run["repository"]["full_name"]
        == run["head_repository"]["full_name"]
        == r.trust.NAME
        and run["repository"]["owner"]["id"] == 2321124
        and "refs/heads/" + run["head_branch"] == s.REF
        and times.instant(run["created_at"])
        >= times.instant(interrupted["completed_at"])
        and jobs["total_count"] == len(jobs["jobs"]) == 1
        and artifacts["total_count"] == len(artifacts["artifacts"]) == 1,
        "incomplete, unrelated or preexisting supplemental measurement",
    )
    job = jobs["jobs"][0]
    require(
        job["name"] == "timing"
        and job["head_sha"] == control
        and job["run_attempt"] == 1
        and job["run_id"] == number
        and r.trust.number(job["id"])
        and job["id"] != interrupted["id"]
        and job["status"] == "completed"
        and job["conclusion"] == "success"
        and job["steps"]
        and all(row["conclusion"] == "success" for row in job["steps"])
        and [row["name"] for row in job["steps"]].count(
            "Download anonymously and measure the signed SDK on an empty worker"
        )
        == 1,
        "independent timing job missing or incomplete",
    )
    return s.artifact(artifacts["artifacts"][0], KEY + "-1", number, control)


def authorize(ticket):
    """The independently reviewed timing ticket predates this inventory and fixes its exact subject."""
    link = ticket["timing"]
    require(set(link) == {"control", "github"}, "unknown supplemental timing input")
    control = q.object_id(link["control"])
    origin = q.object_id(ticket["sdk"]["identity"]["revision"])
    pending = s.verified(control)
    tasks = ticket["github"]
    failed, original = s.failed_job(ticket["sdk"], tasks["jobs"], tasks["artifacts"])
    require(
        pending["sdk"] == ticket["sdk"]
        and pending["published"] == ticket["published"]
        and pending["artifact"] == original
        and pending["failure"]["job"]["id"] == failed["id"]
        and failed["run_id"] != link["github"]["run"]["id"]
        and not q.git(
            "diff", "--name-only", control, ticket["source"], "--", s.FLOW, s.SCRIPT
        )
        and not q.git(
            "diff",
            "--name-only",
            origin,
            ticket["source"],
            "--",
            *s.ORIGINAL,
            "release/*.py",
            "release/*.sh",
            "toolchain/cli/inputs",
            "toolchain/release/updates.py",
            "toolchain/release/products.py",
            "toolchain/release/trust.py",
            "toolchain/trials/release_import.py",
        ),
        "changed measurement, failed transfer, approved package or operator dependencies",
    )
    ref = completed(link["github"], control, failed)
    require(
        all(i["id"] != ref["id"] for i in tasks["artifacts"]["artifacts"]),
        "shared timing artifact",
    )
    return ref


def unchanged(ticket, actual):
    pinned = ticket["timing"]["github"]
    fresh = {**ticket, "timing": {**ticket["timing"], "github": actual}}
    require(
        authorize(fresh) == authorize(ticket)
        and actual["jobs"] == pinned["jobs"]
        and all(
            actual["run"][k] == pinned["run"][k]
            for k in ("id", "created_at", "updated_at", "run_started_at", "workflow_id")
        ),
        "supplemental job changed after admission",
    )


def unpack(root, ticket):
    """Keep the original failed transfer in first/timing and the new capture in first/supplement."""
    ref = authorize(ticket)
    path = root.parent / "input" / (str(ref["id"]) + ".zip")
    require(
        "sha256:" + sha(path) == ref["digest"]
        and path.stat().st_size == ref["size_in_bytes"],
        "different supplemental archive",
    )
    raw = root / "records" / KEY
    r.collect.files(raw, path, "timing.tar.zst")
    r.collect.unpack(raw / "timing.tar.zst", root / EXTRA)


def verify_archive(path, ref, inner, inventory):
    require(
        "sha256:" + sha(path) == ref["digest"]
        and path.stat().st_size == ref["size_in_bytes"],
        "supplemental ZIP changed during offline review",
    )
    with zipfile.ZipFile(path) as source:
        require(source.namelist() == ["timing.tar.zst"], "unexpected timing archive")
        with source.open("timing.tar.zst") as stream:
            require(
                hashlib.file_digest(stream, "sha256").hexdigest() == sha(inner),
                "changed compressed timing records",
            )
    observed = subprocess.check_output(
        ["tar", "--zstd", "-xOf", direct(inner), "checksums.txt"]
    )
    require(digest(observed) == inventory, "changed timing inventory")


def admitted(root, control, approval=None):
    """Re-establish authority in the offline verifier for each of the two decisions."""
    require(
        q.git("rev-parse", "HEAD").decode().strip() == q.object_id(control)
        and not q.git("status", "--porcelain"),
        "expected the authenticated clean replay controller",
    )
    ticket = q.verified(control)
    if approval is not None:
        require(
            ticket["phase"] == "qualification"
            and ticket["reviewSha256"] == approval
            and all(
                direct(local(root, key)).read_bytes() == text.encode()
                for key, text in ticket["reviews"].items()
            ),
            "supplemental assessment does not match the reviewed submission",
        )
    timing = ticket["timing"]
    ref = authorize(ticket)
    submission = s.verified(timing["control"])
    role = read(root.parent / "controller.json")
    signer = direct(root.parent / "signer", True)
    require(
        role["ticketSha256"] == q.identity(ticket)
        and role["job"]["controller"] == control
        and role["phase"] == ticket["phase"]
        and q.git("rev-parse", "HEAD", repo=signer).decode().strip()
        == ticket["sdk"]["identity"]["revision"]
        and not q.git("status", "--porcelain", repo=signer)
        and all(
            read(root / (key + ".json")) == value
            for key, value in ticket["github"].items()
        ),
        "different control, release input or signer checkout",
    )
    for when in ("start", "finish"):
        unchanged(ticket, read(root.parent / ("live-" + when + ".json"))["timing"])
    failed, _ = s.failed_job(
        ticket["sdk"], ticket["github"]["jobs"], ticket["github"]["artifacts"]
    )
    interruption = s.failure(
        root / "first/timing", ticket["sdk"], failed, ticket["published"]
    )
    require(interruption == submission["failure"], "different original failure")
    data = root / EXTRA
    inner = root / "records" / KEY / "timing.tar.zst"
    path = root.parent / "input" / (str(ref["id"]) + ".zip")
    inventory = r.review.originals(data)
    verify_archive(path, ref, inner, inventory)
    job = timing["github"]["jobs"]["jobs"][0]
    identity = {
        "controller": timing["control"],
        "runId": f"gh-{job['run_id']}-1",
        "jobId": job["id"],
        "ticketSha256": q.identity(submission),
        "githubSha256": q.identity(timing["github"]),
        "jobsSha256": q.identity(timing["github"]["jobs"]),
        "artifact": ref,
        "archiveSha256": sha(inner),
        "inventorySha256": inventory,
        "resultSha256": sha(data / "evidence/result.json"),
    }
    return SimpleNamespace(
        signer=signer,
        interruption=interruption,
        identity=identity,
        jobs=timing["github"]["jobs"],
    )


def check_commands(raw, signer):
    """The absence of any measurement input is an error, even if a reported subset matched."""
    expected = {
        file.relative_to(signer).as_posix()
        for folder in ("toolchain/install-checks", "release", "tests/sdk")
        for file in (signer / folder).rglob("*")
        if file.is_file() and file.suffix in {".py", ".sh", ".c"}
    }
    expected.update(
        {
            "toolchain/actions.py",
            "toolchain/edges.json",
            "toolchain/stdlib.json",
            "toolchain/library.lock.json",
            "toolchain/compiler.lock.json",
            "toolchain/cycle/acceptance.lock.json",
        }
    )
    controller = read(raw / "controller.json")
    argv = controller["argv"]
    require(
        controller["sources"] == {p: sha(signer / p) for p in expected}
        and len(argv) == 21
        and Path(argv[0]).parts[-3:] == ("toolchain", "install-checks", "measure.py")
        and argv[1::2]
        == [
            "--out",
            "--work",
            "--session",
            "--policy",
            "--roots",
            "--assets",
            "--receipt",
            "--receipt-sha256",
            "--fixture",
            "--fixture-sha256",
        ]
        and argv[6] == controller["session"]
        and argv[16] == sha(raw / "build.json")
        and argv[20] == sha(signer / "toolchain/cli/hello-control.json"),
        "different timing command, optional operator override or changed input closure",
    )


def summary(root, audit_sha256, link):
    """Retain independent queue clocks and receipt links for the two genuine hosted jobs."""
    base = root / "first"
    result = read(base / "audit-result.json", audit_sha256)
    require(
        result["status"] == "CROSS_CHECKED", "missing independently replayed exercise"
    )
    ref = result["controllerResults"]["exercise"]
    out = local(base, ref["file"]).parent
    measured = root / EXTRA / "evidence"
    cold = read(out / "result.json", ref["sha256"])
    trial = read(measured / "result.json", link.identity["resultSha256"])
    jobs = read(root / "jobs.json")
    expected = read(root / "review/build.json", result["buildReceiptSha256"])[
        "identity"
    ]
    require(
        out != measured
        and cold["signedInstall"] is trial["signedInstall"] is True
        and cold["session"] == token(expected["runId"] + "-installed")
        and cold["job"]["job"] == "installed"
        and cold["job"]["controller"] == expected["revision"]
        and cold["job"]["runId"] == expected["runId"]
        and trial["job"]["job"] == "timing"
        and trial["job"]["runId"] == link.identity["runId"] != expected["runId"]
        and trial["job"]["controller"]
        == link.identity["controller"]
        != expected["revision"]
        and trial["session"] == token(link.identity["runId"] + "-timing")
        and trial["archive"] == cold["archive"] == result["archiveSha256"]
        and trial["sourceRevision"] == cold["sourceRevision"] == expected["revision"]
        and trial["buildReceiptSha256"]
        == cold["buildReceiptSha256"]
        == result["buildReceiptSha256"]
        and trial["package"] == cold["package"]
        and all(
            sha(measured / f) == sha(out / f)
            for f in (
                "manifest.json",
                "sbom.json",
                "sdk.lock.json",
                "build.json",
                "lane.json",
            )
        ),
        "mixed original exercise or supplemental timing inputs",
    )
    release = read(out / "manifest.json")
    exercise = times.cold(base, out, cold)
    exercise.update(times.clocks(base, out, jobs, cold["job"], True))
    sample = times.repaired(
        base,
        measured,
        trial,
        release,
        result["build"],
        read(out / "fixture.json", result["fixtureSha256"]),
    )
    sample.update(times.clocks(base, measured, link.jobs, trial["job"], True))
    require(sample["job"]["id"] == link.identity["jobId"], "other timing job")
    return {
        "format": "proven.timing.supplement.v1",
        "scope": "observed release with separately authenticated timing job",
        "package": trial["package"],
        "archiveSha256": trial["archive"],
        "cliSha256": release["cliSha256"],
        "sdkLockSha256": release["sdkLockSha256"],
        "revision": trial["sourceRevision"],
        "compilerSha256": release["origin"]["compilerSha256"],
        "jobsSha256": sha(root / "jobs.json"),
        "auditSha256": audit_sha256,
        "timingResultSha256": link.identity["resultSha256"],
        "interruptedTransfer": link.interruption,
        "supplement": link.identity,
        "bootstrap": {
            "run": release["origin"]["bootstrapRun"],
            "includedInInstallation": False,
            "lockSha256": release["origin"]["bootstrapLockSha256"],
        },
        "exercise": exercise,
        "diagnostics": sample,
        "interpretation": [
            "The original transfer failed before installation. Its status and duration remain separate.",
            "The first cold dev includes verification, publication and the first correct HTTP response.",
            "Exercise and diagnostics use separate empty user caches and the authenticated standard library.",
            "Later calls in each guest are warm. Credited verdicts require fresh compiler execution.",
            "Guest durations use CLOCK_MONOTONIC. Transfer boundaries use UTC. Hosted queue times can include dependencies.",
            "The diagnostic clock starts at the CLI launch or the MCP write on an initialized connection.",
            "Repair excludes the diagnostic comparisons. Retained command statuses include expected refusals.",
            "Peak memory uses wait4 or GNU time in KiB. Sampled process groups can miss peaks or double count shared pages.",
        ],
    }
