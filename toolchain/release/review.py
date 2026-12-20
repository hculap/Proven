"""Reconcile immutable signed-candidate records in an independently authenticated offline workspace."""

import argparse
import os
import subprocess
import sys
import traceback
from pathlib import Path
from types import SimpleNamespace

HERE = Path(__file__).absolute().parent
sys.path[:0] = [str(HERE), str(HERE.parent / "install-checks")]
import audit
import products
import reproduce
import times
import trust
import updates
from common import (
    REPO,
    checksum,
    digest,
    direct,
    local,
    parse,
    read,
    require,
    sha,
    token,
    tree,
    write,
)

LANES = (("first", "build", "installed", "standalone"), ("second", "repeat", "second", "replay"))


def originals(folder):
    """Match every transported file. Keep the original inventory independent of later replay outputs."""
    listed = {}
    check = direct(folder / "checksums.txt")
    for line in check.read_text().splitlines():
        # GNU sha256sum uses escaping only for LF, CR and backslash. No such input is admissible here.
        pin, separator, path = line.partition("  evidence/")
        require(separator and path not in listed, "duplicate, missing or escaped member")
        listed[path] = checksum(pin)
    actual = tree(folder / "evidence")
    require(actual == listed, "modified or incomplete capture " + str(folder))
    return sha(check)


def published(path, verified):
    draft, public = (read(path / (stage + ".json")) for stage in ("draft", "published"))
    items = {}
    for mode, record in ((True, draft), (False, public)):
        require(
            record["tag_name"] == verified["tag"]
            and record["draft"] is mode
            and record["prerelease"] is True
            and trust.number(record["id"])
            and record["id"] == public["id"],
            "wrong candidate release or promotion",
        )
        assets = reproduce.rows(record["assets"], "name")
        require(set(assets) == set(verified["payload"]) and len(assets) == 5, "unexpected public files")
        for key, row in assets.items():
            require(
                row["state"] == "uploaded"
                and trust.number(row["id"])
                and row["digest"] == "sha256:" + verified["payload"][key]
                and 0 < row["size"] < 2**31,
                "wrong published data",
            )
        if mode:
            items = assets
        else:
            require(
                items == assets
                and record["published_at"]
                and record["html_url"]
                == "https://github.com/" + trust.NAME + "/releases/tag/" + verified["tag"],
                "published assets differ from the inspected draft",
            )
    return {
        "id": public["id"],
        "url": public["html_url"],
        "publishedAt": public["published_at"],
        "files": tree(path),
    }


def signature(data, ref, policy):
    """Cross-check a recorded verifier result. The offline installer performs signature verification."""
    require(isinstance(data, list) and len(data) == 1, "missing unique signature result")
    value = data[0]["verificationResult"]
    proof = value["statement"]
    cert = value["signature"]["certificate"]
    expected = f"https://github.com/{trust.NAME}/{trust.WORKFLOW}@{policy['sourceRef']}"
    require(
        value["verifiedTimestamps"]
        and cert["sourceRepositoryIdentifier"] == "1503483368"
        and cert["sourceRepositoryOwnerIdentifier"] == "2321124"
        and cert["buildSignerURI"] == expected
        and proof["predicateType"] == "https://slsa.dev/provenance/v1"
        and proof["subject"] == [{"name": ref["file"], "digest": {"sha256": checksum(ref["sha256"])}}],
        "unexpected signature result",
    )


def download(folder, public, stem, prior=False):
    key = "previous" if prior else "download"
    row = read(folder / (key + ".json"))
    script = REPO / "release/download.sh"
    approved = public["compatibility"]["proven"]
    call = row["argv"]
    require(
        row["exit"] == 0
        and row["endNs"] - row["startNs"] == row["elapsedNs"] > 0
        and row["reader"] == "anonymous HTTPS"
        and row["clock"] == "CLOCK_MONOTONIC"
        and row["scriptSha256"] == sha(script)
        and Path(call[0]).parts[-2:] == ("release", "download.sh")
        and call[1:-1] == [public["sourceRef"].removeprefix(trust.REF), approved, str(public["sequence"])]
        and Path(call[-1]).name == ("prior" if prior else "assets")
        and sha(folder / (key + ".stdout")) == row["stdoutSha256"]
        and sha(folder / (key + ".stderr")) == row["stderrSha256"],
        "wrong public transfer",
    )
    lines = (folder / (key + ".stdout")).read_text().splitlines()
    sizes = {}
    for line in lines:
        name, status, size, duration = line.split()
        require(
            status == "200" and 0 < int(size) < 2**31 and float(duration) > 0 and name not in sizes,
            "failed download",
        )
        sizes[name] = int(size)
    require(
        set(sizes)
        == {
            stem + "." + s
            for s in ("manifest.json", "sigstore.json", "sbom.json", "tar.zst.part01", "tar.zst.part02")
        },
        "missing download or unexpected name",
    )
    return sizes


def check_release(root, *, signer=REPO):
    anchor, review, verified = (root / key for key in ("anchor", "review", "verified-release"))
    info = read(anchor / "anchor.json")
    anchor_hash = sha(anchor / "anchor.json")
    context = {k: info[k] for k in ("runId", "revision", "ref", "workflowSha256")}
    require(
        context["workflowSha256"] == sha(signer / trust.WORKFLOW)
        and subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=signer, text=True).strip()
        == context["revision"]
        and not subprocess.check_output(["git", "status", "--porcelain"], cwd=signer),
        "replay requires a clean checkout at the signer revision",
    )
    profile = trust.verify(anchor, anchor_hash, context=context)
    plan = direct(root / "plan.json").read_bytes()
    roots = direct(anchor / "trusted_root.jsonl").read_bytes()
    require(
        digest(plan) == info["planSha256"]
        and trust.other_authority(roots) == (anchor / "other.jsonl").read_bytes(),
        "different approved plan or authority control",
    )
    approved = parse(plan)
    current, old = trust.pair(approved, context["revision"], context["ref"], digest(roots))
    require(
        current == profile
        and (old is not None) == (anchor / "previous.json").exists()
        and (not old or old == read(anchor / "previous.json"))
        and info["reviewSha256"] == approved["reviewSha256"] == sha(root / "review-source.txt")
        and info["reviewer"] == approved["reviewer"],
        "independent release approval mismatch",
    )
    subject = read(verified / "verified.json")
    compare = products.reviewed(review, subject["comparisonSha256"], context, anchor_hash)
    item = compare["matched"]["assets"]["manifest"]
    manifest = read(local(review, item["file"]), item["sha256"])
    products.same_release(current, manifest)
    require(
        subject["format"] == "proven.release.verified.v1"
        and subject["intent"] == "candidate"
        and subject["source"] == context
        and subject["anchorSha256"] == anchor_hash
        and subject["tag"] == current["sourceRef"].removeprefix(trust.REF)
        and subject["subject"] == item
        and subject["bundle"] == manifest["package"] + ".sigstore.json"
        and subject["payload"]
        == {
            **compare["matched"]["payload"],
            subject["bundle"]: checksum(subject["payload"][subject["bundle"]]),
        },
        "changed candidate or verification subject",
    )
    signature(read(verified / "verification.json", subject["verificationSha256"]), item, profile)
    return SimpleNamespace(
        source=context,
        profile=profile,
        old=old,
        manifest=manifest,
        comparison=compare,
        subject=subject,
        anchor=anchor_hash,
        receipt=sha(verified / "verified.json"),
        publication=published(root / "publication", subject),
    )


def families(upgrade):
    for folder, lane, installed, solo in LANES:
        yield lane, lane
        yield installed, folder + "/installed"
        yield solo, folder + "/standalone"
    yield "timing", "first/timing"
    if upgrade:
        yield "update", "update"


def capture_set(root, data, link=None):
    jobs = read(root / "jobs.json")
    number, attempt = map(int, data.source["runId"].split("-")[1:])
    require(
        len(jobs["jobs"]) == jobs["total_count"]
        and all(
            row["run_id"] == number
            and row["run_attempt"] == attempt
            and row["head_sha"] == data.source["revision"]
            and row["status"] == "completed"
            for row in jobs["jobs"]
        ),
        "require one complete job list for this tag and attempt",
    )
    indexed = reproduce.rows(jobs["jobs"], "name")
    required = {"authorize", "build", "repeat", "compare", "sign", "authenticate", "publish"}
    require(
        required <= indexed.keys() and all(indexed[j]["conclusion"] == "success" for j in required),
        "missing signing, build or publication job",
    )
    if not data.old:
        require(indexed["update"]["conclusion"] == "skipped", "unexpected upgrade")
    collected = {}
    seen = set()
    for name, path in families(data.old is not None):
        role = name
        workload, controller, session = jobs, data.source["revision"], data.source["runId"]
        if name == "timing" and link is not None:
            import recovery

            failure = link.interruption
            require(
                indexed[name]["conclusion"] == "failure"
                and failure["job"]["id"] == indexed[name]["id"]
                and failure["inventorySha256"] == originals(local(root, path))
                and failure["host"] not in seen,
                "reused runner or different pre-install failure",
            )
            seen.add(failure["host"])
            collected[name] = failure
            role, path = "supplementalTiming", recovery.EXTRA
            workload, controller, session = link.jobs, link.identity["controller"], link.identity["runId"]
        at = local(root, path)
        pin = originals(at)
        raw = at / "evidence"
        if name in products.LANES:
            logs = raw / "distribution"
            lane = read(logs / "lane.json", sha(root / "review" / (name + ".lane.json")))
            receipt = read(logs / "result.json", lane["buildReceiptSha256"])
            require(
                sha(root / "review" / (name + ".json")) == lane["buildReceiptSha256"]
                and products.measured(logs, receipt) == lane["native"]
                and receipt["identity"]["sourcesSha256"] == sha(raw / "proven.sha256"),
                "unbound build logs",
            )
            worker = lane
        else:
            worker = read(raw / "host.json")
        job = worker["job"]
        scheduled = times.scheduling(workload, job)
        host = checksum(worker["runnerBootSha256"])
        require(
            job["job"] == name
            and job["controller"] == controller
            and job["runId"] == session
            and worker["source"] == data.source
            and host not in seen,
            "reused runner or foreign session",
        )
        seen.add(host)
        collected[role] = {"inventorySha256": pin, "host": host, "job": scheduled}
        if name in products.LANES:
            continue
        result = read(raw / "result.json")
        result_job = result["job"]
        require(
            result_job["timeNs"] >= job["timeNs"]
            and all(result_job[k] == v for k, v in job.items() if k != "timeNs")
            and result["session"] == token(session + "-" + name),
            "different observed session",
        )
        pending = (
            result["status"] == "NEEDS_PURPOSE_REVIEW" and result.get("needsReview") and result["exit"] == 6
        )
        expected_failure = pending and name in {"installed", "second", "standalone", "replay"}
        require(
            (expected_failure and scheduled["conclusion"] == "failure")
            or (
                scheduled["conclusion"] == "success"
                and result["status"] == "OBSERVED"
                and (result["driver"]["exit"] if name == "timing" else result["exit"]) == 0
            ),
            "capture failed or host job disagrees",
        )
        collected[role].update(resultSha256=sha(raw / "result.json"), session=result["session"])
        if name == "timing" and link is not None:
            require(
                worker["ticketSha256"] == link.identity["ticketSha256"]
                and pin == link.identity["inventorySha256"]
                and collected[role]["resultSha256"] == link.identity["resultSha256"]
                and scheduled["id"] == link.identity["jobId"]
                and scheduled["conclusion"] == "success",
                "unbound supplemental measurement",
            )
            recovery.check_commands(raw, link.signer)
        if name in {"installed", "second", "timing", "update"}:
            sizes = download(raw, data.profile, data.manifest["package"])
            assets = read(root / "publication/published.json")["assets"]
            require(sizes == {x["name"]: x["size"] for x in assets}, "different public transfer sizes")
        if name in {"installed", "second", "timing"}:
            lane = "repeat" if name == "second" else "build"
            subject = read(raw / "lane.json", sha(root / "review" / (lane + ".lane.json")))
            require(
                result["signedInstall"] is True
                and (raw / "installed-policy.sha256").read_text().strip() == sha(root / "anchor/policy.json")
                and sha(raw / "installed-manifest.json") == data.subject["subject"]["sha256"]
                and sha(raw / "installed-sigstore.json") == data.subject["payload"][data.subject["bundle"]]
                and sha(raw / "installed-sbom.json") == data.manifest["sbom"]["sha256"]
                and result["buildReceiptSha256"] == subject["buildReceiptSha256"],
                "foreign installation",
            )
            signature(read(raw / "installed-verification.json"), data.subject["subject"], data.profile)
        if name == "update":
            before = data.old
            stem = f"proven-{trust.policy_fields(before)}-r{before['sequence']}-{trust.PLATFORM}"
            download(raw, before, stem, prior=True)
    require(len({x["job"]["id"] for x in collected.values()}) == len(collected), "repeated job identity")
    return collected


def overview(root, link=None):
    import collect

    signer = link.signer if link else REPO
    data = check_release(root, signer=signer)
    _, number, attempt = data.source["runId"].split("-")
    imported = read(root / "imports.json")
    expected = dict(collect.inputs(root, int(number), int(attempt), signer=signer))
    require(set(imported) == set(expected), "wrong capture inventory")
    for key, expected_row in expected.items():
        actual = imported[key]
        require(all(actual[k] == v for k, v in expected_row.items()), "changed import attribution")
        if expected_row["archive"]:
            require(
                sha(local(root / "records", key) / expected_row["archive"]) == actual["archiveSha256"]
                and sha(local(root, expected_row["path"]) / "checksums.txt") == actual["inventorySha256"],
                "changed imported record",
            )
    observations = capture_set(root, data, link)
    result = {
        "format": "proven.release.inventory.v1",
        "source": data.source,
        "anchorSha256": data.anchor,
        "comparisonSha256": data.subject["comparisonSha256"],
        "signatureCheckSha256": data.receipt,
        "release": data.publication,
        "jobsSha256": sha(root / "jobs.json"),
        "importsSha256": sha(root / "imports.json"),
        "runSha256": sha(root / "run.json"),
        "artifactsSha256": sha(root / "artifacts.json"),
        "observations": observations,
    }
    if link:
        result["timingSupplement"] = link.identity
    if data.old:
        result["upgrade"] = updates.history(root, data, signature)
    return data, result


def purpose(directory, job, approvals):
    if job not in approvals:
        return None, None
    key = "reviews/" + job + ".json"
    require(sha(local(directory, key)) == checksum(approvals[job]), "purpose review changed")
    return key, approvals[job]


def launch(root, data, authority, link=None):
    import observe

    indices = {}
    checks = {}
    grants = authority["purpose"]
    require(set(grants) <= {"installed", "second", "standalone", "replay"}, "unexpected process review")
    for folder, lane, app, run in LANES:
        directory = root / folder
        assets = direct(directory / "assets", True)
        observe.public_files(assets, data.comparison, data.subject)
        primary, second = purpose(directory, app, grants), purpose(directory, run, grants)
        receipt = sha(root / "review" / (lane + ".json"))
        args = SimpleNamespace(
            root=directory,
            assets=assets,
            exercise="installed/evidence",
            standalone="standalone/evidence",
            exercise_review=primary[0],
            exercise_review_sha256=primary[1],
            standalone_review=second[0],
            standalone_review_sha256=second[1],
            receipt_sha256=receipt,
            fixture_sha256=data.comparison["fixtureSha256"],
        )
        reviewed = audit.merged(args)
        checks[lane] = write(directory / "audit-result.json", reviewed)
        reproduce.index(SimpleNamespace(root=directory, assets="assets", audit_sha256=checks[lane]))
        indices[folder] = sha(directory / "comparison.json")
    if link is not None:
        import recovery

        timing = recovery.summary(root, checks["build"], link)
    else:
        timing = times.summarize(
            SimpleNamespace(
                root=root / "first",
                timing="timing/evidence",
                jobs=root / "jobs.json",
                jobs_sha256=sha(root / "jobs.json"),
                audit_sha256=checks["build"],
                timing_sha256=sha(root / "first/timing/evidence/result.json"),
            )
        )
    clock = write(root / "first/timings.json", timing)
    explanation = authority.get("applicationDifference")
    compare = reproduce.compare(
        SimpleNamespace(
            first=root / "first/comparison.json",
            second=root / "second/comparison.json",
            first_sha256=indices["first"],
            second_sha256=indices["second"],
            out=root / "comparison",
            explanation=root / "applicationDifference.json" if explanation else None,
            explanation_sha256=checksum(explanation) if explanation else None,
        )
    )
    require(compare == 0, "unresolved independent comparison")
    return {
        "audit": checks,
        "indices": indices,
        "differencesSha256": sha(root / "comparison/differences.json"),
        "timingsSha256": clock,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--root", type=Path, required=True)
    parser.add_argument("--review-sha256", type=checksum)
    parser.add_argument("--timing-control")
    args = parser.parse_args()
    os.umask(0o077)
    try:
        root = direct(args.root, True)
        link = None
        if args.timing_control is not None:
            import recovery

            link = recovery.admitted(root, args.timing_control, args.review_sha256)
        data, summary = overview(root, link)
        file = root / "inventory.json"
        if args.review_sha256 is None:
            print("Observation inventory, no reviewer assessment", write(file, summary))
            return 0
        decision = read(root / "review.json", args.review_sha256)
        require(
            decision["format"] == "proven.release.review.v1"
            and decision["reviewer"].strip()
            and decision["decision"] == "APPROVE"
            and read(file, decision["inventorySha256"]) == summary
            and sha(root / "review.txt") == decision["evidenceSha256"]
            and (root / "review.txt").read_text().strip(),
            "need an authenticated signature, input and operator evidence review",
        )
        record = launch(root, data, decision, link)
        if link:
            record.update(timingSupplement=link.identity, interruptedTransfer=link.interruption)
        record.update(
            format="proven.release.result.v1",
            source=data.source,
            reviewSha256=args.review_sha256,
            inventorySha256=sha(file),
            status="CANDIDATE_CROSS_CHECKED" if data.old else "NO_UPDATE_YET",
            package=data.manifest["package"],
            archiveSha256=data.manifest["archive"]["sha256"],
            cliSha256=data.manifest["cliSha256"],
            compilerSha256=data.manifest["origin"]["compilerSha256"],
            upgrade=bool(data.old),
            limits=["Candidate qualification only. No PRD or final demo decision."],
        )
        print(record["status"], write(root / "qualification.json", record))
        return 0 if data.old else 3
    except (
        OSError,
        ValueError,
        TypeError,
        KeyError,
        AttributeError,
        IndexError,
        RuntimeError,
        subprocess.CalledProcessError,
    ):
        traceback.print_exc()
        return 6


if __name__ == "__main__":
    sys.exit(main())
