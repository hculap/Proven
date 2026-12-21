"""Iteration findings, direct evidence links and the two external catalogue views."""

import re
from pathlib import Path

from toolchain.iteration import eligibility as lat
from toolchain.trials.channel import canonical, decode, digest, public, require
from toolchain.trials.judge.records import checksum, direct, exact

ROOT = Path(__file__).absolute().parents[2]
REPORT = "proven.iteration.report.v1"
HOLDER = {"native": "G6", "public": "G9"}


def descriptor(active):
    label = active["release"]
    require(re.fullmatch("r[1-9][0-9]+", label), "pre-amendment iteration subject")
    return "sdk-" + label + "/descriptor.json"


def attachments(permit):
    active = permit["candidate"]
    approval = permit["iterationReview"]
    sdk = descriptor(active)
    evidence = ROOT / "docs/evidence"
    materials = lat.attachments(evidence / ("iteration-" + active["release"]))
    materials[lat.OFFER] = public(approval)
    raw = direct(evidence / sdk).read_bytes()
    require(
        digest(raw) == active["sdkSha256"] == approval["sdkSha256"]
        and lat.verify(
            materials,
            revision=active["revision"],
            sdk=raw,
            reviewer=approval["reviewer"],
            approval=approval["reviewSha256"],
        )
        == approval,
        "different approved iteration packet",
    )
    return {**materials, sdk: raw}


def projection(support):
    """Project reviewed data. This pure formatting helper confers no authority."""
    paths = {k for k in support if k.startswith("iteration/")}
    if not paths:
        return {
            "iteration": {
                "format": REPORT,
                "status": "BLOCKED",
                "releaseCredit": False,
                "criteria": {k: "BLOCKED" for k, _ in lat.LIMITS.values()},
            }
        }
    require(
        paths
        == {
            lat.OFFER,
            "iteration/requirement.md",
            *("iteration/" + k for k in lat.PACKET),
        },
        "incomplete or unexpected iteration support",
    )
    decision = lat.record(support[lat.OFFER])
    exact(
        decision,
        "format revision sdkSha256 reviewer reviewSha256 observationsSha256 iterationLatency releaseCredit",
    )
    observed = lat.record(support["iteration/observations.json"])
    require(
        decision["format"] == lat.FORMAT
        and decision["iterationLatency"] == "VERIFIED"
        and decision["releaseCredit"] is False
        and decision["observationsSha256"]
        == digest(support["iteration/observations.json"])
        and decision["reviewSha256"] == digest(support["iteration/review.json"])
        and observed["requirementsSha256"]
        == digest(support["iteration/requirement.md"])
        == lat.REQUIREMENT,
        "missing separate iteration review",
    )
    suites = {}
    for suite in lat.LIMITS:
        replay = lat.record(support[f"iteration/{suite}/replay.json"])
        result = replay["suites"][suite]
        require(
            result["status"] == replay["status"] == "OBSERVED",
            "inconclusive latency evidence",
        )
        lat.windows(suite, result["windows"])
        suites[suite] = {**result, "acquisition": observed["suites"][suite]}
    return {
        "iterationReview": decision,
        "iteration": {
            "format": REPORT,
            "status": "VERIFIED",
            "releaseCredit": False,
            "revision": decision["revision"],
            "run": observed["run"],
            "requirementsSha256": lat.REQUIREMENT,
            "criteria": {k: "VERIFIED" for k, _ in lat.LIMITS.values()},
            "suites": suites,
        },
    }


def lines(doc, code):
    yield ""
    yield "## Iteration latency"
    yield ""
    measured = doc["iteration"]
    if measured["status"] != "VERIFIED":
        yield "**BLOCKED** · LAT01, LAT02, LAT03 and LAT04 require independently reviewed signed measurements."
        return
    review = doc["iterationReview"]
    yield (
        f"Reviewer {code(review['reviewer'])} verified the [five suites](./iteration/observations.json) "
        f"for revision {code(review['revision'])} in hosted run {code(str(measured['run']))}."
    )
    yield (
        f"The [independent review](./iteration/review.json) has SHA-256 {code(review['reviewSha256'])}. "
        f"{HOLDER[doc['scope']]} links the [decision](./iteration/eligibility.json) and "
        "[owner requirements](./iteration/requirement.md). This finding alone cannot authorize release."
    )
    yield ""
    yield "Times are in nanoseconds. Setup and the cold baseline precede the three separately limited warm edits."
    for suite, (criterion, _) in lat.LIMITS.items():
        result = measured["suites"][suite]
        yield ""
        yield f"### {criterion} · {suite} · VERIFIED"
        yield ""
        yield (
            f"[Job {result['acquisition']['job']}](./iteration/{suite}/authenticated.json) · "
            f"[Replay](./iteration/{suite}/replay.json) · Setup {result['setupNs']} ns"
        )
        yield ""
        yield "| Case | Start | Stop | Elapsed | Upper bound | Exclusive limit | Result | Run |"
        yield "| --- | ---: | ---: | ---: | ---: | ---: | --- | --- |"
        for row in result["windows"]:
            limit = str(row["ceilingExclusiveNs"]) if row["warm"] else "Cold"
            yield (
                f"| {row['view']} | {row['startNs']} | {row['stopNs']} | {row['elapsedNs']} | "
                f"{row['upperNs']} | {limit} | {row['result']} | {code(row['runId'])} |"
            )


def confirm(scope, rows, files, permit, catalogue):
    """Trusted attachments and both rendered views must match the independent approval."""
    trusted = attachments(permit)
    decision = permit["iterationReview"]
    revision = permit["candidate"]["revision"]
    keys = {
        k.removeprefix("support/") for k in files if k.startswith("support/iteration/")
    }
    require(
        keys == {k for k in trusted if k.startswith("iteration/")}
        and all(files["support/" + k].encode() == v for k, v in trusted.items()),
        "missing or different approved iteration attachment",
    )
    index = files["support/catalogue.json"].encode()
    doc = decode(index)
    expected = projection(trusted)
    require(
        index == public(doc)
        and doc["scope"] == scope
        and doc["iterationReview"] == decision
        and all(canonical(doc[k]) == canonical(v) for k, v in expected.items())
        and catalogue.render(doc) == files["support/catalogue.md"].encode(),
        "iteration JSON or Markdown differs from approved findings",
    )
    gate = HOLDER[scope]
    finding = doc["findings"][gate]
    expected_record = finding.copy()
    if gate == "G6":
        refs = {k: digest(files["support/" + k].encode()) for k in catalogue.VIEWS}
        expected_record["evidence"] = {**finding["evidence"], **refs}
    record = files[f"records/{gate}.json"].encode()
    require(
        record == canonical(expected_record)
        and finding["id"] == gate
        and finding["gaps"] == []
        and finding["status"] == "VERIFIED"
        and all(
            re.search(r"\b" + key + r"\b", finding["reason"])
            for key in expected["iteration"]["criteria"]
        )
        and finding["revision"] == revision == rows["base"]["commit"]
        and all(finding["evidence"].get(k) == digest(v) for k, v in trusted.items()),
        gate
        + " must name LAT01 through LAT04 and cite the review, acquisitions and SDK",
    )
    refs = decode(files["records/G6.json"].encode())["evidence"]
    for name in catalogue.VIEWS:
        require(
            checksum(refs[name]) == digest(files["support/" + name].encode()),
            "missing direct iteration catalogue view",
        )
