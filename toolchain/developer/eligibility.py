"""Verify the independently pinned developer finding for one candidate.

This is an additional hold. No native, SDK or public verdict is issued.
"""

import argparse
import re
import sys
from pathlib import Path

HERE = Path(__file__).absolute().parent
sys.path.insert(0, str(HERE))
import qualification as q

from toolchain.trials.channel import identity, require

SECTIONS = frozenset(q.SUITES) | {"installation", "timing"}


def review(row, reviewer, observed):
    require(
        set(row) == {"format", "reviewer", "decision", "observationsSha256", "findings"}
        and row["format"] == "proven.developer.review.v1"
        and row["decision"] == "VERIFIED"
        and row["reviewer"] == reviewer
        and re.fullmatch(r"[a-z0-9][a-z0-9._-]{2,63}", reviewer)
        and reviewer not in ("root", "coordinator")
        and row["observationsSha256"] == observed
        and set(row["findings"]) == SECTIONS
        and all(isinstance(v, str) and v.strip() for v in row["findings"].values()),
        "expected the pinned external review of every developer condition",
    )


def held(evidence, sdk_folder, *, revision, reviewer, approval):
    """Check only the packet already examined by the independent reviewer."""
    signed = q.record(evidence / "review.json", approval)
    observed = q.record(evidence / "observations.json")
    receipt = identity(observed)
    review(signed, reviewer, receipt)
    require(
        q.collect.sha(evidence / "observations.json") == receipt
        and observed["format"] == "proven.developer.observations.v1"
        and observed["decision"] == "NEEDS_INDEPENDENT_REVIEW"
        and observed["releaseCredit"] is False
        and observed["revision"] == q.collect.object_id(revision)
        and observed["requirements"] == q.RULES
        and all(q.collect.sha(q.REPO / k) == v for k, v in q.RULES.items())
        and observed["limitNs"] == q.BUDGET_NS
        and observed["suites"].keys() == set(q.SUITES),
        "different revision, conditions, budget or roster",
    )
    sdk = q.record(sdk_folder / "descriptor.json", observed["sdkSha256"])
    timing = q.record(sdk_folder / "timings.json", observed["timingsSha256"])
    result = q.record(sdk_folder / "qualification.json", observed["resultSha256"])
    intervals = q.bind_release(sdk, timing, result, observed["timingsSha256"])
    require(
        observed["ownerIntervalsNs"] == intervals
        and all(
            observed[k] == sdk[k]
            for k in ("cliSha256", "archiveSha256", "sdkLockSha256")
        )
        and sdk["identity"]["revision"] == revision,
        "unrelated release",
    )
    files = observed["files"]
    required = {"request.json", "warm_latency.log"} | {
        f"{lane}/{leaf}.json"
        for lane in q.SUITES
        for leaf in ("authenticated", "replay")
    }
    require(
        files.keys() == required
        and all(
            q.collect.sha(q.direct(evidence / k)) == q.collect.pin(v)
            for k, v in files.items()
        ),
        "different replay files",
    )
    log = q.checked(
        q.execute("tests/sdk/warm_latency.py", sdk_folder / "timings.json"), "timing"
    )
    require(
        (evidence / "warm_latency.log").read_bytes() == log, "different warm screen"
    )
    doc = q.record(evidence / "request.json", observed["requestSha256"])
    require(
        doc["sdk"] == sdk
        and doc["source"] == observed["source"]
        and doc["sdkSha256"] == observed["sdkSha256"]
        and doc["suites"] == list(q.SUITES),
        "different signed assignment",
    )
    run_ids, jobs, artifacts = set(), set(), set()
    for lane, data in observed["suites"].items():
        auth = q.record(
            evidence / lane / "authenticated.json", data["acquisitionSha256"]
        )
        q.worker(
            auth,
            lane,
            data["job"],
            observed["requestSha256"],
            observed["control"],
            observed["run"],
            observed["sdkSha256"],
            revision,
        )
        require(
            auth["source"] == doc["source"]
            and auth["workflowSha256"] == doc["workflowSha256"]
            and all(
                auth[k] == data[k]
                for k in ("workerSha256", "artifact", "manifestSha256", "archiveSha256")
            ),
            "unrelated worker or result",
        )
        replay = q.record(evidence / lane / "replay.json", data["replaySha256"])
        seen = q.reconcile(lane, replay, sdk, data["planSha256"], run_ids)
        require(
            all(data[k] == v for k, v in seen.items()), "replay summary disagreement"
        )
        jobs.add(data["job"])
        artifacts.add(data["artifact"]["id"])
    require(len(jobs) == len(artifacts) == 4, "repeated jobs or artifacts")
    return {
        "format": "proven.developer.eligibility.v1",
        "revision": revision,
        "sdkSha256": observed["sdkSha256"],
        "observationsSha256": receipt,
        "reviewSha256": approval,
        "reviewer": reviewer,
        "developerWorkflow": "VERIFIED",
        "releaseCredit": False,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for name in ("evidence", "sdk"):
        parser.add_argument("--" + name, type=Path, required=True)
    for name in ("revision", "reviewer", "review-sha256"):
        parser.add_argument("--" + name, required=True)
    a = parser.parse_args()
    result = held(
        a.evidence,
        a.sdk,
        revision=a.revision,
        reviewer=a.reviewer,
        approval=a.review_sha256,
    )
    sys.stdout.buffer.write(q.public(result))


if __name__ == "__main__":
    main()
