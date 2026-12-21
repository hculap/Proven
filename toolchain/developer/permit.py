"""Recheck externally reviewed enrollment inputs in the operator checkout.

The operator selects this exact Git tree independently of all application
workspaces. Never select an approval from the guest or a participant patch.
"""

import re
import sys
from pathlib import Path

HERE = Path(__file__).absolute().parent
REPO = HERE.parents[1]
sys.path[:0] = [str(REPO), str(HERE)]
import eligibility
import qualification as q

from toolchain.trials.channel import identity, public, require


def pinned(path, expected):
    return q.record(REPO / path, expected)


def history(permissions):
    from toolchain.trials.enrollment import ANCESTOR, ORIGINALS

    require(
        permissions["format"] == "proven.study.admission.v1"
        and permissions["previous"] == ANCESTOR
        and permissions["authority"] == ORIGINALS
        and all(q.collect.sha(q.direct(REPO / k)) == v for k, v in ORIGINALS.items()),
        "owner decision, previous failure or queue history changed",
    )


def baseline(folder, stamp, sdk):
    """The B15 controller and the released product must refer to the same source."""
    # Import the same prerequisite validator used for T13 admission. This
    # reads only the operator's tracked baseline, never a measured solution.
    from toolchain.trials import independent

    _, _, prereq, subject = independent.baseline(folder, sdk, stamp["subjectSha256"])
    pr = q.decode(prereq["qualification.json"])
    require(
        pr["subject"] == subject["revision"] == stamp["revision"]
        and pr["source"] == sdk["identity"]["sourcesSha256"]
        and pr["controllerRun"] == stamp["controllerRun"]
        and pr["scope"] == "PR"
        and q.digest(prereq["qualification.json"]) == stamp["qualificationSha256"],
        "baseline, qualification worker or SDK source changed",
    )
    return subject


def accepted(permissions):
    history(permissions)
    require(
        permissions["decision"] == "ADMIT"
        and set(permissions)
        == {
            "format",
            "decision",
            "authority",
            "previous",
            "candidate",
            "baseline",
            "developer",
            "iterationReview",
        },
        "developer, iteration or clean base review is still on hold",
    )
    active = permissions["candidate"]
    label = active["release"]
    require(
        re.fullmatch(r"r[1-9][0-9]*", label) and int(label[1:]) >= 10,
        "ineligible release",
    )
    revision = q.collect.object_id(active["revision"])
    require(
        revision != "eb28db19e760a4a5729c2cd87b154959b521aa1c"
        and active["sdkSha256"] != permissions["authority"]["docs/evidence/sdk-r9/descriptor.json"],
        "R9 missed LAT01",
    )
    sdk_dir = REPO / "docs/evidence" / ("sdk-" + label)
    evidence = REPO / "docs/evidence" / ("developer-" + label)
    sdk = pinned(sdk_dir / "descriptor.json", active["sdkSha256"])
    require(
        sdk["identity"]["revision"] == revision
        and sdk["identity"]["ref"].endswith("-" + label)
        and sdk["signed"] is True
        and identity(sdk) == active["sdkSha256"],
        "different approved product or descriptor bytes",
    )
    finding = permissions["developer"]
    received = eligibility.held(
        evidence,
        sdk_dir,
        revision=revision,
        reviewer=finding["reviewer"],
        approval=finding["reviewSha256"],
    )
    require(
        received == finding
        and received["sdkSha256"] == active["sdkSha256"]
        and received["developerWorkflow"] == "VERIFIED"
        and received["releaseCredit"] is False,
        "unrelated developer review",
    )
    from toolchain.iteration import eligibility as iteration

    admission = permissions["iterationReview"]
    measured = iteration.held(
        REPO / "docs/evidence" / ("iteration-" + label),
        sdk_dir,
        revision=revision,
        reviewer=admission["reviewer"],
        approval=admission["reviewSha256"],
    )
    require(
        measured == admission
        and measured["format"] == "proven.iteration.eligibility.v1"
        and measured["revision"] == revision
        and measured["sdkSha256"] == active["sdkSha256"]
        and measured["iterationLatency"] == "VERIFIED"
        and measured["releaseCredit"] is False,
        "missing or unrelated iteration review",
    )
    stamp = permissions["baseline"]
    require(stamp["revision"] == revision, "unrelated base revision")
    baseline(REPO / "docs/evidence" / ("qualification-" + label), stamp, sdk)
    return {
        "format": "proven.study.permit.v1",
        "candidate": active,
        "baseline": stamp,
        "developer": received,
        "iterationReview": measured,
        "transferSha256": identity(permissions),
    }


if __name__ == "__main__":
    require(len(sys.argv) == 1, "operator inputs are fixed")
    sys.stdout.buffer.write(public(accepted(q.record(HERE / "transfer.json"))))
