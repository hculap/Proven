"""Download an exact signed iteration assignment. Authenticates transport only."""

import os
import sys
from pathlib import Path

REPO = Path(__file__).absolute().parents[2]
sys.path.insert(0, str(REPO))
from toolchain.ci.admission import require
from toolchain.developer import collect as transport
from toolchain.iteration import assignment


def binding(args, receipt, checked, files, tracked):
    name = args.lane.removeprefix("lat-")
    require(
        name in assignment.SUITES
        and receipt["suite"] == receipt["lane"] == name
        and receipt["scope"] == "signed-suite-transport"
        and receipt["sdkRevision"] == args.source
        and receipt["releaseCredit"] is False,
        "foreign or unmeasured acquisition",
    )
    root = "iteration/evidence/"

    def member(key):
        value = files.get(root + key)
        if value is None:
            require(receipt["jobConclusion"] == "failure", "missing " + key)
        else:
            require(transport.sha(checked / root / key) == value, "changed " + key)
        return value

    oracle, observer = assignment.hashes(tracked)
    verified = member("before.json")
    after = member("after.json")
    plan = member("controls/plan.json")
    report = member("audit/stdout")
    if receipt["jobConclusion"] == "success":
        results = transport.read(checked / root / "audit/stdout")
        request = transport.read(checked / root / "request.json")
        require(
            request["oracleSha256"] == oracle
            and verified == after
            and results["planSha256"] == plan
            and results["session"] == f"gh-{args.run}-1"
            and results["status"] == "OBSERVED"
            and results["revision"] == args.source
            and results["suites"].keys() == {name}
            and results["requirementsSha256"] == assignment.PIN
            and results["suites"][name]["checkerRecords"]["count"]
            == receipt["closedCheckerRecords"]
            and receipt["closedBackgroundJobs"] == (4 if name == "background" else 0),
            "different worker, signed installation or final observation",
        )
    return {
        **receipt,
        "format": "proven.iteration.transport.v1",
        "guestSha256": assignment.digest(assignment.blob(tracked, assignment.GUEST)),
        "installedVerificationSha256": verified,
        "observerSha256": observer,
        "replaySha256": report,
        "planSha256": plan,
    }


if __name__ == "__main__":
    os.umask(0o077)
    sys.exit(transport.main(iteration=binding))
