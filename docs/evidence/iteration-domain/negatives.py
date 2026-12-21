"""Reduce the three retained replays and their independently acquired receipts to public data."""

import hashlib
import json
import sys
from pathlib import Path

REVISION = "32dc8f8bb1a7a155184b6e6156ceb8a2938aa9d5"
RUN = 50876099392
LEDGERS = {
    "baseline": "e6223d8ec20d9fc6262a20f3e18b053244ab904c1fa1928dcc2d794150198d8c",
    "edited": "9fc92121d4d699e14756eef82c96b0b592f8f3088ce8db42b63d9abe4fd758b3",
    "repair": "99820b156d69e76d12b3361dcadb4d371cde70673751208f9e97226949955407",
}


def require(ok):
    if not ok:
        raise ValueError("unexpected acquisition or replay")


def read(path):
    return json.loads(path.read_bytes())


def sha(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def reduce(root):
    job = read(root / "run.json")
    require(
        job["head_sha"] == REVISION
        and job["id"] == RUN
        and job["path"] == ".github/workflows/iteration-domain.yml"
        and job["conclusion"] == "success"
        and job["run_attempt"] == 1
    )
    jobs = read(root / "jobs.json")["jobs"]
    artifacts = read(root / "artifacts.json")["artifacts"]
    require(len(jobs) == len(artifacts) == 3)
    views = {}
    invocations = []
    for view, pin in LEDGERS.items():
        name = "iteration-domain-" + view
        [worker] = [row for row in jobs if row["name"] == f"domain ({view})"]
        [file] = [row for row in artifacts if row["name"] == name + "-1"]
        folder = root / name
        replay = root / "read-only-replay" / (view + ".json")
        payload = folder / "evidence/rejection"
        data = read(replay)
        require(
            worker["run_id"] == RUN
            and worker["conclusion"] == "success"
            and file["digest"] == "sha256:" + sha(root / (name + ".zip"))
            and sha(folder / "checksums.txt") == pin
            and data == read(payload / "summary.json")
            and data["status"] == "OBSERVED"
            and data["releaseCredit"] is False
            and data["revision"] == REVISION
            and data["runId"] == f"gh-{RUN}-1"
            and data["view"] == view
            and len(data["results"]) == 6
        )
        positive = data["positive"]
        invocations.extend(positive[k] for k in ("upstream", "invocation", "tests"))
        refusals = {}
        for case, digest in data["results"].items():
            record = payload / case / "result.json"
            require(sha(record) == digest)
            refusal = read(record)
            require(
                refusal["case"] == case
                and refusal["view"] == view
                and refusal["limit"] == data["limit"]
                and refusal["releaseCredit"] is False
                and refusal["validationFailed"] is True
            )
            invocations.extend(refusal[k] for k in ("upstream", "invocation"))
            refusals[case] = {
                "recordSha256": digest,
                **{
                    k: refusal[k]
                    for k in (
                        "binding",
                        "change",
                        "diagnostics",
                        "expectation",
                        "goal",
                        "inputs",
                        "invocation",
                        "main",
                        "span",
                        "upstream",
                        "violation",
                    )
                },
            }
        views[view] = {
            "artifact": file["id"],
            "job": worker["id"],
            "zip": file["digest"],
            "tarZstSha256": sha(root / (name + ".tar.zst")),
            "checksumsSha256": pin,
            "replaySha256": sha(replay),
            "summarySha256": sha(payload / "summary.json"),
            "limit": data["limit"],
            "positive": positive,
            "refusals": refusals,
            "controller": data["controller"],
            "policyMap": data["policyMap"],
        }
    require(len(set(invocations)) == len(invocations) == 45)
    return {
        "revision": REVISION,
        "run": RUN,
        "releaseCredit": False,
        "views": views,
        "distinctInvocations": len(invocations),
    }


if __name__ == "__main__":
    print(
        json.dumps(
            reduce(Path(sys.argv[1])), indent=2, ensure_ascii=False, sort_keys=True
        )
    )
