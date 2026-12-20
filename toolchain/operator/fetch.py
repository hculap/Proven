"""The only networked phase. Authenticate a separately built, unexpired SDK."""

import sys
from pathlib import Path

HERE = Path(__file__).absolute().parent
sys.path.insert(0, str(HERE))
import policy
from common import fresh, hosted, require, write

sys.path.insert(1, str(policy.REPO))
from toolchain import artifacts as transport

BASE = policy.REPO / "out/operator"


def provenance(job, jobs, sdk):
    identity = sdk["identity"]
    require(
        job["id"] == identity["run"]
        and job["run_attempt"] == identity["attempt"]
        and job["head_sha"] == identity["revision"]
        and job["head_branch"] == policy.BRANCH
        and job["event"] == "push"
        and job["path"] == policy.WORKFLOW
        and job["actor"]["login"] == job["triggering_actor"]["login"] == "hculap"
        and job["head_repository"]["full_name"] == job["repository"]["full_name"] == policy.REPOSITORY,
        "unexpected distribution workflow or revision",
    )
    builders = [row for row in jobs["jobs"] if row["name"] == "distribution"]
    require(
        len(builders) == 1
        and builders[0]["status"] == "completed"
        and builders[0]["conclusion"] == "success"
        and builders[0]["run_id"] == identity["run"]
        and builders[0]["head_sha"] == identity["revision"],
        "missing completed assembly job",
    )
    return {
        "jobId": builders[0]["id"],
        "name": builders[0]["name"],
        "conclusion": builders[0]["conclusion"],
        "completed": builders[0]["completed_at"],
        "runId": identity["runId"],
        "revision": identity["revision"],
        "workflow": job["path"],
        "repository": policy.REPOSITORY,
    }


def main():
    controller = hosted()
    sdk, _, _ = policy.pinned()
    session = sdk["identity"]["run"]
    require(
        controller["runId"] != sdk["identity"]["runId"] and transport.REPO == policy.REPOSITORY,
        "qualification requires an independent hosted job",
    )
    run = f"runs/{session}"
    identity = provenance(transport.api(run), transport.api(f"{run}/jobs?per_page=100"), sdk)
    artifact = transport.lookup(session, sdk["artifact"]["name"])
    require(artifact == sdk["artifact"], "different SDK workflow artifact")
    source = fresh(BASE / "source")
    write(source / "builder.json", identity)
    write(source / "artifact.json", artifact)
    transport.download(artifact, BASE / "download")
    require(
        transport.lookup(session, artifact["name"]) == artifact
        and policy.identify(BASE / "download/result.json", sdk["receiptSha256"], artifact) == sdk,
        "SDK transport or input digest changed",
    )
    print("Authenticated assembly", identity["runId"], identity["revision"], sdk["archiveSha256"])


if __name__ == "__main__":
    main()
