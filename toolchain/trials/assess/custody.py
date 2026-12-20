"""Read-only Actions acquisition for a named worker and strict archive closure."""

import contextlib
import tempfile
from pathlib import Path

from toolchain import artifacts
from toolchain.cycle.measurement import tracked
from toolchain.trials.archive import entries
from toolchain.trials.assess import binding, stream, ticket
from toolchain.trials.channel import OID, canonical, identity, require, write_once
from toolchain.trials.judge.records import read, sha, tree


def remote(number, control, doc, trial, role):
    binding.select(doc, trial, role)
    require(
        type(number) is int and number > 0 and OID.fullmatch(control),
        "invalid workflow scope",
    )
    run = artifacts.api(f"runs/{number}")
    require(
        run["id"] == number
        and run["head_sha"] == control
        and run["head_branch"] == ticket.BRANCH
        and run["event"] == "push"
        and run["repository"]["full_name"]
        == run["head_repository"]["full_name"]
        == artifacts.REPO
        == "hculap/Proven"
        and run["triggering_actor"]["login"] == run["actor"]["login"] == "hculap"
        and run["path"] == ticket.WORKFLOW
        and run["run_attempt"] == 1,
        "foreign or repeated workflow",
    )
    jobs = artifacts.api(f"runs/{number}/attempts/1/jobs?per_page=100")["jobs"]
    chosen = [job for job in jobs if job["name"] == f"{role} ({trial})"]
    require(
        len(chosen) == 1
        and len(
            [
                job
                for job in jobs
                if job["name"] == "registry"
                and job["head_sha"] == control
                and job["conclusion"] == "success"
            ]
        )
        == 1,
        "missing worker authorization",
    )
    job = chosen[0]
    require(
        job["run_id"] == number
        and job["head_sha"] == control
        and job["run_attempt"] == 1
        and job["status"] == "completed"
        and "ubuntu-24.04" in job["labels"],
        "wrong or active worker",
    )
    artifact = artifacts.lookup(number, f"assessment-{role}-{trial}-1")
    return {
        "run": number,
        "runUrl": run["html_url"],
        "control": control,
        "source": doc["source"],
        "ticketSha256": identity(doc),
        "trial": trial,
        "role": role,
        "worker": {
            k: job[k]
            for k in (
                "id",
                "name",
                "labels",
                "runner_name",
                "conclusion",
                "started_at",
                "completed_at",
                "html_url",
            )
        },
        "artifact": artifact,
    }


def acquire(number, control, doc, trial, role, base, *, compact=False, keep_raw=False):
    job = remote(number, control, doc, trial, role)
    base.mkdir(mode=0o700)
    write_once(base / "worker.json", canonical(job))
    folder = base / "raw"
    temporary = (
        contextlib.nullcontext(base)
        if keep_raw
        else tempfile.TemporaryDirectory(dir=base)
    )
    with temporary as temp:
        destination = Path(temp) / "download"
        artifacts.download(job["artifact"], destination)
        require(
            canonical(job) == canonical(remote(number, control, doc, trial, role)),
            "job or artifact changed during acquisition",
        )
        archive = destination / "assessment.tar.zst"
        pin = sha(archive)
        require(
            tree(destination) == {"assessment.tar.zst": pin}, "wrong download members"
        )
        total, count, size, retained = stream.inspect(archive, folder, compact)
    require(
        (folder / "state/archive-identity.txt").read_text()
        == f"{control} {role} {trial}\n",
        "unrelated archive scope",
    )
    if (
        job["worker"]["conclusion"] == "success"
        or (folder / "evidence/inputs.sha256").exists()
    ):
        require(
            entries((folder / "evidence/inputs.sha256").read_bytes())
            == tracked(control),
            "different controller files or ticket",
        )
    record = {
        **job,
        "tarSha256": pin,
        "checksumsSha256": total,
        "members": count,
        "compact": compact,
        "bytes": size,
        "retained": retained,
    }
    write_once(base / "authenticated.json", canonical(record))
    return record


def inspect(root, custody, doc, cfg, row, role):
    evidence = root / "evidence"
    host = read(evidence / "host.json")
    record = read(evidence / "assessment.json")
    require(
        custody["worker"]["conclusion"] == "success"
        and host["runId"] == "gh-" + str(custody["run"]) + "-1"
        and host["job"] == role
        and host["controller"] == custody["control"]
        and custody["trial"] == row["trial"]
        and custody["role"] == role
        and custody["ticketSha256"] == identity(doc)
        and record["role"] == role
        and record["trial"] == row["trial"]
        and record["format"] == "proven.assessment.worker.v1"
        and record["assignmentSha256"] == identity(cfg)
        and record["ticketSha256"] == identity(doc)
        and record["planSha256"] == row["planSha256"]
        and record["workspace"] == workspace(host, row)
        and tree(evidence / "operator/post") == row["files"]
        and sha(evidence / "config.json") == row["configSha256"]
        and sha(evidence / "sdk.lock.json") == cfg["sdk"]["sdkLockSha256"],
        "other operator scope or unauthenticated worker result",
    )
    require(
        sha(root / "checksums.txt") == custody["checksumsSha256"],
        "changed custody ledger",
    )
    hashes = entries((root / "checksums.txt").read_bytes())
    prefix = "evidence/signed-release/"
    release_hashes = {
        k[len(prefix) :]: v for k, v in hashes.items() if k.startswith(prefix)
    }
    require(
        tree(root)
        == {
            "checksums.txt": custody["checksumsSha256"],
            **{
                k: v
                for k, v in hashes.items()
                if not custody["compact"] or stream.keep(k)
            },
        },
        "archived files changed after download",
    )
    binding.release(root, cfg, host, release_hashes)
    run = record["publication"]["runId"]
    require(
        record["commands"]
        == [binding.command(root, row, cfg, i, run) for i in range(1, 7)]
        and {p.name for p in (evidence / "calls").iterdir()} == set("123456")
        and binding.trace(evidence, "inspect")
        == binding.trace(evidence, "observe")
        == 0,
        "SDK or inspection process drift",
    )
    pins, live, strict = binding.native(root, row, run, cfg)
    require(pins == record["publication"], "different publication")
    binding.inspection(root, row, cfg, pins, live)
    expected = (
        "REFERENCE_ONLY" if role == "primary" and row["task"] == "AI10" else "OBSERVED"
    )
    require(
        record["status"] == expected
        and record["authoritySha256"]
        == sha(binding.authority(root, row) / "authority.json")
        and record["observerSha256"] == sha(evidence / "observe/stdout")
        and record["inspectionSha256"] == sha(evidence / "inspect/stdout")
        and (expected != "REFERENCE_ONLY" or record["oracleSha256"] is None),
        "wrong evidence role",
    )
    return record, live, strict


def workspace(host, row):
    return host["runId"] + "-" + host["job"] + "-" + row["trial"]
