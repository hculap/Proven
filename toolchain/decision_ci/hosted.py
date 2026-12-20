"""GET-only observation of the two protected attempts or this small supplement."""

import re
import shutil
import subprocess
import zipfile

from toolchain.adjudication.transport import BLOCK, unzip
from toolchain.ci.admission import CONTEXT, CONTROL, REPOSITORY, digest, require
from toolchain.ci.qualification import enforced, query
from toolchain.trials.judge.records import sha

from .identity import (
    NEGATIVE_STEP,
    NEGATIVE_ZIP,
    ORIGINS,
    PRESERVE,
    RULE,
    SEAL,
    WORKFLOW,
    observed_refusal,
    start,
)

REF = "refs/heads/ci/proven-decision-checks"
SUPPLEMENT = ".github/workflows/decision-ci.yml"


def host(run_id, revision, role=None):
    """Pin the reviewed controller, attempt, reporter, jobs and immutable ZIP identity."""
    supplemental = role is None
    expected = "failure" if role == "negative" else "success"
    base = f"actions/runs/{run_id}"
    run = query(base)
    ref = REF if supplemental else CONTROL
    require(
        run["id"] == run_id
        and run["head_sha"] == revision
        and run["path"] == (SUPPLEMENT if supplemental else WORKFLOW)
        and "refs/heads/" + run["head_branch"] == ref
        and run["event"] == "push"
        and run["repository"]["full_name"]
        == run["head_repository"]["full_name"]
        == REPOSITORY
        and run["repository"]["id"] == run["head_repository"]["id"] == 1503483368
        and run["actor"]["login"] == run["triggering_actor"]["login"] == "hculap"
        and run["actor"]["id"] == run["triggering_actor"]["id"] == 2321124
        and run["run_attempt"] == 1
        and run["status"] == "completed"
        and run["conclusion"] == expected,
        "different controller or failed/incomplete attempt",
    )
    page = query(base + "/attempts/1/jobs?per_page=100")
    jobs = {j["name"]: j for j in page["jobs"]}
    require(
        len(jobs) == len(page["jobs"]) == page["total_count"]
        and set(jobs)
        == ({"observe"} if supplemental else {"admit", "begin", "evaluate", "finish"}),
        "ambiguous worker roles",
    )
    summary = {}
    for key, job in sorted(jobs.items()):
        require(
            job["head_sha"] == revision
            and job["run_id"] == run_id
            and job["run_attempt"] == 1
            and job["labels"] == ["ubuntu-24.04"]
            and job["status"] == "completed"
            and job["conclusion"]
            == ("success" if key in ("admit", "begin") else expected),
            "different worker " + key,
        )
        summary[key] = {
            k: job[k] for k in ("id", "started_at", "completed_at", "conclusion")
        }
    if not supplemental:
        spec = ORIGINS[role]
        require(
            run_id == spec["run"]
            and revision == spec["control"]
            and jobs["evaluate"]["id"] == spec["job"],
            "different qualification",
        )
        rows = jobs["evaluate"]["steps"]
        steps = {s["name"]: s["conclusion"] for s in rows}
        require(
            len(steps) == len(rows)
            and steps[SEAL] == "success"
            and steps[NEGATIVE_STEP] == steps[PRESERVE] == expected
            and steps[
                "Check the original PR profile including controls and strict decision"
            ]
            == ("skipped" if role == "negative" else "success"),
            "unexpected evaluation boundary",
        )
        if role == "negative":
            between = rows[
                list(steps).index(NEGATIVE_STEP) + 1 : list(steps).index(PRESERVE)
            ]
            require(
                between
                and all(s["conclusion"] == "skipped" for s in between)
                and [k for k, v in steps.items() if v == "failure"]
                == [NEGATIVE_STEP, PRESERVE],
                "unintended failure or execution after refusal",
            )
        summary["evaluate"]["steps"] = steps
    name = "decision-ci-1" if supplemental else "qualification-1"
    items = query(base + "/artifacts?per_page=100")
    require(len(items["artifacts"]) == items["total_count"], "incomplete artifacts")
    [item] = [i for i in items["artifacts"] if i["name"] == name]
    linked = item["workflow_run"]
    require(
        linked["id"] == run_id
        and linked["head_sha"] == revision
        and linked["head_branch"] == run["head_branch"]
        and linked["repository_id"] == linked["head_repository_id"] == 1503483368
        and item["expired"] is False
        and type(item["id"]) is int
        and item["id"] > 0
        and re.fullmatch("sha256:[a-f0-9]{64}", item["digest"])
        and 0
        < item["size_in_bytes"]
        <= (64 << 30 if role == "primary" else 32 * BLOCK),
        "expired, oversized or unlinked artifact",
    )
    meta = {k: item[k] for k in ("name", "id", "digest", "size_in_bytes")}
    if role == "negative":
        require(
            meta["id"] == ORIGINS[role]["artifact"]
            and meta["digest"] == "sha256:" + NEGATIVE_ZIP,
            "disposable artifact changed",
        )
    result = {
        "run": run_id,
        "control": revision,
        "attempt": 1,
        "ref": ref,
        "jobs": summary,
        "artifact": meta,
        "conclusion": expected,
    }
    if not supplemental:
        result["check"] = protected(role)
    return result


def protected(role):
    beginning = start(role)
    sha1 = beginning["head_sha"]
    statuses = query(f"commits/{sha1}/check-runs?filter=latest&per_page=100")
    require(
        len(statuses["check_runs"]) == statuses["total_count"]
        and [c["id"] for c in statuses["check_runs"] if c["name"] == CONTEXT]
        == [beginning["id"]],
        "ambiguous reviewed-acceptance",
    )
    live = query(f"check-runs/{beginning['id']}")
    observed = {k: live[k] for k in (*beginning, "completed_at")}
    observed["app"] = {"id": live["app"]["id"]}
    observed["output"] = {k: live["output"][k] for k in ("title", "summary")}
    require(
        all(
            observed[k] == v
            for k, v in beginning.items()
            if k not in ("status", "conclusion")
        )
        and observed["status"] == "completed"
        and observed["conclusion"] == ORIGINS[role]["expectedConclusion"],
        "published check is stale or for another controller",
    )
    if role == "negative":
        require(observed == observed_refusal(), "original external refusal changed")
    return observed


def protection():
    active = query("rules/branches/main")
    require(
        enforced(active) == RULE and query("branches/main")["protected"] is True,
        "reviewed acceptance not mandatory",
    )
    return {"mainProtected": True, "id": RULE, "effective": active}


def log_bytes(job):
    """Keep the original job bytes in a pipe. Never echo log text to a terminal."""
    require(type(job) is int and job > 0, "job identity")

    def receive(*flags):
        return subprocess.check_output(
            ["gh", "api", *flags, f"repos/{REPOSITORY}/actions/jobs/{job}/logs"],
            stdin=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            timeout=100,
        )

    try:
        return receive()
    except subprocess.CalledProcessError as error:
        # Some gh releases reject ANSI bytes even in a pipe. Their installed
        # --help can omit the option. Retry only on that exact refusal.
        if error.returncode != 1 or (error.stderr or b"").strip() != (
            b"the response contains terminal escape sequences; "
            b"pass --allow-escape-sequences to output it anyway"
        ):
            raise
        return receive("--allow-escape-sequences")


def causes(host_data):
    """Only keep bounded literal landmarks, and a hash of each original job log."""
    output = {}
    for name, terms in {
        "evaluate": [
            "python3 -IB toolchain/cycle/fetch_checker.py out/build/checker",
            'toolchain/cycle/fetch_checker.py", line 28, in fetch',
            'toolchain/cycle/checker_replay.py", line 50, in check',
            "toolchain.actions.EvidenceError: wrong verdict",
            "##[error]Process completed with exit code 1.",
            "##[error]Process completed with exit code 1.",
        ],
        "finish": [
            CONTEXT + " failure",
            "##[error]Process completed with exit code 3.",
        ],
    }.items():
        job = host_data["jobs"][name]["id"]
        raw = log_bytes(job)
        lines = raw.decode("utf8").splitlines()
        records = []
        last = 0
        for term in terms:
            index = next((i for i in range(last, len(lines)) if term in lines[i]), None)
            require(index is not None, "missing cause " + term)
            last = index + 1
            records.append({"line": last, "match": term})
        output[name] = {"job": job, "sha256": digest(raw), "observations": records}
    return output


def receive(directory, origin, role=None, keep=False):
    """One role per ZIP. No application, checker, archive script or status client is run."""
    payload = directory / "artifact.zip"
    meta = origin["artifact"]
    require(
        shutil.disk_usage(directory).free > meta["size_in_bytes"] * 2 + 256 * BLOCK,
        "insufficient scratch space for authenticated payload",
    )
    with payload.open("xb") as file:
        subprocess.run(
            ["gh", "api", f"repos/{REPOSITORY}/actions/artifacts/{meta['id']}/zip"],
            stdin=subprocess.DEVNULL,
            stdout=file,
            timeout=1200,
            check=True,
        )
    name = "decision-ci.tar.zst" if role is None else "qualification.tar.zst"
    archive = directory / name
    if role is None:
        require("sha256:" + sha(payload) == meta["digest"], "unexpected observer ZIP")
        with zipfile.ZipFile(payload) as z:
            [item] = z.infolist()
            require(item.file_size <= 32 * BLOCK, "oversized supplemental record")
    unzip(payload, meta, name, archive)
    if not keep:
        payload.unlink()
    require(
        host(origin["run"], origin["control"], role) == origin,
        "host records changed during acquisition",
    )
    return archive, sha(archive)
