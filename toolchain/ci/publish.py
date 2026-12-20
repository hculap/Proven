"""Write the reviewed result on the submitted commit from a dedicated job.

This process never reads candidate files, untrusted output text or artifacts.
Only machine IDs cross the isolated job boundary. A failed or interrupted
pipeline cannot supply a success by replaying a previous run.
"""

import json
import os
import re
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).absolute().parents[2]))
from toolchain.ci.admission import (
    APP_ID,
    CONTEXT,
    CONTROL,
    REPOSITORY,
    object_id,
    require,
)


def api(method, endpoint, data=None):
    cmd = ["gh", "api", "--method", method, f"repos/{REPOSITORY}/check-runs" + endpoint]
    if data is not None:
        cmd.extend(["--input", "-"])
    return json.loads(
        subprocess.check_output(
            cmd, input=json.dumps(data).encode() if data is not None else None
        )
    )


def value(env, name, pattern):
    text = env[name]
    require(re.fullmatch(pattern, text), "malformed " + name)
    return text


def execute(operation, env, request):
    require(
        env["GITHUB_EVENT_NAME"] == "push"
        and env["GITHUB_REPOSITORY"] == REPOSITORY
        and env["GITHUB_ACTOR"] == "hculap"
        and env["GITHUB_REF"] == CONTROL
        and env["GITHUB_WORKFLOW_REF"]
        == f"{REPOSITORY}/.github/workflows/qualification.yml@{CONTROL}",
        "not the trusted check publisher",
    )
    subject = object_id(env["SUBJECT"])
    control = object_id(env["GITHUB_SHA"])
    require(control != subject, "candidate self-approval")
    decision = value(env, "DECISION", "[0-9a-f]{64}")
    run = value(env, "GITHUB_RUN_ID", "[1-9][0-9]*")
    attempt = value(env, "GITHUB_RUN_ATTEMPT", "[1-9][0-9]*")
    source = f"https://github.com/{REPOSITORY}/actions/runs/{run}/attempts/{attempt}"
    external = f"gh-{run}-{attempt}:{decision}"
    identifiers = {
        "name": CONTEXT,
        "head_sha": subject,
        "external_id": external,
    }

    def verify(receipt, status):
        require(
            receipt["app"]["id"] == APP_ID
            and type(receipt["id"]) is int
            and receipt["id"] > 0
            and receipt["details_url"]
            in {source, f"https://github.com/{REPOSITORY}/runs/{receipt['id']}"}
            and receipt["status"] == status
            and all(receipt[k] == v for k, v in identifiers.items()),
            "different check-run",
        )

    if operation == "begin":
        record = request(
            "POST", "", dict(identifiers, status="in_progress", details_url=source)
        )
        verify(record, "in_progress")
        require(type(record["id"]) is int and record["id"] > 0, "missing check ID")
        return record["id"]
    require(operation == "finish", "unsupported operation")
    key = "/" + value(env, "CHECK_ID", "[1-9][0-9]*")
    current = request("GET", key)
    require(key == "/" + str(current["id"]), "wrong check ID")
    verify(current, "in_progress")
    ok = (
        env["REVIEWED"] == "true"
        and env["ADMISSION"] == "success"
        and env["EVALUATION"] == "success"
    )
    summary = f"[Controller {control}]({source})\n\nStatic review SHA-256 {decision}"
    if ok:
        for name in ("REPORT", "ELF", "ARCHIVE"):
            summary += f"\n\n{name} SHA-256 " + value(env, name, "[0-9a-f]{64}")
    result = "success" if ok else "failure"
    payload = {
        "status": "completed",
        "conclusion": result,
        "output": {
            "title": "PR qualification passed" if ok else "PR qualification refused",
            "summary": summary,
        },
    }
    record = request("PATCH", key, payload)
    verify(record, "completed")
    require(record["conclusion"] == result, "unexpected final status")
    return result


if __name__ == "__main__":
    outcome = execute(sys.argv[1], os.environ, api)
    print(CONTEXT, outcome)
    if sys.argv[1] == "begin":
        with open(os.environ["GITHUB_OUTPUT"], "a") as out:
            print("id=" + str(outcome), file=out)
    elif outcome != "success":
        raise SystemExit(3)
