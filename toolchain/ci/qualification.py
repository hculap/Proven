"""Replay a PR acquisition and independently verify the live required check.

The operator supplies the controller revision and authentic SDK measurement.
The original hosted subject must match the B15 record. A credential is used
only for the read-only GitHub lookups, outside any guest or model client.
"""

import argparse
import hashlib
import json
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).absolute().parents[2]
sys.path.insert(0, str(REPO))
from toolchain.actions import require, sha
from toolchain.ci.admission import APP_ID, CONTEXT, REPOSITORY, encode, verify
from toolchain.cli.materials import entries
from toolchain.cycle.measurement import tracked
from toolchain.m0.library import checked_files, read


def query(endpoint):
    return json.loads(
        subprocess.check_output(["gh", "api", "repos/" + REPOSITORY + "/" + endpoint])
    )


def enforced(rules):
    for rule in rules:
        if rule.get("type") != "required_status_checks":
            continue
        p = rule["parameters"]
        if (
            p["strict_required_status_checks_policy"] is True
            and not p["do_not_enforce_on_create"]
            and {"context": CONTEXT, "integration_id": APP_ID}
            in p["required_status_checks"]
            and rule["ruleset_source"] == REPOSITORY
            and rule["ruleset_source_type"] == "Repository"
        ):
            return rule["ruleset_id"]
    raise ValueError("reviewed-acceptance is not mandatory")


def validate_check(check, run, control, decision, subject, archive, report, elf):
    require(
        check["head_sha"] == subject
        and check["name"] == CONTEXT
        and check["app"]["id"] == APP_ID
        and check["status"] == "completed"
        and check["conclusion"] == "success"
        and check["external_id"] == run + ":" + decision
        and type(check["id"]) is int
        and check["id"] > 0,
        "wrong, stale or unsuccessful check",
    )
    _, number, attempt = run.split("-")
    url = f"https://github.com/{REPOSITORY}/actions/runs/{number}/attempts/{attempt}"
    expected = "\n\n".join(
        [
            f"[Controller {control}]({url})",
            "Static review SHA-256 " + decision,
            "REPORT SHA-256 " + report,
            "ELF SHA-256 " + elf,
            "ARCHIVE SHA-256 " + archive,
        ]
    )
    require(
        check["details_url"]
        in (url, f"https://github.com/{REPOSITORY}/runs/{check['id']}")
        and check["output"]["title"] == "PR qualification passed"
        and check["output"]["summary"] == expected,
        "published digest mismatch",
    )


def live(qual, archive, decision):
    rules = query("rules/branches/main")
    current = enforced(rules)
    record = query(f"rulesets/{current}")
    require(
        record["enforcement"] == "active"
        and not record["bypass_actors"]
        and query("branches/main")["protected"] is True,
        "unenforced controller",
    )
    subject = qual["subject"]
    full = query(f"commits/{subject}/check-runs?filter=latest&per_page=100")
    hits = [r for r in full["check_runs"] if r["name"] == CONTEXT]
    require(len(hits) == 1, "missing or ambiguous external status")
    original = query("check-runs/" + str(hits[0]["id"]))
    validate_check(
        original,
        qual["controllerRun"],
        qual["controller"],
        decision,
        subject,
        archive,
        qual["reportSha256"],
        qual["elf"],
    )
    return original, {"effective": rules, "configuration": record}


def bind(directory, measure, sdk, controller, destination):
    evidence = directory / "evidence"
    stage = read(measure)
    files = checked_files(directory)
    source = tracked(stage["subject"])
    require(
        stage["commit"] == controller
        and stage["branch"] == "ci/proven-acceptance"
        and stage["workflow"] == ".github/workflows/qualification.yml"
        and stage["runId"] == "gh-{}-{}".format(stage["run"], stage["attempt"])
        and stage["inputsSha256"] == files["proven.sha256"]
        and stage["checksumsSha256"] == sha(directory / "checksums.txt")
        and (evidence / "proven.sha256").read_text().splitlines()
        == [v + "  " + k for k, v in source.items()],
        "different evidence acquisition",
    )
    grant = verify(controller, (evidence / "admission/ticket.json").read_bytes())
    require(
        read(evidence / "admission/decision.json")
        == {
            **grant,
            "status": "ADMITTED",
            "phase": "policy",
            "exit": 0,
            "candidateExecuted": False,
        }
        and grant["subject"] == stage["subject"] == stage["baseline"]
        and stage["admissionSha256"] == files["admission/decision.json"],
        "different admission",
    )
    qual = read(evidence / "cli/qualification.json")
    app = evidence / "cli/work/project"
    require(
        qual["status"] == "PASS"
        and qual["scope"] == "PR"
        and qual["subject"] == stage["subject"]
        and qual["controller"] == stage["commit"]
        and qual["controllerRun"] == stage["runId"]
        and qual["source"] == stage["inputsSha256"]
        and qual["tests"] == [f"T{i:02d}" for i in range(1, 13)]
        and qual["operator"] == files["cli/authority.json"]
        and qual["receipt"]["stage"] == "strict",
        "wrong PR subject",
    )
    run = app / "out" / qual["runId"]
    report = read(run / "report.json")
    state = read(run / "state.json")
    require(
        sha(run / "report.json") == qual["reportSha256"]
        and report["run"]["status"] == "PASS"
        and report["run"]["runId"] == state["runId"] == qual["runId"]
        and report["run"]["commit"] == qual["subject"]
        and report["run"]["scope"] == "PR"
        and report["run"]["transport"] == "native"
        and all(
            report["build"][k] == qual["elf"]
            for k in ("verdictSha256", "publishedSha256", "executedSha256")
        )
        and sha(run / state["proof"]["executable"]) == qual["elf"]
        and read(run / state["checkerReceipts"][-1]) == qual["receipt"]
        and sorted(t["id"] for t in report["checks"]["tests"] if t["status"] == "PASS")
        == qual["tests"],
        "unrelated or incomplete accepted report",
    )
    repo_base = {
        k.removeprefix("examples/inventory/"): v
        for k, v in source.items()
        if k.startswith("examples/inventory/")
    }
    require(
        repo_base
        and {
            k.removeprefix("cli/work/project/"): v
            for k, v in files.items()
            if k.startswith("cli/work/project/")
            and not k.startswith("cli/work/project/out/")
        }
        == repo_base,
        "application and baseline inputs differ",
    )
    b16 = {name: source[name] for name in set(entries().values())}
    require(
        all(sha(REPO / name) == v for name, v in b16.items()),
        "changed training materials",
    )
    package = read(sdk)
    check, rules = live(
        qual,
        stage["artifact"]["digest"].removeprefix("sha256:"),
        stage["admissionSha256"],
    )
    payload = {
        "qualification.json": (evidence / "cli/qualification.json").read_bytes(),
        "decision.json": (evidence / "admission/decision.json").read_bytes(),
        "ticket.json": (evidence / "admission/ticket.json").read_bytes(),
        "check.json": encode(check),
    }
    subject = {
        "format": "proven.t13.prerequisites.v1",
        "revision": qual["subject"],
        "base": repo_base,
        "b16": b16,
        "files": {k: hashlib.sha256(v).hexdigest() for k, v in payload.items()},
        **{
            name: package[name]
            for name in ("sdkLockSha256", "cliSha256", "operatorSha256")
        },
    }
    destination.mkdir(parents=True, exist_ok=False)
    (destination / "rules.json").write_bytes(encode(rules))
    path = destination / "prerequisites"
    path.mkdir()
    for name, value in {**payload, "subject.json": encode(subject)}.items():
        (path / name).write_bytes(value)
    print(
        qual["controllerRun"],
        qual["runId"],
        qual["subject"],
        qual["elf"],
        sha(path / "subject.json"),
    )


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for name in ("directory", "measurement", "sdk", "out"):
        cli.add_argument("--" + name, type=Path, required=True)
    cli.add_argument("--controller", required=True)
    args = cli.parse_args()
    bind(args.directory, args.measurement, args.sdk, args.controller, args.out)
