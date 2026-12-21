"""Protected PR qualification. Never accept a standalone project as B15."""

import os
import shutil
import subprocess
import sys
import traceback
from pathlib import Path

REPO = Path(__file__).absolute().parents[2]
sys.path.insert(0, str(REPO))

from toolchain.actions import require, sha
from toolchain.ci.admission import digest
from toolchain.cli.acceptance import capture
from toolchain.cli.prepare import EVIDENCE, WORK, checksums, prepare, read, snapshot
from toolchain.cli.probe import ROOT, live, validate
from toolchain.invoke import run, write

PROFILE = "inventory-ci"
SI_PIN = "3232932f732b2789eb948478d8e5e20a6e4cfb8383c40dba9c25fa499c1176cf"
SI_FRAMEWORK = "774cd66cf941190e76a0e7e3b85b24c079a0431f032dfe030dd5f22a80538c16"
SI_REVISION = "37178295e2f00fc31d5c58f8a463b0dc26ef6a9a"
TESTS = [f"T{i:02d}" for i in range(1, 13)]
MUTANTS = {
    "M-UNCHANGED": "PASSED",
    "M-EXACT": "KILLED",
    "M-SYNTAX": "INVALID",
    "M-BIND": "REJECTED",
    "M-GUARD": "REJECTED",
    "M-DEADLINE": "ERROR",
}


def admission():
    directory = EVIDENCE / "admission"
    decision = read(directory / "decision.json")
    grant = read(directory / "ticket.json")
    revision = (EVIDENCE / "runner.txt").read_text().splitlines()[0]
    sources = checksums(EVIDENCE / "proven.sha256")
    policy = "toolchain/cli/inputs/reviews/inventory-ci.json"
    require(
        decision["status"] == "ADMITTED"
        and decision["exit"] == 0
        and not decision["candidateExecuted"]
        and decision["subject"]
        == grant["subject"]
        == revision
        != decision["controller"]
        and decision["ticketSha256"] == sha(directory / "ticket.json")
        and decision["baseline"] == grant["baseline"]
        and decision["tree"] == grant["expectedTree"]
        and len(sources) == decision["files"]
        and decision["ruleSha256"] == sources[policy] == sha(REPO / policy)
        and all(sources[k] == d for k, d in grant["changes"].items()),
        "external snapshot review missing or stale",
    )
    return decision


def verify_contracts(run_id, semantic, command):
    from toolchain.sensitivity.recheck import CASES, PROJECTS, verify_project

    before = capture.baseline(PROFILE, run_id)
    parent, plan, state, anchor = before
    capture.qualification(PROFILE, plan, state, anchor)
    target = parent / "private/outside" / run_id / "T03"
    target.mkdir(mode=0o700, parents=True)
    identity = {
        "id": "T03",
        "runId": run_id,
        "revision": plan["revision"],
        "inputsSha256": anchor["inputsSha256"],
        "elfSha256": state["proof"]["identity"],
    }
    passed = False
    try:
        require(command and semantic, "sensitivity run or semantic comparison failed")
        seed = EVIDENCE / "sensitivity"
        summary = read(seed / "summary.json")
        run_tag = (EVIDENCE / "run-id").read_text().strip()
        require(
            summary["status"] == "PASS"
            and not summary["failures"]
            and summary["revision"] == plan["revision"]
            and summary["runId"] == run_tag
            and summary["source"] == sha(EVIDENCE / "proven.sha256"),
            "stale sensitivity suite",
        )
        expected = {f"{c.project}/{c.name}" for c in CASES} | {
            f"{n}/unchanged" for n in PROJECTS
        }
        require(
            {
                "inventory/" + k
                for k in (
                    "unchanged",
                    "contradiction",
                    "equality",
                    "branch",
                    "induction",
                    "clause",
                    "witness-link",
                )
            }
            <= expected,
            "incomplete negative controls",
        )
        actions = {}
        for project in PROJECTS:
            verify_project(seed, project, run_tag, actions)
        require(
            set(actions) == expected
            and summary["expected"] == sorted(expected)
            and summary["results"] == {k: v["digest"] for k, v in actions.items()}
            and len({item["invocation"] for item in actions.values()}) == len(expected)
            and read(seed / "inventory/generated.json") == state["generated"]
            and actions["inventory/unchanged"]["sha256"] == state["proof"]["identity"],
            "mixed control runs, application or publication",
        )
        verified = ROOT / "semantic" / PROFILE / run_id / "summary.json"
        require(
            read(verified)["exit"] == 0
            and not read(verified)["failed"]
            and read(verified)["baselineSha256"] == SI_PIN
            and read(verified)["framework"]["supplementSha256"] == SI_FRAMEWORK
            and read(verified)["framework"]["referenceRevision"] == SI_REVISION,
            "incomplete semantic comparison",
        )
        shutil.copyfile(verified, target / "semantic.json")
        shutil.copyfile(seed / "summary.json", target / "summary.json")
        write(
            target / "replay.json",
            {
                "subject": identity,
                "actions": actions,
                "review": SI_PIN,
                "framework": SI_FRAMEWORK,
                "controllerRun": run_tag,
                "logs": snapshot(seed),
            },
        )
        require(capture.baseline(PROFILE, run_id) == before, "contract subject changed")
        passed = True
    except (
        ValueError,
        KeyError,
        TypeError,
        OSError,
        subprocess.SubprocessError,
        RuntimeError,
        AssertionError,
        IndexError,
    ):
        (target / "failure.log").write_text(traceback.format_exc())
        traceback.print_exc()
    reason = (
        "Authenticated full proof, witnesses, independent sensitivity and semantic comparisons."
        if passed
        else "Contract sensitivity or semantic comparison incomplete. See the operator log."
    )
    write(
        target / "result.json",
        {
            **identity,
            "passed": passed,
            "complete": passed,
            "reason": reason,
            "logs": snapshot(target),
        },
    )
    return passed


def review_report(app, identity, config, decision, report):
    directory = app / "out" / identity
    state = read(directory / "state.json")
    doc = read(directory / "report.json")
    anchor = read(WORK / "cli" / PROFILE / "private/records" / (identity + ".json"))
    proof = state["proof"]
    require(
        report["exit"] == 0
        and report["decision"] == "PASS"
        and doc["run"]["runId"]
        == state["runId"]
        == report["runId"]
        == identity
        == anchor["runId"]
        and doc["run"]["scope"] == "PR"
        and doc["run"]["status"] == "PASS"
        and doc["run"]["commit"] == decision["subject"] == state["revision"]
        and state["verifiedTests"]
        and state["verifiedMutations"]
        and not state["diagnostics"]
        and not state["subset"]
        and state["inputs"] == state["after"]
        and anchor["files"] == snapshot(directory)
        and anchor["inputsSha256"]
        == digest(capture.compact(state["inputs"]))
        == proof["inputSha256"]
        and config["sha256"] == sha(Path(config["authority"])),
        "incomplete or mixed accepted subject",
    )
    elf = sha(directory / proof["executable"])
    require(
        proof["status"] == "PROVED"
        and doc["run"]["transport"] == "native"
        and all(
            doc["build"][k] == elf == proof["identity"]
            for k in ("verdictSha256", "publishedSha256", "executedSha256")
        ),
        "different proof or executable",
    )
    checks = doc["checks"]
    rows = checks["tests"]
    mutants = checks["mutations"]
    require(
        set(state["tests"]) == set(TESTS)
        and sorted(r["id"] for r in rows) == TESTS
        and all(r["status"] == "PASS" and r["evidence"] for r in rows)
        and state["tests"]["T03"]["detail"]["sensitivity"]["passed"]
        and len(mutants) == len(MUTANTS)
        and {m["id"]: m["status"] for m in mutants} == MUTANTS,
        "unaccepted PR roster or mutation results",
    )
    properties = [c for c in doc["properties"] if c["propertyId"].startswith("V")]
    require(
        {c["propertyId"] for c in properties} == {f"V{i:02d}" for i in range(1, 11)}
        and all(c["proofStatus"] == "PROVED" for c in properties),
        "unproved or different inventory contracts",
    )
    receipts = [read(directory / name) for name in state["checkerReceipts"]]
    require(
        receipts
        and receipts[-1]["stage"] == "strict"
        and len({r["challenge"]["request"] for r in receipts}) == len(receipts)
        and {r["checker"] for r in receipts}
        == {read(REPO / "toolchain/cycle/acceptance.lock.json")["bindingSha256"]},
        "missing, stale or mixed acceptance decision",
    )
    return {
        "runId": identity,
        "elf": elf,
        "reportSha256": sha(directory / "report.json"),
        "controller": decision["controller"],
        "subject": decision["subject"],
        "receipt": receipts[-1],
        "status": "PASS",
        "scope": "PR",
        "tests": TESTS,
        "source": sha(EVIDENCE / "proven.sha256"),
        "operator": config["sha256"],
        "controllerRun": (EVIDENCE / "run-id").read_text().strip(),
    }


def exercise():
    decision = admission()
    config = prepare(PROFILE)
    write(ROOT / "operator.json", config)
    app = Path(config["application"])
    env = {
        "PROVEN_AUTHORITY": config["authority"],
        "PROVEN_AUTHORITY_SHA256": config["sha256"],
    }

    def invoke(verb, *args):
        path = ROOT / (verb + ".json")
        result = run(
            app,
            ROOT,
            verb,
            [config["executable"], verb, *args, "--json"],
            env=env,
            stdout=path,
            seconds=2100,
        )
        doc = read(path)
        require(
            not result.timed_out and result.code == doc["exit"],
            "CLI status mismatch " + verb,
        )
        print(verb, doc["runId"], doc["exit"], doc["decision"], flush=True)
        for d in doc.get("diagnostics", []):
            print(d["code"], d["message"][:280], flush=True)
        return doc

    def audit(label, script, *args, seconds):
        command = [sys.executable, "-IB", REPO / "toolchain" / script, *args]
        result = run(WORK, ROOT, label, command, env=dict(os.environ), seconds=seconds)
        if result.timed_out and label == "acceptance":
            subprocess.run([*command, "--collect-failure"], env={}, check=False)
        return not result.timed_out and result.code == 0

    primary = None
    try:
        primary = invoke("openapi", "--check")
        require(primary["exit"] == 0, "freshness of generated OpenAPI")
        primary = invoke("prove", "--strict")
        ident = primary["runId"]
        require(
            primary["exit"] == 0
            and primary["proof"] == "PROVED"
            and sha(app / primary["elf"]) == primary["sha256"],
            "full proof and publication",
        )
        baseline = REPO / "toolchain/review/baselines/inventory.json"
        supplement = baseline.with_name("supplement-r8.json")
        require(sha(baseline) == SI_PIN, "different SI03 baseline")
        require(sha(supplement) == SI_FRAMEWORK, "different SI03 framework reference")
        semantic = audit(
            "semantic-comparison",
            "review/qualify.py",
            PROFILE,
            ident,
            "--baseline",
            baseline,
            "--sha256",
            SI_PIN,
            "--supplement",
            supplement,
            "--supplement-sha256",
            SI_FRAMEWORK,
            seconds=420,
        )
        live(config, env, app / primary["elf"], primary["sha256"])
        require(invoke("test", "--run-id", ident)["exit"] == 0, "tests")
        require(invoke("mutate", "--run-id", ident)["exit"] == 0, "mutations")
        prerequisite = audit(
            "prerequisites", "ci/preconditions.py", PROFILE, ident, seconds=600
        )
        sensitivity = audit("sensitivity", "sensitivity/probe.py", seconds=6000)
        contracts = verify_contracts(ident, semantic, sensitivity)
        qualification = audit(
            "acceptance", "cli/acceptance/run.py", PROFILE, ident, seconds=11520
        )
    finally:
        if primary and primary.get("runId"):
            report = invoke("report", "--strict", "--run-id", primary["runId"])
            if report.get("runId"):
                validate(app, report["runId"])
    require(
        prerequisite and semantic and contracts and qualification,
        "independent controls failed",
    )
    require(admission() == decision, "static review changed")
    result = review_report(app, ident, config, decision, report)
    write(ROOT / "qualification.json", result)


def collect():
    area = WORK / "cli" / PROFILE
    if area.is_dir():
        ROOT.mkdir(exist_ok=True)
        area.chmod(0o700)
        for item in ("work", "private", "authority.json", "authority.sha256"):
            if (area / item).exists():
                shutil.move(area / item, ROOT / item)


if __name__ == "__main__":
    os.umask(0o077)
    require(Path.cwd() == WORK, "wrong guest workspace")
    if sys.argv[1:] == ["collect"]:
        collect()
    else:
        require(not sys.argv[1:], "unexpected command")
        ROOT.mkdir()
        try:
            exercise()
        except (
            ValueError,
            KeyError,
            TypeError,
            OSError,
            subprocess.SubprocessError,
            RuntimeError,
            AssertionError,
            IndexError,
        ):
            (ROOT / "failure.log").write_text(traceback.format_exc())
            raise
