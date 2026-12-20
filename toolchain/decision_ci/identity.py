"""Immutable public operators, external starts and Git inputs for this observation."""

import ast
import json
from pathlib import Path

from toolchain.ci import admission
from toolchain.ci.admission import CONTEXT, digest, git, require
from toolchain.cycle.measurement import tracked
from toolchain.trials.judge.records import read, sha

HERE = Path(__file__).absolute().parent
REPO = HERE.parents[1]
LOCK = "toolchain/cycle/acceptance.lock.json"
RULE = 30019232
WORKFLOW = ".github/workflows/qualification.yml"
NEGATIVE_STEP = "Import only pinned upstream outputs from the original hosted runs"
PRESERVE = "Preserve the original protected records and transcripts"
SEAL = "Seal results including failure observations"
SELECTION = read(HERE / "attempts.json")
ORIGINS = {
    key: SELECTION["attempts"][SELECTION[key]] for key in ("primary", "negative")
}
SUBJECT = ORIGINS["primary"]["subject"]
DISPOSABLE_BASE = ORIGINS["negative"]["base"]
WRONG = ORIGINS["negative"]["subject"]
OTHER_ELF = ORIGINS["negative"]["changedDigest"]
NEGATIVE_ZIP = ORIGINS["negative"]["zipSha256"]
require(
    ORIGINS["primary"]["expectedConclusion"] == "success"
    and ORIGINS["negative"]["expectedConclusion"] == "failure"
    and SUBJECT != WRONG,
    "the two acceptance roles cannot coincide",
)


def start(role):
    return read(HERE / (SELECTION[role] + "-begin.json"), ORIGINS[role]["start"])


def observed_refusal():
    return read(
        HERE / (SELECTION["negative"] + "-final.json"), ORIGINS["negative"]["final"]
    )


def differences():
    """Only the disposable *data* changed. Treat neither tree as executable input."""
    cli = read(
        REPO / "docs/evidence/sdk-r4/qualification.json",
        "72b7b6b964ef6d15bd0bbc39974af4eaff198424092d1dfdddc2f014a12ab7fe",
    )
    require(cli["cliSha256"] == OTHER_ELF, "wrong swapped SDK identity")
    correct = git("show", DISPOSABLE_BASE + ":" + LOCK)
    other = git("show", WRONG + ":" + LOCK)
    old = json.loads(correct)["programSha256"].encode()
    require(
        git("show", "-s", "--format=%P", WRONG).decode().strip() == DISPOSABLE_BASE
        and git("diff", "--name-only", DISPOSABLE_BASE, WRONG).decode() == LOCK + "\n"
        and old != OTHER_ELF.encode()
        and correct.count(old) == 1
        and correct.replace(old, OTHER_ELF.encode()) == other,
        "disposable subject differs beyond the reviewed one-field checker exchange",
    )
    return {
        "base": DISPOSABLE_BASE,
        "field": "programSha256",
        "original": old.decode(),
        "changed": OTHER_ELF,
        "originalLock": digest(correct),
        "changedLock": digest(other),
    }


def consumer_sources():
    paths = [
        WORKFLOW,
        LOCK,
        "toolchain/compiler.lock.json",
        "toolchain/actions.py",
        "toolchain/cli/prepare.py",
        "toolchain/cycle/checker_replay.py",
        "toolchain/cycle/fetch_checker.py",
        "toolchain/ci/admission.py",
        "toolchain/ci/publish.py",
        "toolchain/ci/probe.py",
        "toolchain/cli/inputs/reviews/inventory-ci.json",
    ]
    pins = {}
    for name in paths:
        pins[name] = sha(REPO / name)
        require(
            pins[name] == digest(git("show", SUBJECT + ":" + name)),
            "production consumer differs from primary " + name,
        )
        if name != "toolchain/ci/probe.py":
            require(
                pins[name] == digest(git("show", DISPOSABLE_BASE + ":" + name)),
                "reacquire paired disposable because this shared boundary differs "
                + name,
            )

    # This independent CLI operator also has additional controls after R4.
    # Of its functions only compact is used in the replayed path.
    def compact(data):
        [fn] = [
            n
            for n in ast.parse(data).body
            if isinstance(n, ast.FunctionDef) and n.name == "compact"
        ]
        return ast.get_source_segment(data, fn).encode()

    module = "toolchain/cli/acceptance/capture.py"
    source = compact((REPO / module).read_text())
    require(
        source == compact(git("show", SUBJECT + ":" + module).decode()),
        "production input encoding changed",
    )
    pins[module + "#compact"] = digest(source)
    return pins


def authorize(role):
    spec = ORIGINS[role]
    control = spec["control"]
    ticket = git("show", control + ":" + admission.TICKET)
    result = dict(
        admission.verify(control, ticket),
        status="ADMITTED",
        phase="policy",
        exit=0,
        candidateExecuted=False,
    )
    decision = admission.encode(result)
    check = start(role)
    run = f"gh-{spec['run']}-1"
    require(
        result["subject"] == result["baseline"] == spec["subject"]
        and not result["changes"]
        and result["ticketSha256"] == spec["ticket"]
        and check["external_id"] == run + ":" + digest(decision)
        and check["app"]["id"] == admission.APP_ID
        and check["head_sha"] == spec["subject"]
        and check["name"] == CONTEXT
        and check["status"] == "in_progress"
        and check["conclusion"] is None,
        "independent authorization or captured check start mismatch",
    )
    index = "".join(v + "  " + k + "\n" for k, v in tracked(spec["subject"]).items())
    return {
        "decision": result,
        "admission": digest(decision),
        "inputs": digest(index.encode()),
        "check": check,
        "run": run,
    }


def verify_operator(role, identity, root):
    spec = ORIGINS[role]
    require(
        read(root / "admission/decision.json", identity["admission"])
        == identity["decision"]
        and sha(root / "admission/ticket.json") == spec["ticket"]
        and sha(root / "proven.sha256") == identity["inputs"]
        and (root / "runner.txt").read_text().splitlines()[:3]
        == [spec["subject"], str(spec["run"]), "1"]
        and (root / "run-id").read_text() == identity["run"] + "\n"
        and not (root / "controller-status.log").read_bytes(),
        "archive does not contain the independent exact authorization and inputs",
    )
