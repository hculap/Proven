"""Admission in the reviewed operator, before any participant or evaluation starts.

The first-parent queue is append-only. A dispatched ticket consumes its
slots even when the hosted job or model never started. Model-free setup,
Voting, the extension and the single replication have separate counters.
"""

import re
import subprocess
from pathlib import Path

from toolchain.ci.admission import git, object_id
from toolchain.trials.channel import (
    PIN,
    REMOTE,
    TRIAL,
    canonical,
    decode,
    digest,
    identity,
    require,
    write_once,
)

ROOT = Path(__file__).absolute().parents[2]
POLICY = "policy/assessments.json"
REF = "refs/heads/ci/proven-studies"
ANCESTOR = "ab1c8ea8592c099c95281011c6e5560fe3d2ca39"
ORIGINALS = {
    "docs/reviews/developer-decision.md": "733c601b36f90165015a37efca5a84d97edf819bd9478ea459a2d6f24d827dd4",
    "docs/reviews/r8-studies.md": "160f217ac923222f6302ab72e7c3614326deddc75234c850c905bc9fd7683a44",
    "docs/evidence/eligibility-r7/session.json": "efbf82fbc0fb93dc78a800facf600b027aaa55e636674b9cb6dce5914e36d272",
    "docs/trials/r8-admission-history.json": "dfa5f895d7f184c91ff6a3d9e12c60c2c7ea3dc8969f0c5d3e2b8cc97c02625d",
    "docs/trials/frozen/r7b-benchmark.json": "f566e622d0487a4c0d55e32f49faefc34c42be82f62be94002d4d8341dd95035",
    "docs/POC-ITERATION-SCOPE.md": "21e8e02827ae24c2cceb629e982bbc6915b77b4ea568df4b34a890c349403fc9",
    "docs/reviews/iteration-decision.md": "47e53bbe337577a4a03dfead413affac33e76c4d2c08e6d6bade4ac94e2f37e7",
    "docs/trials/r9-admission-hold.json": "00ba450c7d731d3e54e7b9f8cf25d43eefa7b1ea41be599b646600d21e0c4886",
    "docs/evidence/developer-r9/dev/replay.json": "d559310c3a1f58c7bbef0d309fb3596cfe9bfc2c3237a33ef26c61d1d61cf236",
    "docs/evidence/sdk-r9/descriptor.json": "6e29c29bfef2e01393d884c4ed19f14bb592d4f814e10ee66b4d7bb4df645ed3",
}
CELL = "proven.study.cell.v1"
EXERCISE = "proven.operator.exercise.v1"
MODES = ("t13-freeze", "t13", "t13-replay")
SHARED = ("subjectSha256", "approvalPath", "budget", "sdk")


def permit(sdk):
    """Use a separate interpreter to avoid sharing imports with the T13 guest tools."""
    proc = subprocess.run(
        ["/usr/bin/python3", "-IBS", ROOT / "toolchain/developer/permit.py"],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        cwd=ROOT,
        check=False,
        env={"PATH": "/usr/bin:/bin", "LC_ALL": "C.UTF-8"},
    )
    require(
        proc.returncode == 0, "missing independent developer, iteration and clean base approvals"
    )
    decision = decode(proc.stdout)
    review = decision.get("iterationReview")
    require(
        decision["format"] == "proven.study.permit.v1"
        and isinstance(review, dict)
        and review.get("format") == "proven.iteration.eligibility.v1"
        and review.get("iterationLatency") == "VERIFIED"
        and review.get("revision") == sdk["identity"]["revision"]
        and review.get("sdkSha256") == identity(sdk)
        and review.get("releaseCredit") is False
        and sdk["signed"] is True
        and sdk["identity"]["revision"] == decision["candidate"]["revision"]
        and identity(sdk) == decision["candidate"]["sdkSha256"],
        "trial descriptor was not admitted",
    )
    return decision


def past(path):
    raw = (ROOT / path).read_bytes()
    require(digest(raw) == ORIGINALS[path], "transfer record changed")
    return decode(raw)


def retained():
    """Authenticate all three previous T13 tickets, including the failed session."""
    ledger = past("docs/trials/r8-admission-history.json")
    failure = past("docs/evidence/eligibility-r7/session.json")
    schedule = past("docs/trials/frozen/r7b-benchmark.json")
    require(
        ledger["queueTip"] == ANCESTOR
        and ledger["schedule"] == schedule["scheduleSha256"]
        and ledger["projection"] == ORIGINALS["docs/trials/frozen/r7b-benchmark.json"]
        and failure["controller"] == ledger["priorT13"][0]["commit"]
        and failure["outcome"] == "FAIL",
        "different prior trial or superseded registration",
    )
    ids, seen = set(), []
    commits = (
        git("rev-list", "--first-parent", ANCESTOR, "--", POLICY).decode().splitlines()
    )
    for commit in commits:
        raw = git("show", object_id(commit) + ":" + POLICY)
        ticket = decode(raw)
        require(
            canonical(ticket) == raw and ticket["format"] == "proven.trials.v1",
            "opaque prior ticket",
        )
        for trial, cfg in ticket["trials"].items():
            require(cfg["trial"] == trial and trial not in ids, "repeated original ID")
            ids.add(trial)
            if cfg["task"] == "T13":
                seen.append(
                    {
                        "commit": commit,
                        "digest": identity(cfg),
                        "ticketSha256": digest(raw),
                        "trial": trial,
                        "profile": cfg["profile"],
                    }
                )
    retired = set(ledger["unissued"].values())
    require(
        len(commits) == ledger["checkedTickets"]
        and len(ids) == ledger["checkedAssignments"]
        and seen == ledger["priorT13"]
        and ids.isdisjoint(retired)
        and len(retired) == 30,
        "incomplete prior issuance record",
    )
    return ids | retired


def read_ticket(control):
    parents = git("show", "-s", "--format=%P", object_id(control)).decode().split()
    raw = git("show", control + ":" + POLICY)
    ticket = decode(raw)
    require(
        len(parents) == 2
        and parents[1] == ticket["source"] != parents[0]
        and canonical(ticket) == raw
        and git("diff", "--no-renames", "--name-status", parents[1], control)
        == ("A\t" + POLICY + "\n").encode(),
        "not an isolated assignment overlay",
    )
    return parents[0], ticket


def sequence(parent):
    """Require the actual anchor on the first-parent chain, including failed starts."""
    from toolchain.trials import registration

    chain = git("rev-list", "--first-parent", object_id(parent)).decode().splitlines()
    require(ANCESTOR in chain, "missing prior attempt history")
    rows = []
    for key in chain[: chain.index(ANCESTOR)]:
        previous = chain[len(rows) + 1]
        if (
            git("show", "-s", "--format=%P", object_id(key)).decode().strip()
            == previous
        ):
            row = registration.load_marker(key, previous)
        else:
            prior, row = read_ticket(key)
            require(
                prior == previous and row["format"] == "proven.trials.v1",
                "unrelated parent",
            )
        rows.append((key, row))
    return list(reversed(rows))


def assignments(rows):
    return [ticket for _, ticket in rows if ticket["format"] == "proven.trials.v1"]


def history(parent):
    return assignments(sequence(parent))


def extension(cfg, old, decision):
    phase = cfg["profile"]
    require(
        phase in MODES
        and [p["profile"] for p in old] == list(MODES[: MODES.index(phase)])
        and cfg["task"] == cfg["arm"] == "T13"
        and cfg["budget"] == {"activeSeconds": 7200, "iterations": 30, "toolCalls": 400}
        and cfg["project"] == "inventory"
        and cfg["start"] == "supplied"
        and cfg["subjectSha256"] == decision["baseline"]["subjectSha256"]
        and cfg["approvalPath"]
        == "docs/trials/" + decision["candidate"]["release"] + "-eligibility"
        and all(row[k] == cfg[k] for k in SHARED for row in old),
        "repeated or out-of-order extension phase, wrong policy or baseline",
    )
    if phase == "t13-replay":
        require(
            all(old[1][k] == cfg[k] for k in ("policySha256", "reviewSha256"))
            and cfg["format"] == EXERCISE
            and cfg["exercise"] == "reproduction"
            and PIN.fullmatch(cfg["originalSha256"])
            and PIN.fullmatch(cfg["exerciseInputs"]),
            "unauthenticated or different extension replay",
        )
    else:
        require(cfg["format"] == CELL and "exercise" not in cfg, "extension phase")
    require(("client" in cfg) == (phase == "t13"), "wrong model access")
    if phase != "t13-freeze":
        require(
            PIN.fullmatch(cfg["policySha256"]) and PIN.fullmatch(cfg["reviewSha256"]),
            "missing review",
        )


def slot(cfg, old, decision):
    task, arm = cfg["task"], cfg["arm"]
    require(cfg["commandSeconds"] == 5400, "changed program deadline")
    if task == "T13":
        extension(cfg, old, decision)
        return ("extension", cfg["profile"])
    if cfg["format"] == EXERCISE:
        require(
            task in ("AI04", "AI05")
            and arm == "B"
            and cfg["profile"] == "operator"
            and cfg["exercise"] == "starter"
            and "client" not in cfg
            and cfg["budget"]
            == {"activeSeconds": 15900, "iterations": 8, "toolCalls": 16},
            "unknown model-free probe",
        )
        return ("pilot", task)
    require(
        cfg["format"] == CELL
        and "exercise" not in cfg
        and isinstance(cfg["client"], dict)
        and cfg["profile"] == ("starter" if task in ("AI03", "AI07") else "operator")
        and PIN.fullmatch(cfg["protocolSha256"]),
        "missing fixed participant protocol",
    )
    if task == "G7":
        require(
            arm == "G7"
            and cfg["budget"]
            == {"activeSeconds": 15900, "iterations": 65, "toolCalls": 400},
            "Voting access or budget",
        )
        return ("voting", "G7")
    require(
        re.fullmatch("AI(0[1-9]|10)", task)
        and arm in ("A", "B", "C")
        and cfg["budget"]
        == {"activeSeconds": 9000, "iterations": 40, "toolCalls": 250},
        "unknown benchmark assignment or budget",
    )
    return ("benchmark", task + "-" + arm)


def audit(issued, retired, decision):
    used = set(retired)
    slots, originals, protocols = set(), [], {}
    for ticket in issued:
        require(
            set(ticket) == {"format", "source", "trials"}
            and ticket["format"] == "proven.trials.v1"
            and 1 <= len(ticket["trials"]) <= 12,
            "invalid assignment inventory",
        )
        roles = set()
        for trial, cfg in ticket["trials"].items():
            require(
                TRIAL.fullmatch(trial)
                and cfg["trial"] == trial
                and trial not in used
                and cfg["source"] == object_id(ticket["source"])
                and cfg["sdk"]["signed"] is True
                and identity(cfg["sdk"]) == decision["candidate"]["sdkSha256"],
                "reused ID, mixed product or unreviewed controller",
            )
            used.add(trial)
            if cfg["task"] == "calibration":
                from toolchain.trials.submit import rehearsal

                require(
                    cfg
                    == rehearsal(cfg["sdk"])
                    | {"source": cfg["source"], "trial": trial},
                    "changed model-free installation probe",
                )
                continue
            group, key = slot(cfg, originals, decision)
            require(
                (group, key) not in slots, "already issued, including failed starts"
            )
            slots.add((group, key))
            roles.add(group)
            if group == "extension":
                originals.append(cfg)
            if group in ("voting", "benchmark"):
                binding = (cfg["protocolSha256"], cfg["source"])
                require(
                    protocols.setdefault(group, binding) == binding,
                    "mixed campaign or protocol",
                )
            if group == "benchmark":
                require(
                    {("pilot", "AI04"), ("pilot", "AI05")} <= slots,
                    "missing two starter observations",
                )
        require(
            len(roles) <= 1
            and (
                not roles
                or all(
                    cfg["task"] != "calibration" for cfg in ticket["trials"].values()
                )
            ),
            "mixed assignment types",
        )
    return originals


def check(parent, ticket):
    from toolchain.trials import registration

    config = next(iter(ticket["trials"].values()))
    decision = permit(config["sdk"])
    rows = [*sequence(parent), (None, ticket)]
    previous = audit(assignments(rows), retained(), decision)
    require(ticket["format"] == "proven.trials.v1", "not a worker ticket")
    registration.ordered(rows, decision["candidate"])
    if config["task"] == "T13":
        require(len(ticket["trials"]) == 1, "extension must be a separate assignment")
        require(previous[-1] == config, "different extension record")
        action = subprocess.run(
            ["/usr/bin/python3", "-IBS", ROOT / "toolchain/trials/admit_extension.py"],
            cwd=ROOT,
            input=canonical({"trial": config, "previous": previous[:-1]}),
            env={"PATH": "/usr/bin:/bin", "LC_ALL": "C.UTF-8"},
            check=False,
        )
        require(
            action.returncode == 0, "extension approval or submitted source mismatch"
        )


def prior_extension(parent, cfg):
    decision = permit(cfg["sdk"])
    records = audit(history(parent), retained(), decision)
    require(
        cfg["profile"] in MODES
        and [r["profile"] for r in records]
        == list(MODES[: MODES.index(cfg["profile"])]),
        "previous extension issuance",
    )
    return records


def verify(control, assigned):
    parent, actual = read_ticket(control)
    require(
        canonical(actual) == canonical(assigned), "different local and committed ticket"
    )
    check(parent, assigned)


def current(expected):
    remote = git("ls-remote", "--refs", REMOTE, REF).decode().split()
    require(remote == [object_id(expected), REF], "different protected study queue tip")


def participant(record, config, offline):
    """Do the local custody checks even for dry runs. Consume once before staging."""
    control = object_id(record["control"])
    verify(control, record["assignment"])
    require(config.get("client") and config["format"] == CELL, "not a participant")
    if offline:
        return
    current(control)
    private = (
        Path(git("rev-parse", "--absolute-git-dir").decode().strip())
        / "proven-participants"
    )
    write_once(
        private / config["trial"],
        canonical({"control": control, "cell": identity(config)}),
    )
