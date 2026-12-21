"""Create independent reviewed trial tickets. No command here changes a remote ref."""

import argparse
import secrets
import sys
from pathlib import Path

REPO = Path(__file__).absolute().parents[2]
sys.path.insert(0, str(REPO))
from toolchain.ci.admission import git, inventory, object_id
from toolchain.ci.ticket import overlay
from toolchain.trials import enrollment, warm
from toolchain.trials.channel import (
    TRIAL,
    canonical,
    decode,
    digest,
    identity,
    require,
    write_once,
)

POLICY = "policy/assessments.json"


def rehearsal(sdk):
    require(sdk["format"] == "proven.operator.sdk.v1", "expected measured SDK package")
    return {
        **(warm.policy() if sdk.get("signed") is True else {}),
        "arm": "calibration",
        "task": "calibration",
        "project": "rehearsal",
        "profile": "starter",
        "start": "empty",
        "commandSeconds": 600,
        "budget": {"activeSeconds": 2400, "toolCalls": 14, "iterations": 2},
        "sdk": sdk,
    }


def register(revision, previous, projects):
    revision = object_id(revision)
    parent = object_id(previous) if previous else revision
    tracked = inventory(revision)
    require(POLICY not in tracked, "source cannot authorize its own trial")
    marker = None
    if warm.MARKER in tracked:
        mode, blob = tracked[warm.MARKER]
        require(mode == "100644", "unexpected preparation marker mode")
        marker = digest(git("cat-file", "blob", blob))
    trials = {}
    for project in projects:
        trial = project.get("trial", secrets.token_hex(16))
        require(TRIAL.fullmatch(trial) and trial not in trials, "trial ID")
        require(
            project.get("source", revision) == revision, "unreviewed controller source"
        )
        trials[trial] = {**project, "trial": trial, "source": revision}
        warm.enabled(trials[trial], marker)
    require(1 <= len(trials) <= 12, "job count")
    spec = {"format": "proven.trials.v1", "source": revision, "trials": trials}
    require(
        git("rev-parse", "HEAD").decode().strip() == revision
        and not git("status", "--porcelain", "--untracked-files=all"),
        "issue only from the reviewed operator checkout",
    )
    enrollment.current(parent)
    enrollment.check(parent, spec)
    raw = canonical(spec)
    control = overlay(
        revision,
        POLICY,
        raw,
        "ci: schedule independently isolated study observations",
        parent,
    )
    require(
        git("diff", "--name-status", revision, control)
        == ("A\t" + POLICY + "\n").encode()
        and git("show", control + ":" + POLICY) == raw,
        "different controller ticket",
    )
    return {"control": control, "assignment": spec, "sha256": identity(spec)}


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    cli.add_argument("--source", required=True)
    cli.add_argument("--previous")
    cli.add_argument("--out", required=True, type=Path)
    cli.add_argument("--rehearse", required=True, type=Path)
    args = cli.parse_args()
    record = register(
        args.source, args.previous, [rehearsal(decode(args.rehearse.read_bytes()))]
    )
    write_once(args.out, canonical(record))
    print(record["control"], *record["assignment"]["trials"])
