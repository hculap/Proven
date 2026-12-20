"""Static controller-side preflight for an already reviewed and sealed post-project package."""

import argparse
import sys
import time
from pathlib import Path

HERE = Path(__file__).absolute().parent
REPO = HERE.parents[2]
sys.path[:0] = [str(REPO), str(HERE.parent / "general")]

import observe

from toolchain.ci.admission import git
from toolchain.trials import predecessor
from toolchain.trials.briefs.data import INTENT_SHA, PROJECTS
from toolchain.trials.channel import (
    OID,
    PIN,
    TRIAL,
    canonical,
    decode,
    identity,
    public,
    require,
)
from toolchain.trials.files import fingerprint, valid, visible

TASKS = {"G7", "AI01", "AI02", "AI04", "AI05", "AI06", "AI09", "AI10"}
CAPTURE = {"config.json", "start.json", "end.json", "submission.json", "receipt.json"}


def approved(folder, checked, measured):
    plan, scope, sdk = observe.subject(folder, checked)
    info = plan["session"]
    trial = info["trial"]
    task, arm = info["task"], info["arm"]
    pins = info["reviewedInputs"]
    original = decode(measured)
    require(
        task in TASKS
        and (arm == task if task == "G7" else arm in ("A", "B", "C"))
        and TRIAL.fullmatch(trial)
        and OID.fullmatch(info["revision"])
        and info["project"] == PROJECTS[task]
        and scope["project"] == "study-" + task.lower()
        and scope["kind"] == ("extension" if task in {"AI02", "AI06"} else "new")
        and sdk["intentSha256"] == INTENT_SHA
        and sdk["release"]["format"] == "proven.operator.release.v1"
        and sdk["release"]["authority"]["policy"]["sourceRevision"]
        == sdk["identity"]["revision"]
        and info["sdkSha256"] == identity(sdk)
        and pins.keys() == CAPTURE
        and all(PIN.fullmatch(v) for v in pins.values())
        and info["measurementSha256"] == identity(pins)
        and measured == canonical(original)
        and pins["config.json"] == identity(original)
        and original["format"] == "proven.study.cell.v1"
        and original["profile"] == "operator"
        and original["source"] == info["revision"]
        and canonical(original["sdk"]) == canonical(sdk)
        and all(
            original[k] == info[k]
            for k in ("trial", "task", "arm", "project", "planSha256", "freezeSha256")
        )
        and plan["frozenAtNs"] <= time.time_ns(),
        "unrelated or unreviewed measurement",
    )
    budget = original["budget"]
    require(
        all(type(v) is int and v > 0 for v in budget.values())
        and all(
            type(info[k]) is int and info[k] >= 0
            for k in ("start", "end", "elapsedNs", "iterations", "attempted")
        )
        and max(info["end"] - info["start"], info["elapsedNs"])
        <= budget["activeSeconds"] * 10**9
        and info["iterations"] <= budget["iterations"]
        and info["attempted"] <= budget["toolCalls"],
        "invalid measurement budget",
    )
    application = valid(
        {
            p: (folder / "project" / p).read_bytes().decode("utf8")
            for p in plan["sourceFiles"]
        }
    )
    shown = visible(application, arm)
    require(
        fingerprint(application) == plan["sourceFiles"]
        and identity(application) == info["fullSource"]
        and identity(shown) == info["source"]
        and fingerprint({k: application[k] for k in application.keys() - shown.keys()})
        == info["restored"],
        "different submitted project or restored training",
    )
    path = original["approvalPath"]
    require(
        path.startswith("docs/trials/")
        and path.endswith("/" + task)
        and all(p not in ("", ".", "..") for p in path.split("/")),
        "foreign preapproval path",
    )
    prior = git("cat-file", "blob", info["revision"] + ":" + path + "/plan.json")
    anchor = decode(prior)
    require(
        prior == canonical(anchor)
        and identity(anchor) == info["planSha256"]
        and anchor["frozenAtNs"] < info["start"]
        and anchor["session"] is None
        and anchor["task"] == task
        and anchor["freezeSha256"] == info["freezeSha256"]
        and anchor["sdkSha256"] == info["sdkSha256"]
        and anchor["scopeSha256"] == original["scopeSha256"]
        and anchor["reviewSha256"] == original["reviewSha256"],
        "measurement not covered by the original approved plan",
    )
    if task in predecessor.TARGETS:
        predecessor.admit(original, shown)
    if task == "AI05":
        before = anchor["sourceFiles"]
        require(
            set(before) == set(plan["sourceFiles"])
            and all(
                plan["sourceFiles"][k] == v
                for k, v in before.items()
                if k != "bodies/advance.rt"
            ),
            "AI05 change outside authorized file",
        )
    if task == "AI10":
        require(
            plan["sourceFiles"] == anchor["sourceFiles"], "changed reproduction project"
        )
    return {
        "trial": trial,
        "task": task,
        "arm": arm,
        "project": plan["project"],
        "planSha256": checked,
        "sdkSha256": plan["sdkSha256"],
        "configSha256": pins["config.json"],
        "measurementSha256": info["measurementSha256"],
        "scopeSha256": plan["scopeSha256"],
        "reviewSha256": plan["reviewSha256"],
        "sourcesSha256": identity(plan["sourceFiles"]),
        "replay": task in ("AI10", "G7"),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("folder", type=Path)
    parser.add_argument("plan_pin")
    parser.add_argument("config", type=Path)
    args = parser.parse_args()
    require(PIN.fullmatch(args.plan_pin), "expected independent plan pin")
    doc = approved(args.folder, args.plan_pin, args.config.read_bytes())
    sys.stdout.buffer.write(public(doc))


if __name__ == "__main__":
    main()
