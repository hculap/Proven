"""Real checkout only. Run in the disposable loopback operator image."""

import os
import subprocess
import sys
import traceback
from pathlib import Path

REPO = Path(__file__).absolute().parents[2]
sys.path.insert(0, str(REPO))
from toolchain.cli.prepare import WORK, put, read, require, sha, snapshot
from toolchain.decision_controls.subject import Subject, save

ROOT = WORK / "evidence/decision"
STEPS = {
    "new": ("authorize",),
    "openapi": ("authorize", "authorize"),
    "export": ("authorize", "authorize"),
    "check": ("authorize", "authorize"),
    "prove": ("authorize", "authorize", "prove"),
    "certify": ("authorize", "authorize", "prove"),
    "build": ("authorize", "authorize", "prove"),
    "dev": ("authorize", "authorize", "prove"),
    "use": ("prove",),
    "test": ("prove", "authorize"),
    "mutate": ("prove", "authorize"),
    "strict": ("prove", "strict"),
    "describe": ("display",),
    "contracts": ("display",),
    "goals": ("display",),
    "explain": ("display",),
    "report": ("display",),
}
GROUPS = {
    "inputs": ("new", "openapi", "export", "check"),
    "proof": ("prove", "certify", "build"),
    "dev": ("dev", "use"),
    "actions": ("test", "mutate"),
    "decision": ("report", "strict"),
    "observations": ("describe", "contracts", "goals", "report", "explain"),
    "writes": ("check", "prove", "test", "mutate"),
    "late": ("test", "mutate"),
}
LATE = {
    "test": (("authorize", 2), ("prove", 2)),
    "mutate": tuple(("authorize", n) for n in range(2, 7)) + (("prove", 2),),
}


def group(name):
    transport, cohort = name.split("-")
    require(
        (
            transport == "cli"
            and cohort in ("inputs", "proof", "dev", "actions", "decision", "late")
        )
        or (
            transport in ("modern", "legacy")
            and cohort in ("observations", "writes", "late")
        ),
        "unknown client group",
    )
    return transport, GROUPS[cohort]


def prepare_operation(subject, name, transport):
    """Issue a fresh proof and only the prerequisites the operation actually needs."""
    if name == "new":
        require(snapshot(subject.app) == subject.plan["reviewed"], "changed starter")
        subject.app.rename(subject.app.parent / ("retained-" + str(subject.seq)))
        return None
    if name == "explain":
        return subject.call("check", setup=True)
    if name == "goals":
        return subject.call("check")
    if name not in ("use", "test", "mutate", "strict", "report"):
        return None
    identity = subject.call("certify")
    complete = name == "report" and transport != "cli"
    if name in ("mutate", "strict") or complete:
        subject.call("test", identity)
    if name == "strict" or complete:
        subject.call("mutate", identity)
    if complete:
        subject.call("strict", identity)
    require(identity, "no completed publication")
    return None if name == "use" else identity


def exercise(subject, transport, name):
    # Every fault is isolated. Previous reservations remain intact, including
    # at least one valid positive. Fresh prior runs avoid erasing a refusal.
    op = "dev" if name == "use" else name
    run = prepare_operation(subject, name, transport)
    subject.call(op, run, transport=transport)
    if name == "new":
        run = prepare_operation(subject, name, transport)
    subject.faults(op, run, transport=transport)
    # A previous dev command marks a latest publication. Test the cold path
    # in a separate fresh operator workspace, never by changing that marker.
    for index, phase in enumerate(STEPS[name]):
        ordinal = STEPS[name][: index + 1].count(phase)
        if name == "dev":
            isolated = Subject(subject.path / f"cold-{index}", f"cold-{index}")
            try:
                isolated.call(op, phase=phase, ordinal=ordinal)
                isolated.call(op)
            finally:
                isolated.save_capture()
            continue
        if name != "new":
            run = prepare_operation(subject, name, transport)
        subject.call(op, run, phase=phase, ordinal=ordinal, transport=transport)
    if name not in ("new", "dev"):
        run = prepare_operation(subject, name, transport)
    subject.call(op, run, transport=transport)


def late(subject, transport, name):
    """Lose a later grant after the earlier checker calls genuinely succeeded."""
    for phase, ordinal in (("positive", 1), *LATE[name], ("positive", 1)):
        run = prepare_operation(subject, name, transport)
        used = subject.call(
            name, run, phase=phase, ordinal=ordinal, transport=transport
        )
        require(used == run, "lost the target operation identity")
        # A previous test result is a prerequisite of a mutation. It remains
        # valid when a later mutation grant is refused. No incomplete action
        # may be promoted to either of the two completed statuses.
        state = read(subject.app / "out" / run / "state.json")
        allowed = phase == "positive"
        require(
            state["runId"] == run
            and state["verifiedTests"] is (name == "mutate" or allowed)
            and state["verifiedMutations"] is (name == "mutate" and allowed),
            "unexpected completed action",
        )


def diagnostic_subject(subject):
    # Same independently specified body fault as the MCP open-goal control.
    import json

    path = subject.app / "bodies/reserve.rt"
    line = b"        let left = available - quantity;"
    src = path.read_bytes()
    require(src.count(line) == 1, "wrong fixture")
    path.write_bytes(src.replace(line, b"        let left = available;"))
    new = snapshot(subject.app)
    require(
        new.keys() == subject.plan["reviewed"].keys()
        and [k for k in new if new[k] != subject.plan["reviewed"][k]]
        == ["bodies/reserve.rt"],
        "changed diagnostic profile",
    )
    subject.plan["reviewed"] = new
    subject.grant = subject.path / "diagnostic.json"
    put(
        subject.grant,
        (
            json.dumps(subject.plan, sort_keys=True, separators=(",", ":")) + "\n"
        ).encode(),
    )
    subject.env["PROVEN_AUTHORITY"] = str(subject.grant)
    subject.env["PROVEN_AUTHORITY_SHA256"] = sha(subject.grant)
    subject.authenticate()


def main(name):
    os.umask(0o077)
    transport, cases = group(name)
    supplemental = name.endswith("-late")
    require(
        Path.cwd() == WORK and os.geteuid() and os.statvfs(REPO).f_flag & os.ST_RDONLY,
        "expected the isolated operator guest",
    )
    ROOT.mkdir(mode=0o700)
    save(
        ROOT / "plan.json",
        {
            "group": name,
            "cases": {k: (LATE if supplemental else STEPS)[k] for k in cases},
            "runner": (WORK / "evidence/runner.txt").read_text().splitlines(),
            "runId": (WORK / "evidence/run-id").read_text().strip(),
        },
    )
    outcomes = {}
    for case in cases:
        project = "inventory" if case == "explain" else "hello"
        subject = Subject(ROOT / case, case, project)
        try:
            if project == "inventory":
                diagnostic_subject(subject)
            (late if supplemental else exercise)(subject, transport, case)
            outcomes[case] = "OBSERVED"
        except (
            ValueError,
            KeyError,
            OSError,
            RuntimeError,
            subprocess.SubprocessError,
        ):
            outcomes[case] = "FAILED"
            text = traceback.format_exc()
            print(text[-1300:], flush=True)
            put(subject.path / "failure.log", text.encode())
        finally:
            subject.save_capture()
    save(ROOT / "outcomes.json", outcomes)
    require(set(outcomes.values()) == {"OBSERVED"}, "missing control in " + name)


if __name__ == "__main__":
    main(sys.argv[1])
