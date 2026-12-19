"""Cross-check SDK captures with independent, lossless exec and verified action records."""

import argparse
import json
import re
import struct
import sys
from pathlib import Path

if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import probes as p
    from observer import inspect_exec
else:
    from . import probes as p
    from .observer import inspect_exec

BOUND = {"dev", "edited", "build", "prove", "repeat", "repaired"}


def checksum(value):
    p.require(isinstance(value, str) and re.fullmatch("[0-9a-f]{64}", value), "missing SHA-256")
    return value


def observation(folder, session_file, reference):
    """Re-decode raw events and bind every purpose decision to this exact collection."""
    raw = p.local(folder, reference["folder"])
    report = inspect_exec.collect(raw, session_file, raw / "images.json")
    p.require(
        report["runnerExit"] == 0 and report["observationId"] == reference["observationId"],
        "incomplete or different launch trace",
    )
    review = None
    if "review" in reference:
        review = p.local(folder, reference["review"]["file"])
        p.require(p.sha(review) == reference["review"]["sha256"], "changed launch review")
    decision = inspect_exec.decide(report, review)
    p.require(decision != 3, "delegated CLI implementation")
    p.require(decision == 0, "unreviewed interpreter or executable")
    return report


def check_files(folder, records, required):
    p.require(set(required) <= records.keys(), "missing controller artifacts")
    for record in records.values():
        path = p.local(folder, record["file"])
        p.require(
            path.is_file() and path.stat().st_size and p.sha(path) == record["sha256"],
            "missing or altered controller artifact",
        )


def actions(folder, steps, links, compiler):
    p.require(links.keys() == BOUND | {"broken"}, "incomplete action bindings")
    for name in BOUND:
        step, link = steps[name], links[name]
        check_files(folder, link["files"], ["graph", "execution", "verdict", "validation"])
        p.require(
            link["fullProgram"] is True
            and link["verdictExecuted"] is True
            and link["publishExecuted"] is True,
            f"missing executed proof or publication for {name}",
        )
        p.require(link["runId"] and link["inputsSha256"] == step["inputsSha256"], "foreign proof inputs")
        p.require(link["compilerSha256"] == compiler, f"different release compiler for {name}")
        if name == "prove":
            p.require(link["runId"] == step["runId"], "mixed proof run")
        elf = step["live"]["sha256"] if "live" in step else step["elfSha256"]
        p.require(
            link["files"]["verdict"]["sha256"] == link["publishVerdictSha256"] == elf,
            "publication did not consume this verdict",
        )
        p.require(
            link["verifiedElfSha256"] == link["publishedElfSha256"] == elf, f"unbound verified ELF for {name}"
        )
    failure = links["broken"]
    check_files(folder, failure["files"], ["execution", "diagnostic", "validation"])
    p.require(
        failure["compilerSha256"] == compiler
        and failure["goal"] == steps["broken"]["goal"]
        and failure["proofRejected"] is True
        and failure["inputsSha256"] == steps["broken"]["inputsSha256"]
        and type(failure["publicationCount"]) is int
        and failure["publicationCount"] == 0,
        "wrong proof rejection or publication after failure",
    )


def check_session(root, role, log):
    session = p.parse((root / "session.json").read_text())
    p.require(
        session["mode"] == role
        and session["exit"] == 0
        and log["sessionSha256"] == p.sha(root / "session.json"),
        "incomplete or different capture",
    )
    p.require(
        log["observer"] and type(log["lost"]) is int and log["lost"] == 0, "missing or lossy exec audit"
    )
    steps = {step["name"]: step for step in session["steps"]}
    p.require(
        len(steps) == len(session["steps"]) and steps.keys() == log["commands"].keys(),
        "missing command scope",
    )
    for name, step in steps.items():
        p.require(step["status"] in step["expected"] and not step.get("forcedShutdown"), "failed command")
        p.require(
            step["inputsSha256"] == p.digest(step["inputs"]) == step["afterInputsSha256"],
            "invalid source digest",
        )
        for stream in ("stdout", "stderr"):
            p.require(
                p.sha(p.local(root, name + "/" + stream)) == step[stream + "Sha256"], "altered command output"
            )
        if "live" in step:
            for target in ("hello", "openapi.json"):
                for suffix in (".request", ".response"):
                    raw = target + suffix
                    p.require(
                        p.sha(p.local(root, name + "/" + raw)) == step["wire"][raw], "altered wire transcript"
                    )
                wire = p.local(root, name + "/" + target + ".response").read_bytes()
                _, body = p.response(wire)
                if target == "openapi.json":
                    artifact = p.local(root, name + "/" + target)
                    p.require(
                        p.sha(artifact) == step["oasSha256"] and body == artifact.read_bytes(),
                        "altered HTTP contract",
                    )
    return session, steps


def audit(plan_path, sdk, standalone, ledger_path):
    plan = p.parse(plan_path.read_text())
    ledger = p.parse(ledger_path.read_text())
    sdk_log = observation(ledger_path.parent, sdk / "session.json", ledger["exercise"])
    elf_log = observation(ledger_path.parent, standalone / "session.json", ledger["standalone"])
    source, steps = check_session(sdk, "exercise", sdk_log)
    replay, other = check_session(standalone, "standalone", elf_log)
    p.require(
        source["planSha256"] == p.sha(plan_path) and source["binarySha256"] == plan["release"]["cliSha256"],
        "different plan or installed CLI",
    )
    p.require(replay["session"] != source["session"] == replay["sourceSession"], "wrong independent session")
    p.require(
        list(steps)[:3] == ["new", "dev", "build"] and set(other) == {"standalone"},
        "incorrect quickstart order",
    )
    p.require(
        all(
            "help-" + v in steps and "help-" + v + "-json" in steps and "usage-" + v in steps
            for v in p.COMMANDS
        ),
        "incomplete help or negative coverage",
    )
    p.require(
        set(p.COMMANDS)
        | {"new-json", "stale-receipt", "stale-devElf", "collision-occupied", "collision-second-api"}
        <= steps.keys(),
        "missing rehearsal step",
    )
    p.require(p.tree(sdk / "starter") == source["starter"], "altered starter")
    app_sha = p.sha(p.local(sdk, "application"))
    p.require(
        app_sha
        == steps["build"]["elfSha256"]
        == replay["binarySha256"]
        == other["standalone"]["live"]["sha256"],
        "different standalone binary",
    )
    p.require(steps["dev"]["oasSha256"] == other["standalone"]["oasSha256"], "different standalone contract")
    compiler = checksum(plan["release"]["compilerSha256"])
    apps = {s["live"]["sha256"] if "live" in s else s["elfSha256"] for s in (steps[n] for n in BOUND)}
    paths = {step["live"]["path"] for step in steps.values() if "live" in step}
    for name in ("stale-receipt", "stale-devElf"):
        events = sdk_log["commands"][name]
        p.require(
            all(e.get("sha256") not in apps and e["exe"] not in paths for e in events),
            "dev launched a mismatched application",
        )
    actions(ledger_path.parent, steps, ledger["actions"], compiler)
    return {
        "scope": "SDK rehearsal cross-check",
        "sessions": [source["session"], replay["session"]],
        "commands": len(steps) + 1,
        "subjectExecs": sum(len(events) for log in (sdk_log, elf_log) for events in log["commands"].values()),
        "observations": [sdk_log["observationId"], elf_log["observationId"]],
        "ledgerSha256": p.sha(ledger_path),
        "elfSha256": app_sha,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for name in ("plan", "exercise", "standalone", "ledger"):
        parser.add_argument(name, type=Path)
    args = parser.parse_args()
    try:
        result = audit(args.plan, args.exercise, args.standalone, args.ledger)
    except (OSError, ValueError, TypeError, KeyError, IndexError, AttributeError, struct.error) as exc:
        print(json.dumps({"error": str(exc), "exit": 5}))
        return 5
    print(json.dumps({**result, "exit": 0}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
