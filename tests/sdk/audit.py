"""Cross-check SDK captures with independent, lossless exec and verified action records."""

import argparse
import json
import re
import sys
from pathlib import Path

if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import probes as p
else:
    from . import probes as p

BOUND = {"dev", "edited", "build", "prove", "repeat", "repaired"}
PYTHON = re.compile(r"(?:pythonw?|pypy)(?:[\d.]+[dtm]?)?", re.IGNORECASE)


def checksum(value):
    p.require(isinstance(value, str) and re.fullmatch("[0-9a-f]{64}", value), "missing SHA-256")
    return value


def approved_helper(event, label, root_pid, helpers):
    """Only separate reviewed scripts are allowed. Never accept python -c or -m."""
    argv = event["argv"]
    if event["kind"] != "python" and not any(PYTHON.fullmatch(Path(v).name) for v in (event["exe"], argv[0])):
        return
    p.require(event["pid"] != root_pid, "CLI replaced itself with Python")
    rest = argv[1:]
    while rest and re.fullmatch(r"-[IBSEsu]+", rest[0]):
        rest = rest[1:]
    p.require(rest and not rest[0].startswith("-"), "Python inline, module or interactive invocation")
    entry = {
        "command": label,
        "interpreterSha256": event["sha256"],
        "scriptSha256": checksum(event["scriptSha256"]),
        "script": rest[0],
    }
    p.require(entry in helpers, f"unapproved Python helper in {label}")


def launches(step, image, records, helpers):
    name, pid = step["name"], step["pid"]
    p.require(
        records
        and records[0]["pid"] == pid
        and records[0]["argv"] == step["argv"]
        and records[0]["sha256"] == image
        and records[0]["kind"] == "native",
        f"missing direct native execution for {name}",
    )
    seen_live = False
    for event in records:
        checksum(event["sha256"])
        p.require(
            event["rootPid"] == pid and step["startNs"] <= event["atNs"] <= step["finishNs"],
            f"incorrect launch attribution for {name}",
        )
        approved_helper(event, name, pid, helpers)
        if "live" in step and (event["pid"], event["sha256"]) == (
            step["live"]["pid"],
            step["live"]["sha256"],
        ):
            seen_live = True
    p.require("live" not in step or seen_live, "missing live ELF execution")


def check_files(folder, records, required):
    p.require(set(required) <= records.keys(), "missing controller artifacts")
    for record in records.values():
        path = p.local(folder, record["file"])
        p.require(
            path.is_file() and path.stat().st_size and p.sha(path) == record["sha256"],
            "missing or altered controller artifact",
        )


def actions(folder, steps, links):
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
        failure["goal"] == steps["broken"]["goal"]
        and failure["proofRejected"] is True
        and failure["inputsSha256"] == steps["broken"]["inputsSha256"]
        and type(failure["publicationCount"]) is int
        and failure["publicationCount"] == 0,
        "wrong proof rejection or publication after failure",
    )


def check_session(root, role, log, helpers):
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
        launches(step, session["binarySha256"], log["commands"][name], helpers)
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
    source, steps = check_session(sdk, "exercise", ledger["exercise"], plan.get("helpers", []))
    replay, other = check_session(standalone, "standalone", ledger["standalone"], [])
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
    for name in ("dev", "build", "prove", "broken"):
        p.require(
            any(e["sha256"] == compiler for e in ledger["exercise"]["commands"][name]),
            f"missing release compiler execution for {name}",
        )
    apps = {s["live"]["sha256"] if "live" in s else s["elfSha256"] for s in (steps[n] for n in BOUND)}
    for name in ("stale-receipt", "stale-devElf"):
        events = ledger["exercise"]["commands"][name]
        p.require(all(e["sha256"] not in apps for e in events), "dev launched a mismatched application")
    actions(ledger_path.parent, steps, ledger["actions"])
    return {
        "scope": "SDK rehearsal cross-check",
        "sessions": [source["session"], replay["session"]],
        "commands": len(steps) + 1,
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
    except (OSError, ValueError, TypeError, KeyError, IndexError, AttributeError) as exc:
        print(json.dumps({"error": str(exc), "exit": 5}))
        return 5
    print(json.dumps({**result, "exit": 0}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
