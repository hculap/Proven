"""Read the installed pilot without executing any subject or guest module."""

import shutil
import sys
import uuid
from pathlib import Path

HERE = Path(__file__).absolute().parent
REPO = HERE.parents[2]
sys.path.insert(0, str(REPO / "toolchain/install-checks"))
from common import read, require, sha, tree

GRAPH = "d77cc1ff3b97e7aa3d39ac75813b084a77b7204465b991a277dd80ff4f8e1a16"
COMPILER = "f33002fbf311d44a0c1d4df229dbcbed5bdb06e401a992fb12f615fdc35747e0"
ROSTER = "9f07e1d82b1fdfce53d35194db7f548aaf8e9d2211cf3205237ae57de287d469"
PHASES = ("cold", "changed", "broken", "repair", "control")
PRIOR = {"changed": "cold", "broken": "changed", "repair": "changed"}


def profile(pin, folder, ticket):
    """Keep the original single-command baseline and its separate roster."""
    data = {
        "format": "proven.rattle-action.v1", "project": "hello", "releaseCredit": False,
        "driverSha256": pin, "rosterSha256": ROSTER,
        "compilerSha256": COMPILER, "graphSha256": GRAPH,
    }
    if ticket:
        from toolchain.iteration.loopback import ticket_profile as x
        require(x.ROSTER != ROSTER and COMPILER != x.COMPILER == sha(folder / "worker"),
                "wrong separately built compiler")
        data.update(format="proven.rattle-ticket.v2", rosterSha256=x.ROSTER,
                    compilerSha256=x.COMPILER, pristineSha256=COMPILER,
                    projectionSha256=x.PROJECTION)
    return data


def inputs(repo, driver, folder, *, ticket=False):
    built = repo / "out/build"
    image = built / "pilot-driver"
    pin = sha(image)
    spec = profile(pin, folder, ticket)
    require(
        (built / "evidence/driver.sha256").read_text() == pin + "\n"
        and image.stat().st_nlink == 1 and 0 < image.stat().st_size <= 32 << 20
        and sha(driver / "pilot.json") == spec["rosterSha256"],
        "unmeasured action image",
    )
    shutil.copyfile(image, folder / "observed")
    shutil.copyfile(driver / "pilot.json", folder / "pilot.json")
    require(sha(folder / "observed") == pin and sha(folder / "pilot.json") == spec["rosterSha256"],
            "changed pilot inputs")
    return spec


def retain(state, out):
    source = state / "actions/receipts"
    if not source.exists() or not list(source.rglob("*.json")):
        return
    before = tree(source)
    require(
        len(before) <= 94
        and all(key.endswith(".json") and (source / key).stat().st_size <= 8 << 20
                for key in before),
        "unexpected receipt tree",
    )
    destination = out / "actions"
    shutil.copytree(source, destination, copy_function=shutil.copyfile)
    require(before == tree(destination) == tree(source), "pilot receipt copy changed")


def review(raw, pin, plan):
    observed = read(raw / "findings.json")
    home = raw.parent / "actions"
    study = read(home / "study.json")
    ticket = "rattleTicket" in plan
    require(ticket != ("rattleAction" in plan) and "rustPeer" not in plan,
            "ambiguous compiler selection")
    controls = raw.parent / "controls"
    driver = sha(controls / "observed")
    spec = profile(driver, controls, ticket)
    require(plan["rattleTicket" if ticket else "rattleAction"] == spec, "unbound operator profile")
    roster = spec["rosterSha256"]
    table = read(controls / "pilot.json", roster)
    tickets = {}
    expected = [n for phase in PHASES for n in (phase + "-graph", phase)] + ["shutdown"]
    require(
        observed["commands"] == expected
        and observed["signed"] is False
        and observed["releaseCredit"] is study["releaseCredit"] is False
        and observed["format"] == study["format"] == spec["format"]
        and observed["planSha256"] == study["planSha256"] == pin
        and study["driverSha256"] == driver and study["rosterSha256"] == roster
        and observed["views"].keys() == study["history"].keys() == set(PHASES),
        "unexpected study",
    )
    history, seen, nonces = {}, set(), set()
    previous = None
    for phase in PHASES:
        detail, view = study["history"][phase], observed["views"][phase]
        records, command = home / phase, raw / phase
        accepted = read(records / "accepted.json", detail["receiptSha256"])
        graph = raw / (phase + "-graph")
        require(
            accepted["exit"] == detail["exit"] == int(phase == "broken")
            and accepted["phase"] == detail["phase"] == phase
            and accepted["releaseCredit"] is False
            and accepted["planSha256"] == pin and accepted["rosterSha256"] == roster
            and accepted["driverSha256"] == driver
            and accepted["graphSha256"] == sha(graph / "program.json") == GRAPH
            and accepted["commandSha256"] == sha(command / "command.json")
            and accepted["eventsSha256"] == sha(command / "events.jsonl")
            and accepted["spawnsSha256"] == sha(command / "spawns.json") == view["spawns"]
            and accepted["previousSha256"] == previous
            and accepted["build"] == detail["build"], "unrelated command evidence",
        )
        for field in ("build", "graph"):
            invocation = accepted[field]
            require(invocation not in seen and str(uuid.UUID(invocation, version=4)) == invocation,
                    "invalid or repeated action invocation")
            seen.add(invocation)
            folder = command if field == "build" else graph
            actual = read(folder / "command.json")
            require(
                actual["elapsedNs"] == view[field + "Ns"] and actual["exit"] == (
                    int(phase == "broken") if field == "build" else 0
                ) and "--invocation_id=" + invocation in actual["argv"],
                "different peer command",
            )
        actions = {r["action"]["argvSha256"]: r for r in table["views"][phase]["actions"] if r["action"]}
        require(actions.keys() == accepted["actions"].keys(), "missing measured action")
        supplied = []
        for key, details in actions.items():
            observation = read(records / (key + ".json"), accepted["actions"][key])
            hello, done = observation["hello"], observation["receipt"]
            nonce = hello["nonce"]
            require(
                hello["argvSha256"] == key and hello["planSha256"] == pin
                and nonce not in nonces and done["build"] == accepted["build"]
                and done["exit"] == details["exit"]
                and done["process"]["compilerSha256"] == spec["compilerSha256"]
                and 0 < observation["startNs"] < observation["endNs"],
                "wrong compiler receipt",
            )
            nonces.add(nonce)
            role = details["action"]["role"]
            if ticket:
                address = phase, role, key
                require(address not in tickets, "repeated action")
                tickets[address] = observation
            if phase in PRIOR and role:
                producer = study["history"][PRIOR[phase]]
                require(producer["exit"] == 0 and observation["seed"] == producer["seeds"][role],
                        "different prior seed")
                supplied.append(role)
            else:
                require(observation["seed"] is None, "unexpected seed")
        if phase == "broken":
            require(view["outputs"] == {} and not detail["seeds"], "failed build published")
        else:
            require(view["outputs"]["hello"] == view["outputs"]["hello.verdict"]
                    and all(accepted["products"][k][0] == v for k, v in view["outputs"].items()),
                    "wrong product bytes")
        history[phase] = {"actions": len(actions), "supplied": sorted(supplied), "code": detail["exit"]}
        previous = detail["receiptSha256"]
    require(
        previous == study["last"]
        and observed["views"]["cold"]["outputs"] != observed["views"]["changed"]["outputs"]
        == observed["views"]["repair"]["outputs"] == observed["views"]["control"]["outputs"],
        "repair and fresh control disagree",
    )
    extra = {}
    if ticket:
        from toolchain.iteration.loopback import ticket_review
        extra["ticketReview"] = ticket_review.replay(study, table, tickets, spec["compilerSha256"])
    return {**extra, "releaseCredit": False, "history": history, "planSha256": pin, "driverSha256": driver,
            "timesNs": {v: observed["views"][v]["elapsedNs"] for v in PHASES}}
