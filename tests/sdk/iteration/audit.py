"""Recompute one or all iteration measurements. Never launches any archived program."""

import argparse
import sys
from pathlib import Path

HERE = Path(__file__).absolute().parent
REPO = HERE.parents[2]
sys.path[:0] = [
    str(HERE),
    str(HERE.parent / "developer"),
    str(HERE.parent),
    str(HERE.parents[1]),
    str(REPO / "toolchain/install-checks"),
]

import ledger
import proofs
from action_review import generated_sources, stage
from authorizations import once
from domain import INTENT
from fixtures import Fixtures
from limits import SUITES
from observe import Clock
from probes import require, sha
from scenarios import Exercise
from subjects import checksum, direct, encode, files, identity, local, read, token
from worker_review import records

REQUIREMENTS = "21e8e02827ae24c2cceb629e982bbc6915b77b4ea568df4b34a890c349403fc9"


def scripts():
    names = ["fixtures", "limits", "observe", "scenarios", "run", "domain"]
    paths = [HERE / (name + ".py") for name in names]
    paths.extend(
        HERE.parent / "developer" / (name + ".py")
        for name in ("capture", "cases", "jobs", "subjects")
    )
    paths.append(HERE.parent / "probes.py")
    return {path.name: sha(path) for path in paths}


def verdict(measured):
    if measured["ambiguous"]:
        return "INCONCLUSIVE"
    if measured["overBudget"]:
        return "OVER_BUDGET"
    return "OBSERVED"


def check_context(observation, fixture, modules, suite, pin, root):
    host = observation["host"]
    require(
        observation["format"] == "proven.iteration.observation.v1"
        and observation["suite"] == suite
        and observation["status"] in ("OBSERVED", "OVER_BUDGET", "INCONCLUSIVE")
        and observation["planSha256"] == pin
        and observation["session"] == fixture.session
        and observation["release"] == fixture.release
        and observation["compilerSha256"] == fixture.compiler
        and observation["upstreamCacheFilesSha256"] == identity(fixture.upstream)
        and observation["operatorFiles"] == modules
        and identity(modules) == fixture.oracle
        and observation["documents"]
        == fixture.documents
        == files(local(root, "documents"))
        and observation["initial"] == {"guest": {}, "private": {}}
        and observation["startedUtcNs"] < observation["finishedUtcNs"]
        and observation["startedNs"] < observation["finishedNs"]
        and host["clock"] == "CLOCK_MONOTONIC"
        and host["tracerPid"] == 0
        and host["machine"][0] == "Linux"
        and host["machine"][4] == "x86_64"
        and host["interfaces"] == [[1, "lo"]]
        and {
            "avx",
            "avx2",
            "bmi1",
            "bmi2",
            "f16c",
            "fma",
            "movbe",
            "abm",
            "sse4_2",
            "popcnt",
            "cx16",
            "lahf_lm",
        }
        <= set(host["flags"].split()),
        "different collection, release, initial conditions, machine or observations",
    )


def raw_records(clock, session):
    expected = {"session.json", "measured.json", "events.jsonl", "documents"}
    saved = {}
    folders = {}
    for index, event in enumerate(clock.records):
        op = event["action"]
        obs = event["observation"]
        require(
            set(event) == {"action", "observation", "index"}
            and type(event["index"]) is int
            and event["index"] == index
            and session["startedNs"] <= obs["atNs"] <= session["finishedNs"],
            "unrelated or unbounded reading",
        )
        kind = op["kind"]
        if kind in ("spawn", "listen"):
            name = op["name"]
            require(name not in folders, "unexpected duplicate process")
            folders[name] = {"stderr"} if kind == "spawn" else {"stderr", "stdout"}
        if kind == "frame":
            folders[op["process"]].add(op["name"] + ".output")
        if kind == "save":
            require(op["to"] not in saved, "duplicate save")
            expected.add(op["to"] + ".window.json")
            saved[op["to"]] = obs["utcNs"]
        if kind == "http":
            name, slot = op["folder"].split("/")
            probe = folders.setdefault(name, set())
            require(slot not in probe, "duplicate probe slot")
            probe.add(slot)
    expected.update(folders)
    require(
        expected == {p.name for p in clock.root.iterdir()}
        and all(
            {p.name for p in local(clock.root, name).iterdir()} == paths
            for name, paths in folders.items()
        ),
        "extra or missing result records",
    )
    return saved


def summarize(run, window, bracket, row, link):
    state = read(direct(run, "state.json"), row["stateSha256"])
    proof = link.get("verification")
    good = window["view"] != "broken"
    if good:
        require(
            proof["outcome"]["fullProgram"] is True
            and proof["outcome"]["verdictExecuted"] is True
            and proof["outcome"]["publishExecuted"] is True
            and proof["artifacts"]["verdict"]["sha256"]
            == proof["artifacts"]["published"]["sha256"]
            == window["elfSha256"]
            and row["wire"],
            "incomplete production proof",
        )
    else:
        require(
            not row["wire"]
            and state["proof"] is None
            and (
                proof["outcome"]["proofRejected"] is True
                if proof
                else link["diagnostic"]["targets"][0]["exit"] == 1
            ),
            "no actual rejected verification",
        )
    return {
        **window,
        "upperNs": bracket["upperNs"],
        "snapshot": row["snapshot"],
        "inputsSha256": row["inputsSha256"],
        "stateSha256": row["stateSha256"],
        "dependenciesSha256": identity(
            {k: v for k, v in state["inputs"].items() if not k.startswith("project/")}
        ),
        "actionsSha256": identity(link),
        "proofSha256": proof["artifacts"]["publication"]["sha256"] if good else None,
        "verdictSha256": proof["artifacts"]["verdict"]["sha256"] if good else None,
        "publicationSha256": proof["artifacts"]["published"]["sha256"]
        if good
        else None,
        "wireSha256": identity(row["wire"]) if good else None,
    }


def audit_one(ns, suite, fixture, seen):
    suffix = suite if ns.suite == "all" else ""
    state, raw = ns.state / suffix, ns.out / suffix
    require(
        raw.resolve(strict=True) == raw and state.resolve(strict=True) == state,
        "indirect guest tree",
    )
    session_file = direct(raw, "session.json")
    session = read(session_file)
    check_context(session, fixture, scripts(), suite, ns.plan_sha256, raw)
    clock = Clock(raw, fixture)
    app = local(state, "guest/my-api")
    measured = Exercise(clock, app, suite).measure()
    require(
        encode(measured)
        == encode(read(direct(raw, "measured.json"), session["measuredSha256"]))
        and measured["eventsSha256"] == session["eventsSha256"]
        and verdict(measured) == session["status"],
        "different observed and replayed latency",
    )
    starts = raw_records(clock, session)
    links = {}
    release = {**fixture.release, "source": {"revision": fixture.revision}}
    for window in measured["windows"]:
        key = token(window["runId"])
        once(seen, key)
        view = window["view"]
        item = measured["runs"][key]
        run = local(app, "out/" + key)
        current = read(direct(run, "state.json"), item["stateSha256"])
        emitted = generated_sources(run, fixture, view)
        scope = ledger.compare_world(
            current, key, release, fixture.bundle, fixture.sources[view], emitted
        )
        require(
            scope["project"] == fixture.name
            and scope["profile"] == "general-v1"
            and current["sourceId"] == item["snapshot"]
            and scope["inputs"] == item["inputsSha256"],
            "unauthorized application identity",
        )
        links[key] = stage(
            run, fixture, scope, current, item, seen, window["elapsedNs"], starts[view]
        )
    coverage = records(measured, app, raw, fixture, links, seen)
    windows = []
    for window, bracket in zip(measured["windows"], measured["brackets"], strict=True):
        key = window["runId"]
        windows.append(
            summarize(
                local(app, "out/" + key),
                window,
                bracket,
                measured["runs"][key],
                links[key],
            )
        )
    return {
        "criterion": SUITES[suite][0],
        "project": fixture.name,
        "publication": fixture.publication,
        "status": session["status"],
        "sessionSha256": sha(session_file),
        "eventsSha256": session["eventsSha256"],
        "measuredSha256": session["measuredSha256"],
        "setupNs": measured["setupNs"],
        "checkerRecords": coverage,
        "windows": windows,
    }


def audit(ns):
    require(
        sha(REPO / "docs/POC-ITERATION-SCOPE.md") == REQUIREMENTS
        and sha(REPO / "docs/reviews/iteration-intent.md") == INTENT,
        "unreviewed measurement requirements or intent",
    )
    require(
        bool(ns.manifest) == bool(ns.manifest_sha256),
        "manifest and external pin required together",
    )
    for path in (ns.state, ns.out, ns.controls, ns.manifest, ns.sdk_lock):
        if path is not None:
            require(
                path.is_absolute() and path.resolve(strict=True) == path,
                "indirect archive input",
            )
    release = read(ns.manifest, ns.manifest_sha256) if ns.manifest else None
    seen = set()
    suites = {}
    for suite in SUITES if ns.suite == "all" else (ns.suite,):
        raw = ns.out / suite if ns.suite == "all" else ns.out
        fixture = Fixtures(
            ns.controls,
            ns.plan_sha256,
            ns.sdk_lock,
            local(raw, "documents"),
            "endpoint" if suite == "endpoint" else "domain",
        )
        require(
            fixture.resident == ns.resident_watcher
            and (not fixture.resident or ns.suite in ("domain", "endpoint"))
            and fixture.compiler == proofs.PIN["compilerSha256"]
            and fixture.bundle == ledger.share(read(ns.sdk_lock, fixture.lock))
            and (
                release is None
                or (
                    release["source"]["revision"] == fixture.revision
                    and release["cliSha256"] == fixture.cli
                    and release["sdkLockSha256"] == fixture.lock
                )
            ),
            "different release or upstream toolchain",
        )
        suites[suite] = audit_one(ns, suite, fixture, seen)
    statuses = {r["status"] for r in suites.values()}
    status = (
        "INCONCLUSIVE"
        if "INCONCLUSIVE" in statuses
        else "OVER_BUDGET"
        if "OVER_BUDGET" in statuses
        else "OBSERVED"
    )
    return {
        "format": "proven.iteration.audit.v1",
        "requirementsSha256": REQUIREMENTS,
        "manifestSha256": ns.manifest_sha256,
        "session": fixture.session,
        "planSha256": ns.plan_sha256,
        **fixture.release,
        "compilerSha256": fixture.compiler,
        "status": status,
        "suites": suites,
    }


def main():
    if sys.argv[1:] == ["--oracle-sha256"]:
        print(identity(scripts()))
        return 0
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("state", "out", "controls", "sdk-lock"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--plan-sha256", type=checksum, required=True)
    parser.add_argument("--manifest", type=Path)
    parser.add_argument("--manifest-sha256", type=checksum)
    parser.add_argument("--suite", choices=(*SUITES, "all"), required=True)
    parser.add_argument("--resident-watcher", action="store_true")
    ns = parser.parse_args()
    try:
        record = audit(ns)
    except (
        OSError,
        ValueError,
        TypeError,
        IndexError,
        KeyError,
        AttributeError,
        RuntimeError,
        ImportError,
        ArithmeticError,
        StopIteration,
    ) as exc:
        print(
            f"Iteration replay refused ({type(exc).__name__}): {exc}", file=sys.stderr
        )
        return 6
    print(encode(record).decode())
    return {"INCONCLUSIVE": 6, "OVER_BUDGET": 5, "OBSERVED": 0}[record["status"]]


if __name__ == "__main__":
    sys.exit(main())
