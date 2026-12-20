"""Supplementary, standalone validation-only diagnostic trial.

The launcher pins this file and the parent independently verifies the
original inventory. Never award test, mutation, proof or release credit for
anything in the private pilot, including the successful sibling publication.
"""

from __future__ import annotations

import os
import re
import sys
import traceback
from pathlib import Path
from types import SimpleNamespace

HERE = Path(__file__).absolute().parent
sys.path[:0] = [str(HERE), str(HERE.parents[1] / "install-checks")]
import capture as cap
import proofs
from capture import compact, digest, direct, read, require, save, sha, snapshot
from proofs import grammar

AREA = cap.WORK / "validation-pilot"
CALLER = "tests/caller.rt"
UNIT = "policy/unit.json"
GENERATED = "app/src/witnesses.rt"
BASELINE = "examples/inventory/"
HELPER = "check_outside_stock"
GOAL = "dispatch-trial-requires-clause-stock"
# Captured verbatim in both native launches of gh-50594270485-1. The
# assignment shares a line with the exact failing natural comparison.
WITNESS = (
    "      -- The hypotheses hold, and the goal fails, where it asks for "
    "`Prim.Native.Nat.◌≤◌ known.args.n 1000000`, at `known.args.n` = `1000001`"
)
FORMULA = "⟦specs.ValidStock s⟧ where s = { a = args.n; b = 0; }"
GUARD = "      if-n-gt1000001 : { is : args.n ≤ 1000001; }"
NEED = f"      from Rattle.inventory.crate.needs use witnesses-{HELPER}-{GOAL}-goal"
MESSAGE = "`witnesses-check_outside_stock` has goals that its tactic doesn't prove"
ROSTER = [
    "inventory::witnesses::domain_witnesses",
    "inventory::witnesses::typed_boundary",
]
# The branch constraint makes the violating value unique. The test only
# calls the helper at that value. Do not execute it or change the contract.
APPEND = b"""
#[total]
fn check_outside_stock(n: u32) -> bool {
    if n > 1000001 { return false; }
    let trial = dispatch(Stock { a: n, b: 0 }, Command::Call_get_inventory(Candidate_get_inventory {
        closed: true, path_id: Field::Number(1),
    }));
    !trial.commit
}

#[test]
fn validation_precondition() {
    assert!(check_outside_stock(1000001));
}
"""
TARGET = "//app:inventory_test"


def extend(app, bundle):
    """Add one test and register it in the two isolated starter copies."""
    cap.verified_review()
    import pilots

    baseline = bundle / BASELINE
    old = direct(app / CALLER).read_bytes()
    require(
        old == direct(baseline / CALLER).read_bytes()
        and old.endswith(b"\n")
        and HELPER.encode() not in old
        and b"validation_precondition" not in old
        and read(app / UNIT) == read(baseline / UNIT) == {TARGET: ROSTER},
        "unexpected test predecessor",
    )
    for base in (app, baseline):
        pilots.replace_file(base / CALLER, old + APPEND)
        pilots.replace_json(
            base / UNIT,
            {TARGET: [*ROSTER, "inventory::witnesses::validation_precondition"]},
        )


def issue(parent):
    cap.verified_review()
    import pilots

    app, bundle, private = (
        AREA / name for name in ("work/project", "bundle", "private")
    )
    private.mkdir(mode=0o700)
    pilots.stage(parent, app, bundle)
    rules = read(bundle / cap.LOCAL_RULES)
    require(
        parent["rules"] == cap.LOCAL_RULES
        and rules["project"] == rules["publication"] == "inventory"
        and rules["baseline"] + "/" == BASELINE
        and rules["profile"] == "base"
        and rules["b15"] is False
        and min(rules["required"]) > 1000
        and pilots.controls(rules, bundle) == [],
        "not the standalone inventory operator",
    )
    extend(app, bundle)
    plan = parent | {
        "application": str(app),
        "bundle": str(bundle),
        "private": str(private),
        "reviewed": snapshot(app),
        "bundleFiles": snapshot(bundle),
    }
    for field, prefix in [("reviewed", ""), ("bundleFiles", BASELINE)]:
        before, after = parent[field], plan[field]
        require(
            before.keys() == after.keys()
            and {k for k in before if before[k] != after[k]}
            == {prefix + CALLER, prefix + UNIT},
            "fixture changed more than one test and its roster entry",
        )
    for folder, _, _ in os.walk(bundle, topdown=False):
        Path(folder).chmod(0o500)
    authority = AREA / "authority.json"
    save(authority, plan)
    pin = sha(authority)
    cap.put(AREA / "authority.sha256", (pin + "\n").encode())
    require(cap.issued(AREA) == plan, "grant drift")
    return SimpleNamespace(
        app=app,
        private=private,
        bundle=bundle,
        authority=authority,
        authority_sha=pin,
        plan=plan,
    )


def only(items, detail):
    return grammar.unique(items, detail)


def failure(rows, name, nodes, sources, invocation):
    """Require a single failing native test action and all ordinary siblings.

    The distribution replay reader distinguishes a successful proof and a
    failed production theorem. Neither describes a validation-only failure.
    Consume its graph and hash primitives, checking this third case here.
    """
    binary = proofs.BIN + "app/" + name
    failed = binary + ".tests.theorem"
    require(
        invocation["elfSha256"] is None
        and invocation["failed"].keys() == {failed}
        and invocation["failed"][failed]["target"] == "//app:" + name + ".tests",
        "BEP did not reject only the test theorem",
    )
    remaining = set(nodes)
    produced, uses, starts = {}, {}, {}
    seen = set()
    for row in rows:
        key = only(
            (p for p in row["listedOutputs"] if p in remaining), "required action"
        )
        remaining.remove(key)
        node = nodes[key]
        phase = node["phase"]
        grammar.check_environment(row["environmentVariables"], phase)
        starts[key] = start = proofs.timestamp(row["metrics"]["startTime"])
        rejected = key == failed
        require(
            row["targetLabel"] == node["owner"]
            and row["mnemonic"] == phase
            and row["commandArgs"] == node["args"]
            and sorted(row["listedOutputs"]) == sorted(node["outputs"])
            and row["cacheHit"] is False
            and row["runner"] in proofs.SANDBOXES
            and proofs.timestamp(invocation["start"])
            <= start
            <= proofs.timestamp(invocation["finish"])
            and type(row["exitCode"]) is int
            and row["exitCode"] == int(rejected)
            and row["status"] == ("NON_ZERO_EXIT" if rejected else ""),
            f"missing, cached, substituted or differently failing execution {key}",
        )
        expected = node["outputs"]
        if rejected:
            detail = invocation["failed"][failed]
            require(
                phase == "RattleTheorem"
                and node["owner"] == detail["target"]
                and abs((proofs.timestamp(detail["start"]) - start).total_seconds())
                < 0.001,
                "different failed theorem action",
            )
            expected = {p: tree for p, tree in expected.items() if tree}
        out = proofs.files(row["actualOutputs"], expected)
        for path, tree in expected.items():
            if not tree:
                require(path not in produced, "duplicate output")
                produced[path] = (out[path], start)
        logic = grammar.flags(node["args"], "--checked-logic")
        if logic:
            tree = only(logic, "checked logic")
            require(
                grammar.tree_digest(row["inputs"], tree)
                == proofs.LIB["logic.json"][tree]
                and grammar.logic_sources(row["inputs"])
                == proofs.LIB["logic-sources.json"][tree],
                "different logic dependency",
            )
        uses[key] = {}
        for path, value in proofs.files(row["inputs"], node["inputs"]).items():
            if path in sources:
                require(sources[path] == value, f"source changed {path}")
                seen.add(path)
            elif path in proofs.EXTERNAL:
                require(
                    proofs.EXTERNAL[path] == value,
                    f"compiler or library changed {path}",
                )
            elif logic and path.startswith(("external/", tree + "/")):
                continue
            else:
                require(
                    path.startswith((proofs.BIN + "app/", proofs.BIN + "runtime/")),
                    "foreign artifact",
                )
                uses[key][path] = value
    require(
        not remaining
        and seen == {p for p in sources if not p.endswith("/BUILD.bazel")},
        "incomplete build",
    )
    for key, dependencies in uses.items():
        for path, value in dependencies.items():
            require(
                path in produced
                and produced[path][0] == value
                and produced[path][1] <= starts[key],
                f"unproven edge {path} to {key}",
            )
    verdict = binary + ".verdict"
    theorem = binary + ".theorem"
    require(
        failed not in produced
        and theorem in uses[verdict]
        and verdict in uses[binary]
        and produced[binary][0] == produced[verdict][0],
        "unrelated siblings or publication mismatch",
    )
    return {
        "invocation": invocation["id"],
        "actions": len(nodes),
        "failed": failed,
        "theoremSha256": produced[theorem][0],
        "verdictSha256": produced[verdict][0],
        "siblingPublishSha256": produced[binary][0],
    }


def program(link, name, root, remote):
    sources = {
        f"{area}/{key}": pin
        for area, files in read(link / "inputs.json").items()
        for key, pin in files.items()
    }
    nodes = proofs.graph(read(link / "program.json"), name)
    proofs.linked(nodes, name, sources)
    invocation = proofs.events(link / "program", name, root, remote / "program", True)
    return failure(
        proofs.logs(link / "program/spawns.json"), name, nodes, sources, invocation
    )


def launcher(folder, root, remote, target, uid, status):
    trial = target.endswith(".dev")
    invocation = read(folder / "launch.command.json")
    metrics = read(folder / "launch.metrics.json")
    expected = [
        "bazel",
        "--nosystem_rc",
        "--nohome_rc",
        "--batch",
        "run" if trial else "build",
        "--define",
        "checked=off",
        "--lockfile_mode=error",
        "--jobs=4",
        f"--disk_cache={root.parent}/upstream-cache",
        f"--invocation_id={uid}",
        f"--execution_log_json_file={remote}/spawns.json",
        f"--build_event_json_file={remote}/events.jsonl",
    ]
    if trial:
        expected += ["--color=no", "--curses=no", "--noshow_progress"]
    require(
        re.fullmatch(r"[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}", uid)
        and invocation["cwd"] == str(root)
        and invocation["stdinSha256"] is None
        and invocation["argv"] == [*expected, target]
        and metrics["timeout"] is False
        and type(metrics["exitCode"]) is int
        and metrics["exitCode"] == status
        and direct(folder / "launch.exit").read_bytes() == f"{status}\n".encode()
        and metrics["logSha256"] == sha(folder / "launch.log")
        and metrics["stdoutSha256"] == (sha(folder / "stdout") if trial else None),
        f"unrelated, timed out or malformed launcher record {target}",
    )


def development(link, root, remote, name, index):
    # The BEP success here concerns the script. Its actual run is attested
    # separately by stdout, stderr, the launcher metrics and its exit.
    import base64

    local = f"dev/{index}"
    folder = link / local
    suffix = ".tests.dev" if index else ".dev"
    target = "//app:" + name + suffix
    attempt = read(folder / "attempt.json")
    uid = attempt["invocationId"]
    launcher(folder, root, remote / local, target, uid, index)
    records = [
        cap.decode(line)
        for line in direct(folder / "events.jsonl").read_text().splitlines()
    ]
    start = only((r["started"] for r in records if "started" in r), "trial start")
    done = only((r for r in records if "completed" in r), "trial target")
    finish = only(
        (r["finished"] for r in records if "finished" in r), "trial completion"
    )
    command = only(
        (
            r["structuredCommandLine"]
            for r in records
            if r.get("structuredCommandLine", {}).get("commandLineLabel") == "canonical"
        ),
        "canonical trial command",
    )
    for key, args in [("command", ["run"]), ("residual", [target])]:
        section = only(
            (s for s in command["sections"] if s["sectionLabel"] == key), key
        )
        require(section["chunkList"]["chunk"] == args, "wrong development command")
    request = only(
        (r["execRequest"] for r in records if "execRequest" in r), "trial exec"
    )
    argv = [base64.b64decode(v, validate=True).decode() for v in request["argv"]]
    require(
        start["uuid"] == uid
        and start["command"] == "run"
        and start["workspaceDirectory"] == start["workingDirectory"] == str(root)
        and start["buildToolVersion"] == "9.3.1"
        and done["id"]["targetCompleted"]["label"] == target
        and done["completed"]["success"] is True
        and finish["overallSuccess"] is True
        and finish["exitCode"] == {"name": "SUCCESS"}
        and records[-1]["lastMessage"] is True
        and not any("aborted" in r or "action" in r for r in records)
        and request["shouldExec"] is True
        and len(argv) == 3
        and argv[:2] == ["/bin/bash", "-c"]
        and argv[-1].startswith(f"{root.parent}/home/.cache/bazel/")
        and argv[-1].endswith("/execroot/_main/" + proofs.BIN + "app/" + name + suffix)
        and re.fullmatch("[a-zA-Z0-9/_+.-]+", argv[-1])
        and base64.b64decode(request["workingDirectory"], validate=True).decode()
        == argv[-1] + ".runfiles/_main",
        "BEP launch did not correspond to the required trial script",
    )
    # The second launcher can reuse all build prerequisites. Its exec is
    # mandatory even then. No strict proof or verdict action may appear.
    for row in proofs.logs(folder / "spawns.json"):
        require(
            row["exitCode"] == 0
            and row["mnemonic"]
            not in {
                "RattleTheorem",
                "RattleVerdict",
                "RattlePublish",
            },
            "unrelated development spawn",
        )
    stdout = direct(folder / "stdout").read_text()
    log = direct(folder / "launch.log").read_text()
    info = "INFO: Running command line: "
    require(
        attempt["only"] is None
        and attempt["timeout"] is False
        and attempt["truncated"] is False
        and attempt["reported"]
        == attempt["emitted"]
        == attempt["exitCode"]
        == len(attempt["diagnostics"])
        == index
        and attempt["logRef"] == f"{local}/launch.log"
        and attempt["stdoutRef"] == f"{local}/stdout"
        and [line for line in log.splitlines() if line.startswith(info)]
        == [info + "bazel-bin/app/" + name + suffix]
        and "INFO: Build completed successfully" in log
        and not any(line.startswith(("ERROR:", "FAILED:")) for line in log.splitlines())
        and (index == 1 or "\nerror:" not in log)
        and stdout
        == (
            ""
            if index
            else f"{name} passes its trial. Only a build checks the rest, and gives a verdict.\n"
        ),
        "missing trial launch or unexpected native outcome",
    )
    return attempt


def position(text, fragment):
    return only(
        (i for i, line in enumerate(text.splitlines(), 1) if fragment in line), fragment
    )


def span(path, line):
    return {
        "path": path,
        "line": line,
        "column": 1,
        "endLine": line + 1,
        "endColumn": 1,
    }


def obligation(contract, generated_spec, main):
    """Bind the witness directly to the protected definition and real callee."""
    clause = "ValidStock s = (s.a ≤ 1000000) × (s.b ≤ 1000000)"
    dispatch = "pub fn dispatch(s: Stock, cmd: Command) -> Transition"
    require(
        contract.splitlines().count(clause) == 1
        and generated_spec.count(contract) == 1
        and generated_spec.splitlines().count(clause) == 1
        and main.splitlines().count(dispatch) == 1
        and f"#[total]\n{dispatch}\n    requires stock {{ specs.ValidStock s }}\n" in main,
        "unbound dispatcher stock precondition",
    )


def witness(diagnostic, log, caller, generated, ref):
    require(
        caller.endswith(APPEND.decode()) and generated.endswith(caller),
        "unmeasured test source",
    )
    call = "let trial = dispatch(Stock { a: n, b: 0 }"
    user_line = position(caller, call)
    call_line = position(generated, call)
    declaration = position(generated, f"fn {HELPER}(")
    d = diagnostic
    require(
        d["phase"] == "proof"
        and d["code"] == "OPEN_GOAL"
        and d["severity"] == "error"
        and d["exit"] == 4
        and d["goal"] == GOAL
        and d["message"] == MESSAGE
        and d["operationId"] is None
        and d["propertyId"] is None
        and d["sourceSpan"] == span(CALLER, user_line)
        and d["generatedSpan"] == span(GENERATED, call_line)
        and d["logRef"] == ref,
        "failure does not locate the added test-only precondition",
    )
    detail, formula = d["facts"]
    # Native diagnostic gutters use the number of digits of the declaration.
    margin = " " * len(str(declaration))
    prefix = (
        f"error: {MESSAGE}\n{margin}--> {GENERATED}:{declaration}:1\n"
        f"{margin} |\n{declaration} | {generated.splitlines()[declaration - 1]}\n"
        f"{margin} | ^\n"
    )
    markers = [line for line in log.splitlines() if line.lstrip().startswith("goal ")]
    require(
        formula == FORMULA
        and markers == [f"    goal {GOAL}, line {call_line} : {formula}"]
        and [line for line in log.splitlines() if line.startswith("error:")]
        == ["error: " + MESSAGE]
        and detail.startswith(prefix)
        and log.count(detail) == 1
        and f"{GUARD}\n{markers[0]}\n" in detail
        and [
            line
            for line in log.splitlines()
            if "`known.args." in line or "The hypotheses hold" in line
        ]
        == [WITNESS]
        and f"the goal does not follow.\n{WITNESS}\n" in detail
        and detail.splitlines().count(NEED) == 1,
        "missing or conflicting counterexample in native output",
    )


def reply(record, command):
    value = cap.decode(record["stdout"])
    require(
        record["status"] == value["exit"] == 4
        and value["command"] == command
        and value["projectId"] == "inventory"
        and value["result"] == "REJECTED"
        and value["freshness"] == "CURRENT"
        and value["complete"] is not True
        and all(value[k] is None for k in ("proof", "sha256", "elf", "decision"))
        and len(value["diagnostics"]) == 1,
        f"missing validation-only rejection at exit 4 under {command}",
    )
    return value


def verify(profile, command, record):
    answer = reply(record, command)
    run_id = cap.identifier(answer["runId"])
    directory = profile.app / "out" / run_id
    anchor = read(profile.private / "records" / f"{run_id}.json")
    state = read(directory / "state.json")
    inputs = digest(compact(state["inputs"]))
    captured = [
        cap.decode(line)
        for line in direct(directory / "diagnostics.jsonl").read_text().splitlines()
    ]
    receipt = read(
        directory / "commands" / (cap.identifier(answer["invocationId"]) + ".json")
    )
    expected_source = digest(
        compact(
            [
                "inventory",
                "base",
                profile.plan["reviewed"],
                profile.plan["bundleFiles"],
                profile.plan["revision"],
                profile.plan["cliSha256"],
            ]
        )
    )
    require(
        anchor["files"] == snapshot(directory)
        and anchor["runId"] == state["runId"] == receipt["runId"] == run_id
        and anchor["sourceId"]
        == state["sourceId"]
        == receipt["source"]
        == answer["snapshot"]
        and answer["snapshot"] == expected_source
        and receipt["invocation"] == answer["invocationId"]
        and anchor["inputsSha256"] == inputs == receipt["inputs"]
        and anchor["project"] == state["project"] == "inventory"
        and receipt["command"] == command
        and receipt["exit"] == 4
        and state["revision"] == profile.plan["revision"]
        and state["inputs"] == state["after"]
        and snapshot(directory / "source") == profile.plan["reviewed"]
        and state["inputs"]["project/" + CALLER] == profile.plan["reviewed"][CALLER]
        and snapshot(directory / "generated") == state["generated"]
        and state["inputs"]["generated/" + GENERATED] == state["generated"][GENERATED]
        and state["diagnostics"] == captured == answer["diagnostics"]
        and state["proof"] is None
        and not state["tests"]
        and not state["mutations"]
        and state["verifiedTests"] is state["verifiedMutations"] is False
        and not (directory / "bin").exists(),
        "unsealed rejection, inconsistent source identity or accidental eligibility",
    )
    dev = command == "check"
    stage = "check" if dev else "build"
    request = read(directory / stage / "request.json")
    link = directory / stage / "link"
    root = Path(request["root"])
    tree = read(link / "inputs.json")
    require(
        root.parent.parent == profile.private
        and root.name == "module"
        and request["link"] == str(link)
        and request["compiler"] == proofs.PIN["compilerSha256"]
        and request["cache"] == proofs.PIN["cacheSha256"]
        and request["profile"] == "base"
        and request["project"] == request["name"] == "inventory"
        and request["revision"] == state["revision"]
        and request["runId"] == run_id
        and request["before"] == inputs
        and request["generated"] == digest(compact(state["generated"]))
        and request["source"] == digest(compact(tree))
        and tree
        == {
            "app": snapshot(directory / "generated/app"),
            "runtime": snapshot(profile.bundle / "runtime"),
        }
        and read(directory / stage / "after.json")
        == {
            "runId": run_id,
            "inputs": inputs,
            "source": request["source"],
        }
        and not (link / "products").exists(),
        "unrelated request, changed compiler inputs or usable product",
    )
    ref = "check/link/dev/1/launch.log" if dev else "build/link/program/launch.log"
    problem = captured[0]
    obligation(
        direct(directory / "source/specs/Contract.antt").read_text(),
        direct(directory / "generated/app/specs/Lib.antt").read_text(),
        direct(directory / "generated/app/src/main.rt").read_text(),
    )
    witness(
        problem,
        direct(directory / ref).read_text(),
        direct(directory / "source" / CALLER).read_text(),
        direct(directory / "generated" / GENERATED).read_text(),
        ref,
    )
    if dev:
        attempts = [development(link, root, link, "inventory", i) for i in (0, 1)]
        actual = answer["data"]["development"]
        require(
            actual["status"] == "OPEN"
            and actual["phase"] == "proof"
            and actual["attempts"] == attempts[:1]
            and actual["validationAttempts"] == attempts[1:]
            and actual["diagnostics"] == attempts[1]["diagnostics"]
            and actual["diagnostics"][0]["details"] == problem["facts"][0]
            and actual["diagnostics"][0]["goals"][0]["statement"] == problem["facts"][1]
            and {p.name for p in (link / "dev").iterdir()} == {"0", "1"}
            and not (link / "program").exists(),
            "development output or attribution changed",
        )
        launches = [a["invocationId"] for a in attempts]
        observation = {"trialIds": launches}
    else:
        rejection = read(directory / "build/rejection.json")
        require(
            rejection["stage"] == "program"
            and rejection["timeout"] is False
            and rejection["exitCode"] == 1
            and rejection["log"] == "program/launch.log",
            "different strict rejection",
        )
        siblings = program(link, "inventory", root, link)
        launcher(
            link / "program",
            root,
            link / "program",
            "//app:inventory",
            siblings["invocation"],
            1,
        )
        observation = {"siblings": siblings}
    return observation | {
        "command": command,
        "runId": run_id,
        "sourceId": state["sourceId"],
        "inputsSha256": inputs,
        "requestSha256": sha(directory / stage / "request.json"),
        "logRef": ref,
        "logSha256": sha(directory / ref),
        "diagnosticsSha256": sha(directory / "diagnostics.jsonl"),
        "goal": problem["goal"],
        "counterexample": WITNESS.strip(),
        "sourceSpan": problem["sourceSpan"],
        "generatedSpan": problem["generatedSpan"],
        "exit": answer["exit"],
        "proof": None,
        "elf": None,
    }


def exercise(pin):
    require(
        pin == sha(HERE / "validation.py"), "different pilot than the workflow reviewed"
    )
    summary = read(cap.WORK / "evidence/cli/summary.json")
    require(
        summary["status"] == "PASS" and summary["scope"] == "standalone",
        "missing parent",
    )
    original = cap.baseline("inventory", summary["application"])
    _, template, parent, anchor = original
    require(
        summary["sha256"] == parent["proof"]["identity"],
        "different baseline publication",
    )
    profile = issue(template)
    scope = {
        "scope": "SUPPLEMENTAL_DIAGNOSTIC_ONLY",
        "releaseEligible": False,
        "revision": profile.plan["revision"],
        "controllerRun": summary["runId"],
        "parent": summary["application"],
        "parentInputsSha256": anchor["inputsSha256"],
        "parentPublicationSha256": summary["sha256"],
        "pilotSha256": pin,
        "grantSha256": profile.authority_sha,
        "cliSha256": profile.plan["cliSha256"],
        "testSha256": profile.plan["reviewed"][CALLER],
        "testRosterSha256": profile.plan["reviewed"][UNIT],
    }
    save(AREA / "scope.json", scope)
    observed = {}
    for command, args in [("check", []), ("prove", ["--strict"])]:
        require(cap.issued(AREA) == profile.plan, "fixture drift")
        observed[command] = cap.invoke(
            profile,
            {
                "argv": [str(cap.BIN), command, *args, "--json"],
                "cwd": str(profile.app),
                "envRunId": None,
            },
            AREA / "calls" / command,
        )
    require(
        cap.issued(AREA) == profile.plan
        and cap.baseline("inventory", summary["application"]) == original,
        "changed pilot or original baseline",
    )
    checks, errors = {}, []
    for command, record in observed.items():
        try:
            checks[command] = verify(profile, command, record)
            save(AREA / (command + ".json"), checks[command])
        except (ValueError, KeyError, TypeError, IndexError, OSError):
            cap.put(AREA / (command + ".failure.log"), traceback.format_exc().encode())
            errors.append(command)
    require(not errors, f"validation diagnostic failed at {errors}")
    check, prove = checks["check"], checks["prove"]
    require(
        {p.name for p in (profile.app / "out").iterdir()}
        >= {check["runId"], prove["runId"]}
        and len({scope["parent"], check["runId"], prove["runId"]}) == 3
        and len({*check["trialIds"], prove["siblings"]["invocation"]}) == 3
        and check["sourceId"] != parent["sourceId"]
        and all(
            check[k] == prove[k]
            for k in ("sourceId", "inputsSha256", "sourceSpan", "generatedSpan")
        ),
        "commands do not independently reject the same test addition",
    )
    return scope | {"observations": checks, "outcome": "EXPECTED_REJECTIONS"}


if __name__ == "__main__":
    os.umask(0o077)
    AREA.mkdir(mode=0o700)
    try:
        require(len(sys.argv) == 2, "one externally reviewed file pin required")
        result = exercise(sys.argv[1])
        save(AREA / "observation.json", result)
        print(compact(result).decode(), flush=True)
    except BaseException:
        cap.put(AREA / "failure.log", traceback.format_exc().encode())
        raise
