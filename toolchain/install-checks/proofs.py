"""Independent replay of raw Bazel proof and publication records for the two-crate SDK layout.

This reads the operator's pinned Bazel grammar and library hashes. There are no
imports of the shipping Rust host, acceptance logic, generator or application.
"""

import json
import re
import sys
from collections import defaultdict
from datetime import datetime
from functools import cache

from common import (
    REPO,
    canonical,
    checksum,
    direct,
    invalid,
    parse,
    read,
    require,
    sha,
    unique,
)

sys.path.insert(1, str(REPO))
from toolchain import actions as grammar

BIN = "bazel-out/k8-fastbuild/bin/"
STD = BIN + "external/rattle+/"
RATTLE = STD + "rattle"
RUNTIME = BIN + "runtime/runtime"
CLOSURE = [STD + f"library/{name}/{name}" for name in grammar.STDLIB]
SANDBOXES = {"processwrapper-sandbox", "linux-sandbox"}
PIN = read(REPO / "toolchain/library.lock.json")
LIB = PIN["library"]
EXTERNAL = {**LIB["proof-products.json"], **LIB["theorems.json"], RATTLE: PIN["compilerSha256"]}


def paths(items, resolve):
    keys = list(items)
    result = dict(map(resolve, keys))
    require(len(keys) == len(result), "overlapping artifact paths")
    return result


def roles(name):
    target = "//app:" + name
    binary = BIN + "app/" + name
    result = {}
    for owner, base in ((target, binary), ("//runtime:runtime", RUNTIME)):
        for phase, suffix in (("Theorem", ".theorem"), ("Bodies", ".rtb")):
            result[base + suffix] = (owner, "Rattle" + phase)
        result[base + ".tests.theorem"] = (owner + ".tests", "RattleTheorem")
    for phase, suffix in (("Contracts", ".contracts"), ("Typing", ".typing"), ("Interface", ".rti")):
        result[RUNTIME + suffix] = ("//runtime:runtime", "Rattle" + phase)
    result[binary + ".verdict"] = (target, "RattleVerdict")
    result[binary] = (target, "RattlePublish")
    return result


def graph(raw, name):
    """Expand actual aquery paths and dependencies. Keep dormant actions separate."""
    targets, fragments, groups, artifacts = (
        grammar.index(raw[k]) for k in ("targets", "pathFragments", "depSetOfFiles", "artifacts")
    )

    @cache
    def path(key):
        row = fragments[key]
        return (path(row["parentId"]) + "/" if row.get("parentId") else "") + row["label"]

    def artifact(key):
        row = artifacts[key]
        filename = path(row["pathFragmentId"])
        require(not filename.endswith(".verdict.axioms"), "unexpected axiom artifact")
        return filename, row.get("isTreeArtifact", False)

    @cache
    def contents(key):
        group = groups[key]
        result = frozenset(group.get("directArtifactIds", ()))
        return result.union(*(contents(child) for child in group.get("transitiveDepSetIds", ())))

    expected = roles(name)
    library_edges = {}
    configured = set()
    selected = {}
    keys = set()
    for node in raw["actions"]:
        phase = node["mnemonic"]
        if not phase.startswith("Rattle"):
            continue
        owner = targets[node["targetId"]]["label"]
        args = node["arguments"]
        key = node["actionKey"]
        require(
            key not in keys and phase != "RattleTake" and not node.get("paramFiles"),
            f"duplicate or substituted action {owner} {phase}",
        )
        keys.add(key)
        require(
            not any(
                a.split("=")[0] in grammar.BLOCKED or "checked.sh" in a or "/build/checked/" in a
                for a in args
            ),
            "unapproved proof flag or substitution",
        )
        env = node.get("environmentVariables", [])
        grammar.check_environment(env, phase)
        inputs = paths(frozenset().union(*(contents(i) for i in node.get("inputDepSetIds", ()))), artifact)
        outputs = paths(node["outputIds"], artifact)
        primary, is_tree = artifact(node["primaryOutputId"])
        require(
            primary in outputs and (phase == "RattlePublish" or RATTLE in inputs),
            f"malformed compiler or output {primary}",
        )
        if owner.startswith("@@rattle+//"):
            require(primary not in library_edges, "repeated upstream producer")
            library_edges[primary] = grammar.action_digest(
                owner, phase, [args, sorted(inputs.items()), sorted(outputs.items()), env]
            )
            continue
        require(
            not grammar.flags(args, "--unproved-module") and owner in {o for o, _ in expected.values()},
            f"unexpected local action {owner} {phase}",
        )
        if primary not in expected:
            # aquery also describes dormant object, MIR, interface and
            # test actions. No execution of these is accepted below.
            require(phase not in {"RattlePublish", "RattleVerdict"}, f"unexpected local output {primary}")
            continue
        require(
            (owner, phase) == expected[primary] and not is_tree and primary not in selected,
            "repeated or mislabelled local action",
        )
        configured.add(node["configurationId"])
        selected[primary] = {
            "owner": owner,
            "phase": phase,
            "args": args,
            "inputs": inputs,
            "outputs": outputs,
            "key": key,
        }
    require(library_edges == grammar.EDGES["rattle"], "upstream action graph changed")
    require(selected.keys() == expected.keys() and len(configured) == 1, "incomplete application graph")
    return selected


def modules(sources, root, kind):
    prefix = root + "/" + kind + "/"
    return sorted(k[len(prefix) :] + "=" + k for k in sources if k.startswith(prefix))


def linked(nodes, name, sources):
    """Require the actual typed bodies, theorem, runtime typing and verdict edges."""
    program = BIN + "app/" + name
    for primary, node in nodes.items():
        phase = node["phase"]
        args, inputs = node["args"], node["inputs"]
        if phase == "RattlePublish":
            require(
                args == ["/bin/bash", "-c", 'cp "$1" "$2"', "", program + ".verdict", program]
                and inputs == {program + ".verdict": False}
                and node["outputs"] == {program: False},
                "publish is not the unique verdict copy",
            )
            continue
        area = "app" if primary.startswith(program + ".") else "runtime"
        crate = name if area == "app" else "runtime"
        require(
            args[:4] == [RATTLE, phase[6:].lower(), "--crate-name", crate]
            and grammar.flags(args, "--output") == [primary]
            and ("--tests" in args) == primary.endswith(".tests.theorem")
            and grammar.flags(args, "--threads")
            == ["1" if phase in ("RattleBodies", "RattleInterface") else "12"],
            f"wrong invocation for {primary}",
        )
        if phase in ("RattleTheorem", "RattleBodies"):
            source = "app/src/main.rt" if area == "app" else "runtime/src/lib.rt"
            require(args[-1] == source and source in inputs, f"wrong source root {primary}")
            expected = {key for key in sources if key.startswith(area + "/src/")}
            actual = {key for key in inputs if key.startswith(area + "/src/")}
            require(expected == actual, "different executable sources")
        if phase == "RattleTheorem" and area == "app":
            require(
                sorted(grammar.flags(args, "--antt")) == modules(sources, area, "proofs")
                and sorted(grammar.flags(args, "--spec")) == modules(sources, area, "specs")
                and RUNTIME + ".contracts" in inputs
                and RUNTIME + ".rti" in inputs,
                "incomplete or different application theorem",
            )
        if phase == "RattleTyping":
            require(args[-1] == RUNTIME + ".theorem" and args[-1] in inputs, "unproved runtime typing")
        if phase == "RattleVerdict":
            bodies = [key + ".rtb" for key in [*CLOSURE, RUNTIME, program]]
            proved = [key + ".theorem" for key in CLOSURE] + [RUNTIME + ".typing", program + ".theorem"]
            require(
                grammar.flags(args, "--bodies") == bodies
                and args[-len(proved) :] == proved
                and {*bodies, *proved} <= inputs.keys(),
                "partial program verdict",
            )


def logs(path):
    decoder = json.JSONDecoder(object_pairs_hook=unique, parse_constant=invalid)
    text = direct(path).read_text()
    i = 0
    while i < len(text):
        if text[i].isspace():
            i += 1
            continue
        row, i = decoder.raw_decode(text, i)
        require(isinstance(row, dict), "malformed spawn")
        yield row


def files(rows, expected):
    trees = {key for key, value in expected.items() if value}
    seen = set()
    actual = {}
    for record in rows:
        path = record["path"]
        require(path not in actual and not path.endswith(".verdict.axioms"), "duplicate or axiom artifact")
        actual[path] = grammar.file_digest([record], path)
        if expected.get(path) is False:
            seen.add(path)
        else:
            seen.add(grammar.unique((t for t in trees if path.startswith(t + "/")), f"tree for {path}"))
    require(seen == expected.keys(), "incomplete input or output set")
    return actual


def timestamp(text):
    value = datetime.fromisoformat(text)
    require(value.tzinfo is not None, "missing event time zone")
    return value


def execution(nodes, rows, name, sources, invocation, broken):
    binary = BIN + "app/" + name
    expected = set(nodes)
    failures = {}
    if broken:
        expected -= {binary, binary + ".verdict"}
    known = {}
    observed = {}
    dependencies = {}
    seen_sources = set()
    for row in rows:
        primary = grammar.unique((p for p in row["listedOutputs"] if p in expected), "required action")
        expected.remove(primary)
        node = nodes[primary]
        owner, phase = node["owner"], node["phase"]
        require(
            row["targetLabel"] == owner
            and row["mnemonic"] == phase
            and row["commandArgs"] == node["args"]
            and sorted(row["listedOutputs"]) == sorted(node["outputs"]),
            f"substituted action {primary}",
        )
        grammar.check_environment(row["environmentVariables"], phase)
        instant = timestamp(row["metrics"]["startTime"])
        require(
            row["cacheHit"] is False
            and row["runner"] in SANDBOXES
            and timestamp(invocation["start"]) <= instant <= timestamp(invocation["finish"]),
            f"cache, runner or timing mismatch for {primary}",
        )
        failed = broken and (
            primary == binary + ".theorem" or primary == binary + ".tests.theorem" and row["exitCode"] == 1
        )
        require(
            type(row["exitCode"]) is int
            and row["exitCode"] == int(failed)
            and row["status"] == ("NON_ZERO_EXIT" if failed else ""),
            f"unexpected process failure {primary}",
        )
        inputs = files(row["inputs"], node["inputs"])
        proof_logic = grammar.flags(node["args"], "--checked-logic")
        if proof_logic:
            logic = grammar.unique(proof_logic, "checked logic tree")
            require(
                grammar.tree_digest(row["inputs"], logic) == LIB["logic.json"][logic]
                and grammar.logic_sources(row["inputs"]) == LIB["logic-sources.json"][logic],
                "substituted proof library or raw logic",
            )
        else:
            logic = None
        local = {}
        for file, value in inputs.items():
            if file in sources:
                require(sources[file] == value, f"source changed {file}")
                seen_sources.add(file)
            elif file in EXTERNAL:
                require(EXTERNAL[file] == value, f"unapproved compiler or library {file}")
            elif logic and file.startswith(("external/", logic + "/")):
                continue
            else:
                require(file.startswith((BIN + "app/", BIN + "runtime/")), "unexpected external input")
                local[file] = value
        dependencies[primary] = local
        outputs = node["outputs"]
        if failed:
            failures[primary] = owner
            outputs = {key: tree for key, tree in outputs.items() if tree}
        produced = files(row["actualOutputs"], outputs)
        for file, tree in outputs.items():
            if not tree:
                require(file not in known, "duplicate output")
                known[file] = (produced[file], instant)
        observed[primary] = {
            "target": owner,
            "mnemonic": phase,
            "actionKey": node["key"],
            "start": row["metrics"]["startTime"],
            "exitCode": row["exitCode"],
            "runner": row["runner"],
            "inputsSha256": canonical(inputs),
            "outputsSha256": canonical(produced),
            "primarySha256": produced.get(primary),
        }
    require(not expected, f"missing executions {sorted(expected)}")
    require(seen_sources == {p for p in sources if not p.endswith("/BUILD.bazel")}, "unused local input")
    for primary, local in dependencies.items():
        for path, digest in local.items():
            require(
                path in known
                and known[path][0] == digest
                and known[path][1] <= timestamp(observed[primary]["start"]),
                f"unexecuted, stale or substituted edge {path} to {primary}",
            )
    if broken:
        require(binary + ".theorem" in failures, "no failed production theorem")
    else:
        require(known[binary][0] == known[binary + ".verdict"][0], "verdict bytes changed on publication")
    return observed, failures


def events(folder, name, workspace, log_root, broken):
    target = "//app:" + name
    with direct(folder / "events.jsonl").open(encoding="utf-8") as file:
        records = [parse(line) for line in file]
    require(records and all("aborted" not in row for row in records), "aborted verification")
    start = grammar.unique((r["started"] for r in records if "started" in r), "Bazel invocation")
    finish = grammar.unique((r["finished"] for r in records if "finished" in r), "Bazel completion")
    command = grammar.unique(
        (
            r["structuredCommandLine"]
            for r in records
            if r.get("structuredCommandLine", {}).get("commandLineLabel") == "canonical"
        ),
        "canonical invocation",
    )
    sections = unique([(s["sectionLabel"], s) for s in command["sections"]])
    opts = defaultdict(list)
    for row in sections["command options"]["optionList"]["option"]:
        opts[row["optionName"]].append(row.get("optionValue", ""))
    require(
        sections["command"]["chunkList"]["chunk"] == ["build"]
        and sections["residual"]["chunkList"]["chunk"] == [target]
        and start["buildToolVersion"] == "9.3.1"
        and start["workspaceDirectory"] == str(workspace)
        and opts["define"]
        and set(opts["define"]) == {"checked=off"}
        and opts["lockfile_mode"] == ["error"]
        and opts["repository_disable_download"] == ["1"]
        and set(opts["run_validations"]) <= {"1", "true"}
        and opts["sandbox_default_allow_network"] == ["false"]
        and opts["incompatible_strict_action_env"] == ["1"]
        and not any(opts[k] for k in ("remote_executor", "remote_cache", "output_groups"))
        and opts["disk_cache"] == [str(workspace.parent / "upstream-cache")]
        and opts["execution_log_json_file"] == [str(log_root / "spawns.json")]
        and opts["build_event_json_file"] == [str(log_root / "events.jsonl")]
        and opts["invocation_id"] == [start["uuid"]]
        and re.fullmatch(r"[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}", start["uuid"]),
        "wrong Bazel executable, flags, workspace or invocation",
    )
    ended = grammar.unique((r for r in records if "completed" in r), "completed target")
    require(
        ended["id"]["targetCompleted"]["label"] == target
        and finish.get("overallSuccess", False) is (not broken)
        and ended["completed"].get("success", False) is (not broken)
        and finish["exitCode"] == ({"name": "BUILD_FAILURE", "code": 1} if broken else {"name": "SUCCESS"}),
        "different target or verification status",
    )
    failed = {}
    seen = None
    if broken:
        for record in records:
            if "action" not in record:
                continue
            action = record["action"]
            key = record["id"]["actionCompleted"]
            primary = key["primaryOutput"]
            detail = action["failureDetail"]
            require(
                primary not in failed
                and action["type"] == "RattleTheorem"
                and action["exitCode"] == 1
                and not action.get("success")
                and key["label"] == action["label"]
                and action["configuration"]
                == key["configuration"]
                == ended["id"]["targetCompleted"]["configuration"]
                and detail["spawn"] == {"code": "NON_ZERO_EXIT", "spawnExitCode": 1}
                and primary in detail["message"],
                "different theorem failure",
            )
            failed[primary] = {"target": key["label"], "detail": detail, "start": action["startTime"]}
        require(
            ended["completed"]["failureDetail"] == finish["failureDetail"]
            and any(finish["failureDetail"] == row["detail"] for row in failed.values())
            and {c["actionCompleted"]["primaryOutput"] for c in ended["children"]} == failed.keys(),
            "failure event chain mismatch",
        )
    else:
        require(not any("action" in r for r in records), "unexpected failure event")
        group = grammar.unique(ended["completed"]["outputGroup"], "output group")
        key = grammar.unique(group["fileSets"], "default outputs")
        outputs = grammar.unique(
            (r["namedSetOfFiles"] for r in records if r["id"].get("namedSet") == key), "published files"
        )
        published = grammar.unique(outputs["files"], "published target")
        require(
            group["name"] == "default"
            and published["name"] == "app/" + name
            and published["pathPrefix"] == BIN.rstrip("/").split("/")
            and published["uri"].endswith("/" + BIN + "app/" + name)
            and int(published["length"]) > 0,
            "unrelated published executable",
        )
        seen = checksum(published["digest"])
    return {
        "start": start["startTime"],
        "finish": finish["finishTime"],
        "id": start["uuid"],
        "elfSha256": seen,
        "failed": failed,
        "cache": opts["disk_cache"][0],
    }


def envelopes(link, name, workspace, remote, invocation, broken):
    target = "//app:" + name
    env = {
        "HOME": str(workspace.parent / "home"),
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
        "TZ": "UTC",
        "PATH": "/sdk/bin:/usr/bin:/bin",
    }
    for query in (True, False):
        prefix = "program-graph" if query else "program/launch"
        argv = [
            "bazel",
            "--nosystem_rc",
            "--nohome_rc",
            "--batch",
            "aquery" if query else "build",
            "--define",
            "checked=off",
            "--lockfile_mode=error",
            "--jobs=4",
            "--disk_cache=" + str(workspace.parent / "upstream-cache"),
        ]
        if query:
            argv += [
                "--include_commandline",
                "--include_param_files",
                "--output=jsonproto",
                f"deps({target})",
            ]
        else:
            argv += [
                "--invocation_id=" + invocation["id"],
                "--execution_log_json_file=" + str(remote / "program/spawns.json"),
                "--build_event_json_file=" + str(remote / "program/events.jsonl"),
                target,
            ]
        require(
            read(link / f"{prefix}.command.json")
            == {
                "argv": argv,
                "cwd": str(workspace),
                "environment": env,
                "executable": "/sdk/bin/bazel",
                "stdinSha256": None,
                "timeoutSeconds": 300 if query else 5400,
            },
            "command or environment mismatch",
        )
        metrics = read(link / f"{prefix}.metrics.json")
        code = int(broken and not query)
        require(
            direct(link / f"{prefix}.exit").read_text() == f"{code}\n"
            and metrics["timeout"] is False
            and metrics["exitCode"] == code
            and metrics["logSha256"] == sha(link / f"{prefix}.log")
            and metrics["stdoutSha256"] == (sha(link / "program.json") if query else None)
            and metrics["samples"] > 0
            and metrics["processGroupPeakKiB"] > 0
            and metrics["elapsedSeconds"] > 0,
            f"incomplete or unrelated program logs {prefix}",
        )
        if query:
            require(timestamp(metrics["end"]) <= timestamp(invocation["start"]), "graph captured after proof")
        else:
            require(
                timestamp(metrics["start"])
                <= timestamp(invocation["start"])
                < timestamp(invocation["finish"])
                <= timestamp(metrics["end"]),
                "Bazel invocation outside measured launch",
            )


def proof_hole(text, goal, args):
    # Pinned antt-elab/src/session/options.rs, Threads::a_job_is_held_back.
    # Only the first line of this theorem's stderr may carry the scheduler note.
    if text.startswith("antt:"):
        line, _, text = text.partition("\n")
        note = re.fullmatch(
            r"antt: memory is short, so some of the ([1-9][0-9]{0,19}) jobs wait at times: "
            r"(0|[1-9][0-9]{0,13}) MiB are left to take\. Under `ulimit -v` or `ulimit -d` "
            r"each job's stack counts as 1 GiB",
            line,
        )
        # The reported MiB value is a u64 byte count shifted right by 20.
        if not note or int(note[2]) >= 1 << 44:
            return False
        # linked() validates the thread count. execution() binds these args to the actual spawn.
        if args[-1:] == ["--threads"] or any(arg.startswith("--threads=") for arg in args):
            return False
        if grammar.flags(args, "--threads") != [note[1]]:
            return False
    return (
        text.startswith("error: this hole needs ")
        and goal + " known = ?" in text
        and "app/proofs/Lib.antt" in text
        and "\nerror: " not in text
        and "\nERROR: " not in text
        and "\nantt:" not in text
    )


def join(link, name, workspace, remote, inputs, goal=None):
    """Match exact captured sources against the configured graph and executed proof."""
    require(
        PIN["compilerSha256"] == read(REPO / "toolchain/compiler.lock.json")["compilerSha256"]
        and read(link / "inputs.json") == inputs,
        "foreign compiler or program sources",
    )
    folder = link / "program"
    broken = goal is not None
    invocation = events(folder, name, workspace, remote / "program", broken)
    envelopes(link, name, workspace, remote, invocation, broken)
    sources = {area + "/" + key: value for area, group in inputs.items() for key, value in group.items()}
    nodes = graph(read(link / "program.json"), name)
    linked(nodes, name, sources)
    details, failed = execution(nodes, logs(folder / "spawns.json"), name, sources, invocation, broken)
    require(failed == {k: v["target"] for k, v in invocation["failed"].items()}, "failure causes disagree")
    binary = BIN + "app/" + name
    if broken:
        trace = direct(folder / "launch.log").read_bytes().decode("utf-8")
        for primary, owner in failed.items():
            failure = invocation["failed"][primary]
            action = (
                ": Checking the theorem of "
                + owner
                + " failed: (Exit 1): "
                + failure["detail"]["message"]
                + "\n"
            )
            require(trace.count(action) == 1, "missing or repeated theorem failure marker")
            text, separator, _ = trace.split(action)[1].partition("\n\nfound 1 error\n")
            require(
                separator
                and proof_hole(text, goal, nodes[primary]["args"])
                and timestamp(failure["start"]).replace(
                    microsecond=timestamp(failure["start"]).microsecond // 1000 * 1000
                )
                == timestamp(details[primary]["start"]),
                "unexpected proof-hole cause",
            )
        require(
            not (link / "products").exists() or not list((link / "products").iterdir()),
            "failed verification returned products",
        )
    else:
        require(
            invocation["elfSha256"]
            == details[binary]["primarySha256"]
            == sha(link / "products" / (name + ".verdict"))
            == sha(link / "products" / name),
            "different program, verdict or publication",
        )
    return {"invocation": invocation, "actions": details}
