"""Recognize a full failed numerical proof invocation before reading its goal."""

from datetime import datetime
import json

from toolchain import actions
from toolchain.actions import require, sha, unique
from toolchain.build import BAZEL, LOCK
from toolchain.m0 import library
from toolchain.m0.classify import metrics


def theorem_failure(root, bundle, original, label, lock, *, measured_upstream=False, validation_rejected=False):
    analysis = metrics(bundle, "analysis", 0)
    build = metrics(bundle, "build", 1)
    require(
        analysis["stdoutSha256"] == sha(bundle / "aquery.json")
        and analysis["end"] <= build["start"],
        "analysis",
    )
    graph = actions.Plan(library.read(bundle / "aquery.json"), label)
    sources = graph.sources(root)
    require(library.read(bundle / "sources.json") == sources, "sources")
    events = [
        json.loads(row) for row in (bundle / "events.jsonl").read_text().splitlines()
    ]
    begin = unique((e["started"] for e in events if "started" in e), "start")
    end = unique((e["finished"] for e in events if "finished" in e), "end")
    require(
        end["exitCode"] == dict(name="BUILD_FAILURE", code=1)
        and not end.get("overallSuccess"),
        "unrelated build failure",
    )
    require(
        begin["buildToolVersion"] == "9.3.1"
        and begin["workspaceDirectory"] == str(library.WORK / "external"),
        "wrong invocation",
    )
    command = library.read(bundle / "build.command.json")
    require(
        command["cwd"] == begin["workspaceDirectory"]
        and command["argv"]
        == [
            *BAZEL,
            "build",
            *LOCK,
            *(["--disk_cache=" + str(library.WORK / "upstream-cache")] if measured_upstream else []),
            "--invocation_id=" + begin["uuid"],
            "--execution_log_json_file=" + str(original / "spawns.json"),
            "--build_event_json_file=" + str(original / "events.jsonl"),
            label,
        ],
        "different command",
    )
    require(
        not any(bundle.glob("program*")) and not any(bundle.glob("execute.*")),
        "mutant executed or published",
    )
    goal = graph.program[0]
    rejected = {label: goal}
    if validation_rejected:
        rejected[label + ".tests"] = graph.validation
    failures = [e for e in events if "action" in e]
    require(len(failures) == len(rejected), "unexpected number of rejected actions")
    for action in failures:
        key = action["id"]["actionCompleted"]
        node = rejected.pop(key["label"], None)
        failure = action["action"]
        require(
            node is not None
            and key["primaryOutput"] == graph.output(node)
            and failure["type"] == "RattleTheorem"
            and failure["exitCode"] == 1
            and failure["failureDetail"]["spawn"]
            == {"code": "NON_ZERO_EXIT", "spawnExitCode": 1},
            "wrong rejecting action",
        )
    require(not rejected, "missing rejected action")
    logs = list(actions.spawns(bundle / "spawns.json"))
    require(len(logs) == 3, "additional actions in isolated mutant")
    for node in [goal, graph.bodies, graph.validation]:
        out = graph.output(node)
        row = unique((r for r in logs if out in r["listedOutputs"]), out)
        step = node["mnemonic"]
        expected_label = label + (".tests" if node is graph.validation else "")
        require(
            row["mnemonic"] == step
            and row["targetLabel"] == expected_label
            and row["commandArgs"] == node["arguments"],
            "action differs",
        )
        actions.check_environment(row["environmentVariables"], step)
        require(
            not row["cacheHit"]
            and row["runner"] in ("linux-sandbox", "processwrapper-sandbox"),
            "failed action not executed",
        )
        require(
            datetime.fromisoformat(begin["startTime"])
            <= datetime.fromisoformat(row["metrics"]["startTime"])
            <= datetime.fromisoformat(end["finishTime"]),
            "stale action",
        )
        if node is goal or (node is graph.validation and validation_rejected):
            require(
                row["exitCode"] == 1 and row["status"] == "NON_ZERO_EXIT",
                "wrong proof exit",
            )
        else:
            actions.check_run(row)
        trees = set(actions.flags(row["commandArgs"], "--checked-logic"))
        wanted = graph.inputs(node) - trees
        measured = actions.matching_files(row["inputs"], wanted)
        require(
            measured[graph.compiler] == lock["compilerSha256"], "different compiler"
        )
        for f, d in measured.items():
            if f == graph.compiler:
                continue
            if f.startswith(graph.tool_root):
                require(
                    lock["library"]["proof-products.json"][f] == d,
                    "unbound library input",
                )
            elif f in sources:
                require(sources[f] == d, "unbound module input")
            else:
                require(f.startswith("external/"), "unknown input " + f)
        if node is not graph.bodies:
            directory = unique(trees, "checked logic")
            require(
                actions.tree_digest(row["inputs"], directory)
                == lock["library"]["logic.json"][directory],
                "logic mismatch",
            )
            require(
                actions.logic_sources(row["inputs"])
                == lock["library"]["logic-sources.json"][directory],
                "logic source mismatch",
            )
        for r in row["inputs"]:
            require(
                r["path"] in wanted
                or any(r["path"].startswith(t + "/") for t in trees),
                "excess input",
            )
    return begin["uuid"]
