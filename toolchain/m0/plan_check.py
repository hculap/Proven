"""One-way calibration on real Bazel output before the compiler exists."""

import copy
import json
import sys
from functools import partial
from pathlib import Path

HERE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(HERE))
from actions import EvidenceError, Plan, check_run, events, file_digest, require, spawns


def reject(reason, call):
    try:
        call()
    except EvidenceError as ex:
        require(reason in str(ex), f"misattribution: {reason} vs {ex}")
        print("rejected", ex)
    else:
        raise EvidenceError("accepted " + reason)


def main(evidence):
    for name, label in [
        ("external", "//:program"),
        ("numeric", "//numeric:proof_probe"),
        ("tcp", "//tcp:tcp_probe"),
    ]:
        graph = json.loads((evidence / f"{name}-actions.json").read_bytes())
        plan = Plan(graph, label)
        sources = plan.sources(Path.cwd())
        print(
            label, "inputs", sources, "planned", [plan.output(n) for n in plan.program]
        )
        reject("missing executions", partial(execution_only, plan, evidence, sources))
        for index, option in (
            (0, "--unproved-module"),
            (0, "--axiom"),
            (1, "--only"),
            (2, "--unproved"),
        ):
            altered = copy.deepcopy(graph)
            node = altered["actions"][graph["actions"].index(plan.program[index])]
            node["arguments"].extend([option, "invalid"])
            reject(
                "unexpected module coverage"
                if option == "--unproved-module"
                else "forbidden action option",
                partial(Plan, altered, label),
            )
        altered = copy.deepcopy(graph)
        altered["actions"][graph["actions"].index(plan.program[2])]["arguments"][4] = (
            "unrelated"
        )
        reject("unexpected publish action", partial(Plan, altered, label))
        altered = copy.deepcopy(graph)
        altered["actions"].remove(plan.validation)
        reject("expected one " + label + ".tests", partial(Plan, altered, label))
        theorem = graph["actions"].index(plan.program[0])
        altered = copy.deepcopy(graph)
        altered["actions"][theorem]["outputIds"].pop()
        reject("missing or extra proof output", partial(Plan, altered, label))
        altered = copy.deepcopy(graph)
        cache = altered["actions"][theorem]["outputIds"][-1]
        next(x for x in altered["artifacts"] if x["id"] == cache)["isTreeArtifact"] = (
            False
        )
        reject("missing or extra proof output", partial(Plan, altered, label))
        altered = copy.deepcopy(graph)
        altered["actions"][theorem]["environmentVariables"].append(
            {"key": "ANTT_CACHE_DIR", "value": "/unreviewed"}
        )
        reject("unexpected environment", partial(Plan, altered, label))
        library = plan.one("@@rattle+//library/std:std", "RattleTheorem")
        altered = copy.deepcopy(graph)
        altered["actions"][graph["actions"].index(library)]["inputDepSetIds"] = []
        reject("compiler missing from inputs", partial(Plan, altered, label))
        altered = copy.deepcopy(graph)
        altered["actions"][graph["actions"].index(library)]["outputIds"].pop()
        reject("upstream action dependencies changed", partial(Plan, altered, label))
        altered = copy.deepcopy(graph)
        altered["actions"][graph["actions"].index(plan.bodies)]["arguments"][-1] = (
            "other.rt"
        )
        reject("unexpected body producer", partial(Plan, altered, label))
        altered = copy.deepcopy(graph)
        compiler_ids = [k for k, path in plan.files.items() if path == plan.compiler]
        for deps in altered["depSetOfFiles"]:
            deps["directArtifactIds"] = [
                i for i in deps.get("directArtifactIds", []) if i not in compiler_ids
            ]
        reject("compiler missing from inputs", partial(Plan, altered, label))
    observed = []
    for record in spawns(evidence / "hash-spawns.jsonl"):
        check_run(record)
        (path,) = record["listedOutputs"]
        observed.append(
            (record["targetLabel"], file_digest(record["actualOutputs"], path))
        )
    require(len(observed) == 4, "expected four hash actions")
    print("actual hash executions", observed)
    reject(
        "partial output request",
        lambda: events(evidence / "hash-events.jsonl", "@rattle//bazel:linux_logic"),
    )


def execution_only(plan, evidence, sources):
    from actions import execution

    return execution(plan, evidence / "hash-spawns.jsonl", sources, "")


if __name__ == "__main__":
    main(Path(sys.argv[1]))
