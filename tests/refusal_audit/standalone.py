"""Audit one explicitly chosen inventory pilot, offline.

Run with Python -IBS and --self-test for synthetic binding controls.
For real records, use the policy, record directory, revision and two pins
from README.md, adding --role base or --role cli. Base uses the projected
reviews/inventory-ci.json. For CLI retain pilots/json/final/bundle/reviews/
inventory.json instead. Neither role accepts a fallback to the other.
"""

import argparse
import ast
import inspect
import json
import re
import sys
import tarfile
from pathlib import Path

if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import check
else:
    from . import check

CASES, TRIALS, IN_RUN = check.CASES, check.TRIALS, check.IN_RUN
require, sha, wire = check.require, check.sha, check.wire
parse, subtree, pin = check.parse, check.subtree, check.pin
no_credit, check_maps = check.no_credit, check.check_maps

# The base worker projects the standalone schedule under the CI name
# (toolchain/cli/acceptance/capture.py, check_pilot). The local CLI
# worker uses the original standalone rule and schedule directly.
LOCAL = "reviews/inventory.json"
CI = "reviews/inventory-ci.json"
SELECTED = {"base": CI, "cli": LOCAL}
BUNDLE = "pilots/json/final/bundle/"
COMMON = {
    LOCAL: "0be0436a042a5f6cb0783bc20ba631838a7914cd1d5ecc42f63129c07b6bbbde",
    "checks/inventory.json": "0eacf88483e3edf2077f22ce67d331c4c45693e06c13e56cf49a4ebd4738a5b9",
}
PINS = {
    "base": {
        **COMMON,
        CI: "e890636c5159c20766e6c4d8e8d1ad436b365809302dc3dabf881614770d1c43",
        "checks/inventory-ci.json": "c79e2f7a779c07ed35d9fab22d61edd6be504b1037a6633fef3e5783bc0b9fb4",
    },
    "cli": {
        **COMMON,
        CI: "32be6d09495d6c85f0d6845a2fb3403529f9dc8212e626bb1a65e9c45b4c0b99",
        "checks/inventory-ci.json": "e69ffea80e4517e022f06b4387199933dcbbc5d70f2b4ef357e88c1a2b55d93f",
    },
}


def binding(role, grant, index):
    require(
        role in SELECTED and grant["rules"] == SELECTED[role], "different pilot role"
    )
    require(
        all(
            grant["bundleFiles"].get(name) == index.get(BUNDLE + name) == value
            for name, value in PINS[role].items()
        ),
        "mixed or unpinned pilot rules or checks",
    )
    return BUNDLE + SELECTED[role]


# Keep the historical check.py and its control population untouched.
# This copy changes only the one policy identity lookup. The comparison
# below rejects any divergence of the two sets of predicates.
def verify_cli(name, case, score, files, meta, revision, expected, snapshot):
    code, (status, phase) = CASES[name], TRIALS.get(name, (3, "policy"))
    commands = meta["capture.json"]["commands"]
    stages = [["preflight", 0 if name in IN_RUN | {"conflict-report"} else 3]]
    if name in IN_RUN:
        stages.append(["test" if name == "conflict-test" else "trial", status])
    stages.append(["report", status])
    require(
        score["captureSha256"] == files["capture.json"]
        and case == meta["plan.json"]["case"]
        and score["expected"] == score["actual"] == status
        and score["cause"]["code"] == code
        and score["outcomes"] == stages == [[c["stage"], c["status"]] for c in commands]
        and score["codeRuns"] == sum(c["codeRuns"] for c in commands)
        and (name in TRIALS or all(c["codeRuns"] == 0 for c in commands)),
        "case, command or expected outcome",
    )
    event, run = commands[-1], case["runId"]
    if name.startswith("conflict-"):
        require(
            commands[1]["envRunId"] and commands[1]["envRunId"] != run,
            "missing run conflict",
        )
    require(
        event["argv"] == meta["raw/report/request.json"]["argv"]
        and event["argv"][1:5] == ["report", "--strict", "--run-id", run]
        and event["codeRuns"] == 0
        and event["exit"] == status,
        "report request",
    )
    for field, path in (
        ("reportJson", "report.json"),
        ("reportMd", "report.md"),
        ("diagnostics", "diagnostics.jsonl"),
        ("stdout", "stdout"),
        ("stderr", "stderr"),
    ):
        require(
            sha(event[field].encode()) == files["raw/report/" + path], "raw " + path
        )
    report, reply = parse(event["reportJson"]), parse(event["stdout"])
    info, inputs, logs = report["run"], report["inputs"], report["diagnostics"]
    require(
        reply["data"]["report"] == report
        and reply["snapshot"] == snapshot
        and reply["runId"] == info["runId"] == score["runId"] == run
        and reply["invocationId"] == info["invocationId"] != run
        and info["commit"] == case["commit"] == revision
        and info["scope"] == "STANDALONE"
        and info["profile"] == "base"
        and reply["projectId"] == "inventory"
        and info["target"] == "//app:inventory"
        and info["status"] == reply["decision"] == reply["result"] == "REJECTED"
        and reply["complete"] is False
        and reply["exit"] == status,
        "report attribution",
    )
    tools = info["toolchain"]
    require(
        tools["digests"]["Proven CLI"] == expected["toolchain/cli"]
        and tools["digests"]["Proven policy"]
        == expected["authority/reviews/inventory.json"]
        and tools["digests"]["Prepared Bazel"] == expected["toolchain/bazel"],
        "tool identity",
    )
    require(
        logs
        == reply["diagnostics"]
        == [parse(s) for s in event["diagnostics"].splitlines()]
        and (logs[0]["code"], logs[0]["phase"], logs[0]["exit"], logs[0]["severity"])
        == (code, phase, status, "error"),
        "primary diagnostic",
    )
    out = subtree(files, f"out/{run}/")
    artifacts = {a["path"]: a["sha256"] for a in reply["artifacts"]}
    required = {"report.json", "report.md", "inputs.json", "diagnostics.jsonl"}
    require(
        out == event["outputs"]
        and all(artifacts[k] == out[k] for k in required)
        and (name in IN_RUN or out == artifacts)
        and all(
            out[k] == files["raw/report/" + k]
            for k in ("report.json", "report.md", "diagnostics.jsonl")
        )
        and out["inputs.json"] == sha(wire(inputs) + b"\n"),
        "published copies or sidecar",
    )
    for label, digest in (
        ("Input", inputs["sha256"]),
        ("After", inputs["afterSha256"]),
    ):
        require(
            event["reportMd"].splitlines().count(f"| {label} SHA-256 | {digest} |")
            == 1,
            "Markdown map",
        )
    inline = report["checks"]["inlineLog"]
    require(
        inline
        and all(
            d["logRef"] in out if d["logRef"] else name == "conflict-test" for d in logs
        ),
        "missing diagnostic log",
    )
    if name in IN_RUN:
        require(
            "refusalRoot" not in reply["data"] and reply["freshness"] == "CURRENT",
            "in-run provenance",
        )
    else:
        require(
            reply["freshness"] == "STALE"
            and reply["data"]["refusalRoot"].endswith("/out/" + run)
            and out["refusal.jsonl"] == sha(inline.encode()),
            "refusal provenance",
        )
    check_maps(inputs, expected, expected, report["checks"]["limitations"])
    if name not in IN_RUN:
        no_credit(name, report, reply)
        version = tools["versions"].get("Proven CLI")
        require(
            version and tools["generator"] == f"{version} at {revision}", "CLI version"
        )


def same_checks():
    old = inspect.getsource(check.verify)
    require(old.count("authority/" + CI) == 1, "unexpected historical policy predicate")
    expected = old.replace("def verify(", "def verify_cli(").replace(
        "authority/" + CI, "authority/" + LOCAL
    )
    require(
        ast.dump(ast.parse(expected))
        == ast.dump(ast.parse(inspect.getsource(verify_cli))),
        "standalone and historical predicates diverged",
    )


def controls():
    same_checks()
    denied = allowed = 0

    def reject(role, grant, index):
        nonlocal denied
        try:
            binding(role, grant, index)
        except ValueError:
            denied += 1
        else:
            raise ValueError("unbound pilot admitted")

    for role, other in (("base", "cli"), ("cli", "base")):
        grant = {"rules": SELECTED[role], "bundleFiles": PINS[role].copy()}
        index = {BUNDLE + k: v for k, v in PINS[role].items()}
        require(
            binding(role, grant, index) == BUNDLE + SELECTED[role], "role selection"
        )
        allowed += 1
        reject(other, grant, index)
        reject("unknown", grant, index)
        reject(role, grant | {"rules": SELECTED[other]}, index)
        reject(role, grant | {"bundleFiles": PINS[other]}, index)
        for key in PINS[role]:
            item = BUNDLE + key
            forged = "0" * 64
            reject(role, grant, {k: v for k, v in index.items() if k != item})
            reject(role, grant, index | {item: forged})
            reject(
                role,
                grant | {"bundleFiles": PINS[role] | {key: forged}},
                index | {item: forged},
            )
    print(
        json.dumps(
            {
                "synthetic": True,
                "allowed": allowed,
                "rejected": denied,
                "predicatesMatched": True,
            }
        )
    )
    return 0


def audit(args):
    same_checks()
    root = args.records
    files, meta = check.policy(args.policy, args.policy_sha256)
    index = check.checked(root / "workflows.tar.zst.files.json", args.index_sha256)
    base = meta["captures/input-setting/before/authority.json"]
    require(
        base["revision"] == args.revision
        and re.fullmatch("[0-9a-f]{40}", args.revision),
        "revision",
    )
    key = binding(args.role, base, index)
    rules = check.checked(root / key, index[key])
    verify = check.verify if args.role == "base" else verify_cli
    plan, summary = meta["trusted.json"], meta["verified.stdout"]
    require(
        set(plan["cases"]) == set(summary["cases"]) == set(CASES)
        and summary["exit"] == 0
        and summary["planSha256"] == files["trusted.json"]
        and {k.split("/")[1] for k in files if k.startswith("captures/")}
        == set(CASES) | {"baseline"},
        "T11 coverage or plan",
    )
    run = plan["baseline"]["runId"]
    baseline = check.operator(root, index, rules, base, "baseline", run)
    require(
        baseline[3] == files["captures/input-setting/before/authority.json"]
        and all(
            v == baseline[0][k]
            for k, v in subtree(files, "captures/baseline/").items()
            if k != "pilot.json"
        ),
        "pilot cross-check",
    )
    failed, counts = {}, {"refusals": 0, "inRun": 0}
    for name in sorted(CASES):
        case = plan["cases"][name]
        prefix = f"captures/{name}/"
        local, records = subtree(files, prefix), subtree(meta, prefix)
        try:
            if name not in IN_RUN | {"conflict-report", "replay"}:
                require(case["runId"] == run, "wrong requested run")
            expected, snapshot = check.predict(
                name, case, local, records, base, rules, index, root, baseline
            )
            verify(
                name,
                case,
                summary["cases"][name],
                local,
                records,
                args.revision,
                expected,
                snapshot,
            )
            counts["inRun" if name in IN_RUN else "refusals"] += 1
        except ValueError as exc:
            failed[name] = str(exc) if type(exc) is ValueError else "invalid JSON"
    print(
        json.dumps(
            {
                "revision": args.revision,
                "policySha256": args.policy_sha256,
                "role": args.role,
                "rule": base["rules"],
                "ruleSha256": index[key],
                "indexSha256": args.index_sha256,
                "verified": counts,
                "failed": failed,
            },
            sort_keys=True,
        )
    )
    return int(bool(failed))


if __name__ == "__main__":
    try:
        if sys.argv[1:] == ["--self-test"]:
            sys.exit(controls())
        parser = argparse.ArgumentParser(description=__doc__)
        parser.add_argument("policy", type=Path)
        parser.add_argument("records", type=Path)
        parser.add_argument("--role", choices=SELECTED, required=True)
        for option in ("revision", "policy-sha256", "index-sha256"):
            parser.add_argument("--" + option, required=True)
        sys.exit(audit(parser.parse_args()))
    except (
        OSError,
        ValueError,
        KeyError,
        TypeError,
        IndexError,
        AttributeError,
        RecursionError,
        tarfile.TarError,
    ) as err:
        print(
            "Incomplete, invalid or differently scoped evidence",
            type(err).__name__,
            file=sys.stderr,
        )
        sys.exit(2)
