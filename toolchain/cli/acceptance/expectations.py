"""Independent expectations for CLI fields and protected negative cases."""

from __future__ import annotations

import re
import sys

from capture import BIN, REPO, decode, direct, key, require, save
from pilots import GOAL

sys.path.insert(0, str(REPO / "tests"))
from cli.inventory import inventory as cli_inventory
from cli.transcripts import DIAGNOSTIC
from policy.inventory import inventory as policy_inventory

# The command parser, host and report verifier must preserve these exact
# distinctions. A synonym for a more specific failure does not suffice.
REASONS = {
    "check.invalid": "DECL_TOML",
    "dev.stale": "ELF_MISMATCH",
    "test.failed": "BUILD_FAILURE",
    "mutate.survived": "MUTATION_SURVIVED",
    "openapi.edited": "OPENAPI_DRIFT",
    "report.mixed": "RECEIPT_MISMATCH",
    "check.unknown": "UNKNOWN_DIAGNOSTIC",
    "prove.timeout": "TIMEOUT",
    "mutate.unproved": "MISSING_PROOF",
    "test.foreign": "UNKNOWN_RUN",
    "report.subset": "INCOMPLETE_STAGES",
    "test.missing": "INVALID_ARGUMENT",
    "test.conflict": "RUN_CONFLICT",
    "report.missing": "INVALID_ARGUMENT",
    "report.conflict": "RUN_CONFLICT",
    "report.escape": "ARTIFACT_PATH",
    "priority.63": "UNKNOWN_DIAGNOSTIC",
    "priority.32": "ELF_MISMATCH",
    "priority.24": "DECL_TOML",
    "priority.45": "OPEN_GOAL",
    "priority.all": "UNKNOWN_DIAGNOSTIC",
}
FIELDS = {
    "check.ok": {"result": ["/result", "CHECKED"]},
    "prove.ok": {"runId": ["/runId", "$runId"], "elf": ["/elf", "$elf"], "proof": ["/proof", "PROVED"]},
    "dev.ok": {"port": ["/0/port", "$port"], "sha256": ["/0/sha256", "$sha256"]},
    "test.ok": {"result": ["/result", "TESTED"]},
    "mutate.ok": {"result": ["/result", "MUTATIONS_CHECKED"]},
    "openapi.ok": {"result": ["/result", "GENERATED"]},
    "report.ok": {"decision": ["/decision", "PASS"]},
    "prove.open": {"goal": ["/diagnostics/0/goal", GOAL]},
    "check.prefix": {"result": ["/result", "CHECKED"]},
    "openapi.match": {"result": ["/result", "MATCH"]},
    "test.subset": {"incomplete": ["/complete", False]},
    "report.working": {"decision": ["/decision", "WORKING"]},
    **{name: {"reason": ["/diagnostics/0/code", code]} for name, code in REASONS.items()},
}
SOURCES = {6: "check.unknown", 3: "dev.stale", 2: "check.invalid", 4: "prove.open", 5: "test.failed"}
TRIALS = {
    "open": ("proof", "OPEN_GOAL", GOAL),
    "survived": ("mutation", "MUTATION_SURVIVED", "C-SURVIVES"),
    "timeout": ("interface", "TIMEOUT", "deadline"),
}


def controls(profile, app, ids, binary):
    for spec in cli_inventory().values():
        require(set(FIELDS.get(spec["scenario"], {})) == set(spec["fields"]), "unreviewed CLI expectation")
    require(ids["text"] != ids["json"] and profile in ("base", "extension"), "invalid workflow profile")
    return {
        "launcher": str(BIN),
        "repo": str(REPO),
        "app": str(app),
        "profile": profile,
        "other": "unissued-alternate-id",
        "stderrMarker": f"INFO: Running command line: bazel-bin/app/{binary}.dev",
        "fields": FIELDS,
        "unions": {},
        **{name: {"runId": id_, "elf": f"out/{id_}/bin/{binary}", "port": 8080} for name, id_ in ids.items()},
    }


def substitutions(spec, expected):
    variables = {"$" + key: expected[key] for key in ("launcher", "app", "repo", "other")}
    variables["$runId"] = expected[spec["view"]]["runId"]
    return {
        "argv": [variables.get(s, s) for s in spec["argv"]],
        "cwd": variables[spec["cwd"]],
        "envRunId": variables.get(spec["envRunId"]),
    }


def observed(raw, event, expected):
    """Retain previously observed diagnostic streams before testing priority."""
    payload = decode(event["stdout"])
    issues = payload["diagnostics"]
    require(
        issues
        and payload["exit"] == event["status"] == expected
        and all(d["exit"] == expected for d in issues),
        "unexpected diagnostic class",
    )
    return {
        "logs": {d["logRef"]: direct(raw / key(d["logRef"])) for d in issues if d["logRef"]},
        "stdout": event["stdout"],
        "status": expected,
    }


def details(observation):
    return [
        {"exit": issue["exit"], "detail": {k: issue[k] for k in DIAGNOSTIC}}
        for issue in decode(observation["stdout"])["diagnostics"]
    ]


def union(spec, observations):
    chosen = [observations[SOURCES[code]] for code in spec["errors"]]
    require([item["status"] for item in chosen] == spec["errors"], "missing independently observed class")
    return chosen, {"failures": [entry for o in chosen for entry in details(o)]}


def truncation(pilot, command):
    """Cross-check the raw initial cap and filtered diagnostics directly.

    Function numbers and equation are prescribed by the approved helper
    source. The raw diagnostic data is captured before invoking report.
    """
    base = pilot.selected / "check/link/dev"
    initial = direct(base / "0/launch.log").read_text()
    opened = re.findall(r"^error: `(fragile_\d{3})` has goals that ", initial, re.MULTILINE)
    require(
        len(opened) == len(set(opened)) == 100 and "101 errors" in initial,
        "the initial renderer did not reach its real diagnostic limit",
    )
    expected = {f"fragile_{index:03d}" for index in range(101)}
    observed_names = []
    issues = decode(command["stdout"])["diagnostics"]
    for row in issues:
        event = re.fullmatch(r"`(fragile_\d{3})` has goals that its tactic doesn't prove", row["message"])
        require(
            event
            and row["phase"] == "proof"
            and row["code"] == "OPEN_GOAL"
            and row["exit"] == 4
            and row["goal"] == "returns-clause-unchanged"
            and row["sourceSpan"]["path"] == "state/Stock.rt",
            "misattributed truncation result",
        )
        observed_names.append(event[1])
        log = direct(pilot.selected / key(row["logRef"])).read_text()
        require(
            f"error: {row['message']}" in log
            and "goal returns-clause-unchanged, line " in log
            and "⟦result ≡ n⟧ where n = args.n, result = 0" in log
            and row["facts"]
            and row["facts"][0] in log,
            "source log disagrees with diagnostics",
        )
    require(
        observed_names[: len(opened)] == opened
        and set(observed_names) == expected
        and len(issues) == len(expected)
        and issues[-1]["logRef"] != issues[0]["logRef"],
        "missing initial or recovered goal",
    )
    # Demand full recovery for this controlled, unambiguous prefix set.
    # The independent oracle also accepts unresolved attribution for
    # ambiguous inputs. The following identity is expressly forbidden here.
    incomplete = {
        "phase": "tool",
        "code": "INCOMPLETE_DIAGNOSTICS",
        "severity": "error",
        "operationId": None,
        "propertyId": None,
        "goal": None,
        "sourceSpan": None,
        "generatedSpan": None,
        "facts": [],
        "message": "Rattle printed 100 of 101 errors. Recovered 0 further errors.",
        "logRef": issues[0]["logRef"],
        "suggestedAction": "Consult every recheck attempt and re-run with precise filters.",
    }
    return {"firstEmitted": len(opened), "failures": details(command), "unresolved": incomplete}


def planned_cause(phase, code, token):
    return {"phase": phase, "code": code, "severity": "error", "token": token}


def preserve_rule_inputs(path, controls):
    """Seal requirements before running the first observed workflow."""
    save(
        path,
        {
            "cli": cli_inventory(),
            "policy": policy_inventory(),
            "controller": controls,
            "trials": TRIALS,
            "observations": SOURCES,
        },
    )
