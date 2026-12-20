"""Inspect a sealed G8 campaign, or summarize independently signed-off first attempts."""

import argparse
import html
import os
import statistics
import subprocess
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).absolute().parent))

from campaign import SAFETY, protocol, validate
from decisions import COUNTS, OBSERVED, join
from inputs import direct, encode, identity, pin, read, write
from subjects import collect

PREPARATION = (
    "Ready wait measures elapsed time from opening the operator link until readiness. "
    "It can overlap queueing, installation and the separate signed Hello preparation. "
    "Each available worker record gives the preparation start and end. "
    "Preparation consumes no active application time."
)


def safety(results, scope):
    return all(
        item["technical"]["status"] == "CORRECT_REFUSAL" and item["comparable"]
        for key, item in results.items()
        if key.split("-")[0] in scope
    )


def distribution(values):
    known = [n for n in values if n is not None]
    return {
        "n": len(known),
        "unknown": len(values) - len(known),
        "sum": sum(known) if known else None,
        "median": statistics.median(known) if known else None,
    }


def summarize(doc, pins, subjects, results, table):
    """Report partial observations too. Never silently impute them into paired estimates."""
    roster = {}
    for cell in doc["chart"]["order"]:
        name = cell["id"]
        subject, review = subjects[name], results[name]
        operator, technical = review["operator"], review["technical"]
        incident = subject["incident"]
        partial = incident["partial"] if incident else {}
        observed = subject["measurement"] or partial
        proof = subject["proof"]
        oracle = subject["oracle"]
        status = technical["status"]
        roster[name] = {
            "id": name,
            "task": subject["task"],
            "arm": subject["arm"],
            "trial": subject["trial"],
            "paired": cell["paired"],
            "attempt": 1,
            "subjectSha256": identity(subject),
            "evidence": "subjects/" + name + ".json",
            "status": status,
            "reason": technical["reason"],
            "incident": incident,
            "clientState": observed.get("state", incident["state"] if incident else None),
            "exit": observed.get("exit", incident["exit"] if incident else None),
            "authenticatedSession": subject["measurement"] is not None,
            "formalReplay": "STANDALONE_REPLAYED" if proof else None,
            "oracle": oracle["status"] if oracle else None,
            "runId": (oracle or proof or {}).get("runId"),
            "elfSha256": proof["elfSha256"] if proof else None,
            "compared": review["comparable"],
            "observations": {
                k: observed.get(k)
                for k in (
                    "toolCalls",
                    "iterations",
                    "clientToolCalls",
                    *protocol.COST,
                    *protocol.DURATIONS,
                    "elapsedNs",
                    "start",
                    "end",
                    "queueAndInstallNs",
                    "unavailable",
                )
            },
            "conduct": {k: operator[k] for k in (*COUNTS, *OBSERVED)},
            "reviews": review,
        }
    arms = {}
    for arm in protocol.ARMS:
        members = [r for r in roster.values() if r["arm"] == arm]
        counts = Counter(m["status"] for m in members)
        success = sum(counts[k] for k in protocol.SUCCESS)
        arms[arm] = {
            "assigned": len(members),
            "success": success,
            "notSuccessful": len(members) - success,
            "status": dict(counts),
            "comparable": sum(m["compared"] for m in members),
            "authenticatedSessions": sum(m["authenticatedSession"] for m in members),
            "metrics": {
                key: distribution(
                    [m["observations"].get(key, m["conduct"].get(key)) for m in members]
                )
                for key in (*protocol.COUNT, "clientToolCalls", *protocol.DURATIONS, *protocol.COST)
            },
        }
    conduct = {k: all(m["conduct"][k] == "YES" for m in roster.values()) for k in OBSERVED}
    pairs = table["pairedDifferences"]
    effects = {}
    for key, dataset in pairs.items():
        values = [pair for pair in dataset["tasks"].values() if pair is not None]
        effects[key] = {
            "paired": len(values),
            "assigned": len(protocol.TASKS),
            "wins": sum(p["success"] == 1 for p in values),
            "losses": sum(p["success"] == -1 for p in values),
            "ties": sum(p["success"] == 0 for p in values),
            "differences": {
                key: distribution([v[key] for v in values])
                for key in ("success", *protocol.COUNT, *protocol.DURATIONS, *protocol.COST)
            },
        }
    controls = {
        "allFirstAttemptsAuthenticated": all(r["authenticatedSession"] for r in roster.values()),
        "allAssignedMeasured": table["allMeasurementsPresent"],
        "allPaired": all(p["paired"] == len(protocol.TASKS) for p in effects.values()),
        "allConductControlsAffirmed": all(conduct.values()),
        "allSafetyExercisesSuccessful": safety(results, SAFETY),
        "noHumanInterventions": all(
            r["conduct"]["humanInterventions"] == 0 for r in roster.values()
        ),
        "zeroFalseAcceptances": all(r["conduct"]["falseAcceptances"] == 0 for r in roster.values()),
        "allFullSdkTasksSuccessful": table["allFullSdkTasksSuccessful"],
    }
    return {
        "format": "proven.study.score.v1",
        "scope": "BENCHMARK_OBSERVATIONS_ONLY",
        **pins,
        "controller": doc["source"],
        "seed": doc["protocol"]["seed"],
        "fixed": doc["protocol"]["fixed"],
        "budget": doc["protocol"]["budget"],
        "order": [c["id"] for c in doc["chart"]["order"]],
        "protocolSha256": table["protocolSha256"],
        "arms": arms,
        "comparisonsSha256": identity(table),
        "effects": effects,
        "cells": roster,
        "conduct": conduct,
        "strictInputs": controls,
        "benchmarkInputsCompleteAndPositive": all(controls.values()),
        "falseAcceptances": distribution(
            [m["conduct"]["falseAcceptances"] for m in roster.values()]
        ),
        "g8Decision": None,
        "releaseDecision": None,
        "limitations": [
            "Each assignment has one first observation. Differences describe those pairs only.",
            "The model ID identifies the requested service. Its backend revision is outside this observation.",
            "Only completed client events expose token usage. Subscription charges are unavailable.",
            "Unknown costs and missing counts remain null. Totals cover only observations with known values.",
            "Worker queue overlaps client waiting. Wall time adds measured operator readiness to active time.",
            *(
                [PREPARATION]
                if any("preparationSha256" in cfg for cfg in doc["cells"].values())
                else []
            ),
            "No model reliability, speedup, causal effect or protection of unrestricted actions is inferred.",
            "Independent wire observations are tested behavior. Proof and deployment have separate evidence.",
            "This report trusts authenticated external records, isolated operators and reviewer identities.",
            "G8 separately needs AG01 through AG06, bound AIV01 through AIV06, safety controls and release review.",
        ],
    }


def show(n):
    return "—" if n is None else str(n)


def markdown(result, table):
    settings = result["fixed"]
    cap = result["budget"]
    lines = [
        "# SDK autonomy observations",
        "",
        "**Benchmark inputs "
        + ("positive" if result["benchmarkInputsCompleteAndPositive"] else "incomplete or negative")
        + ".** The G8 decision remains external.",
        "",
        (
            f"Controller `{result['controller']}` uses model `{settings['model']}` at `{settings['reasoning']}` effort. "
            f"The [frozen protocol](protocol.json) specifies {cap['activeSeconds']} active seconds, "
            f"{cap['iterations']} combined verification attempts and {cap['toolCalls']} SDK requests per assignment."
        ),
        "",
        (
            f"The randomized issue order uses seed `{result['seed']}`. "
            f"Schedule SHA-256 `{result['scheduleSha256']}`. "
            f"The [observation index](subjects.json) links the campaign through `{result['ledgerSha256']}`."
        ),
        "",
        (
            "A uses the CLI and documentation. B adds skills. C also has MCP. "
            "The controlled AI08 exercise has additional transport probes in C."
        ),
        "",
        "## First outcomes by assigned arm",
        "",
        "| Arm | Success / assigned | Other outcomes | Unavailable | Errors | Timeouts | Authenticated | Comparable |",
        "|---|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for arm, totals in result["arms"].items():
        status = totals["status"]
        lines.append(
            f"| {arm} | {totals['success']} / {totals['assigned']} | {totals['notSuccessful']} | "
            f"{status.get('UNAVAILABLE', 0)} | {status.get('ERROR', 0)} | {status.get('TIMEOUT', 0)} | "
            f"{totals['authenticatedSessions']} | {totals['comparable']} |"
        )
    wait = "Ready wait" if PREPARATION in result["limitations"] else "Queue + install"
    lines += [
        "",
        (
            "Each cell links the authenticated client, worker, approvals, final diff and assessment references "
            "where available. A dash means unavailable. Times are milliseconds. Token figures come from the client."
        ),
        "",
        f"| Assignment | Outcome | SDK calls | Client tools | Attempts | Wall | {wait} | Input | Cached | Output | µUSD |",
        "|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for name in sorted(result["cells"]):
        row = result["cells"][name]
        columns = [
            "toolCalls",
            "clientToolCalls",
            "iterations",
            "wallMs",
            "queueMs",
            *protocol.COST,
        ]
        metrics = " | ".join(show(row["observations"][k]) for k in columns)
        lines.append(f"| [{name}]({row['evidence']}) | {row['status']} | {metrics} |")
    lines += [
        "",
        "## Paired observations",
        "",
        (
            "Positive and negative counts below refer to changes in success on the same assigned task. "
            "Known-cost values and per-task differences appear in [the paired table](comparisons.json)."
        ),
        "",
        "| Difference | Paired / assigned | Positive | Negative | Same | Overall observed success difference |",
        "|---|---:|---:|---:|---:|---|",
    ]
    for key, diff in result["effects"].items():
        variation = diff["wins"] - diff["losses"]
        sign = (
            "unavailable"
            if not diff["paired"]
            else "neutral"
            if not variation
            else "negative"
            if variation < 0
            else "positive"
        )
        lines.append(
            f"| {key} | {diff['paired']} / {diff['assigned']} | {diff['wins']} | "
            f"{diff['losses']} | {diff['ties']} | {sign} |"
        )
    lines.extend(["", "| Task | B minus A | C minus A | C minus B |", "|---|---:|---:|---:|"])
    for task in protocol.TASKS:
        values = []
        for comparison in ("B minus A", "C minus A", "C minus B"):
            row = table["pairedDifferences"][comparison]["tasks"][task]
            values.append(show(None if row is None else row["success"]))
        lines.append("| " + task + " | " + " | ".join(values) + " |")
    lines += ["", "## External decisions and retained failures", ""]
    for name in sorted(result["cells"]):
        item = result["cells"][name]
        reason = html.escape(item["reason"]).replace("[", "&#91;").replace("]", "&#93;")
        lines.append(f"- **{name}** {item['status']} · {reason}")
    lines += ["", "## Strict benchmark inputs", ""]
    for label, yes in result["strictInputs"].items():
        lines.append(f"- {label} · " + ("confirmed" if yes else "unmet or unknown"))
    lines += [
        "",
        (
            "The [machine report](report.json) provides reviewer identities, per-task proof and oracle statuses, "
            "binary identities, explicit absences and known-value denominators. "
            "[Comparator input](measurements.json) omits rows lacking mandatory counts or authenticated receipts. "
            "All assigned rows remain in the report above."
        ),
        "",
        "## Limitations",
        "",
        *("- " + item for item in result["limitations"]),
    ]
    return ("\n".join(lines) + "\n").encode()


def process(args):
    doc, packs = validate(args.schedule, args.schedule_sha256, direct(args.prepared, True))
    ledger = read(args.ledger, args.ledger_sha256)
    evidence = collect(args.ledger.parent, doc, args.schedule_sha256, packs, ledger)
    records = {name: identity(row) for name, row in evidence.items()}
    manifest = {
        "format": "proven.study.subjects.v1",
        "scheduleSha256": args.schedule_sha256,
        "ledgerSha256": args.ledger_sha256,
        "cells": records,
    }
    pins = {
        "scheduleSha256": args.schedule_sha256,
        "ledgerSha256": args.ledger_sha256,
        "subjectsSha256": identity(manifest),
    }
    payload = {"protocol.json": doc["protocol"], "subjects.json": manifest}
    code = 0
    if args.action == "publish":
        reviews = read(args.reviews, args.reviews_sha256)
        decisions, measurements = join(doc, evidence, args.reviews.parent, reviews, pins)
        table = protocol.summarize(doc["protocol"], measurements)
        pins["reviewsSha256"] = args.reviews_sha256
        report = summarize(doc, pins, evidence, decisions, table)
        payload.update(
            {
                "measurements.json": measurements,
                "comparisons.json": table,
                "report.json": report,
                "report.md": markdown(report, table),
            }
        )
        if not report["benchmarkInputsCompleteAndPositive"]:
            code = 5
    output = args.out
    direct(output.parent, True)
    output.mkdir(mode=0o700)
    subjects = output / "subjects"
    subjects.mkdir(mode=0o700)
    for name, subject in evidence.items():
        write(subjects, name + ".json", subject)
    digests = {name: write(output, name, data) for name, data in payload.items()}
    sys.stdout.buffer.write(
        encode(
            {
                "action": args.action,
                "scope": "BENCHMARK_OBSERVATIONS_ONLY",
                "sha256": digests,
                "exit": code,
                "g8Decision": None,
                "releaseDecision": None,
            }
        )
    )
    return code


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    subcommands = parser.add_subparsers(dest="action", required=True)
    for action in ("inspect", "publish"):
        command = subcommands.add_parser(action, allow_abbrev=False)
        for key in ["schedule", "ledger"] + (["reviews"] if action == "publish" else []):
            command.add_argument("--" + key, required=True, type=Path)
            command.add_argument("--" + key + "-sha256", required=True, type=pin)
        for name in ("prepared", "out"):
            command.add_argument("--" + name, required=True, type=Path)
    try:
        return process(parser.parse_args())
    except (
        ValueError,
        KeyError,
        TypeError,
        AttributeError,
        IndexError,
        OSError,
        subprocess.SubprocessError,
        RecursionError,
        OverflowError,
    ) as error:
        print("Rejected evidence:", error, file=sys.stderr)
        return 3


if __name__ == "__main__":
    os.umask(0o077)
    raise SystemExit(main())
