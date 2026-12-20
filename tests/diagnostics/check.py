"""Audit selected, independently identified AG04 records. Nothing here issues a gate decision."""

import argparse
import json
import subprocess
import sys
import tarfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))

import controls
import evidence
import protocol
import study


def arguments(*, tests=False):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--inputs", type=Path, required=True, help="private original evidence root"
    )
    parser.add_argument(
        "--public", type=Path, required=True, help="public evidence root under docs"
    )
    return parser.parse_known_args() if tests else parser.parse_args()


def audit(cli, mcp, samples):
    private = samples["installed"]
    rows = [record for cases in private.values() for record in cases.values()]
    counts = {
        code: {
            "calls": sum(c["code"] == code for c in rows),
            "records": sum(c["records"] for c in rows if c["code"] == code),
        }
        for code in ("OPEN_GOAL", "UNKNOWN_DIAGNOSTIC")
    }
    evidence.need(
        counts
        == {
            "OPEN_GOAL": {"calls": 6, "records": 9},
            "UNKNOWN_DIAGNOSTIC": {"calls": 5, "records": 7},
        }
        and set(samples["written"]) == {"AI07-A", "AI07-B", "AI07-C"},
        "incomplete installed roster",
    )
    return {
        "observation": "MATCHED_SELECTED_RECORDS",
        "sources": {
            "qualification": evidence.MEASUREMENT,
            "mcp": evidence.MCP_LEDGER,
            "publication": evidence.MCP_SUMS,
            "subjects": evidence.STUDY,
        },
        "qualification": {
            "run": evidence.Q,
            "revision": evidence.SUBJECT,
            "binary": evidence.SOURCE_EXE,
            "observed": controls.verify(*cli),
        },
        "protocol": {
            "run": evidence.M,
            "revision": protocol.REVISION,
            "binary": evidence.SOURCE_EXE,
            "observed": protocol.verify(mcp),
        },
        "study": {
            "revision": evidence.SDK,
            "binary": evidence.INSTALLED,
            "installedCounts": counts,
            "observed": samples,
        },
        "limitations": [
            "Only enumerated observations. No release, grading or universal diagnostic decision.",
            "The malformed TOML edit is reconstructed. No raw compiler log exists for this parser refusal.",
            "CLI timeout joins by run and frozen engine metrics. Its diagnostic logRef is null.",
            "MCP timeout has no run, invocation or tool log reference. Attribution uses request and session only.",
            "Compiler prose inside facts is verbatim evidence. The checked repair instruction is suggestedAction.",
            "AI07 is a written stop. T03 is a different native proof rejection, with engine-level records.",
            "The M-EXACT and successor examples are independent source evaluations, without executing failed code.",
        ],
    }


def main():
    args = arguments()
    try:
        result = audit(
            evidence.qualification(args.inputs, args.public),
            evidence.mcp_files(args.inputs, args.public),
            study.study(args.inputs / "study", args.public.parent / "trials/briefs"),
        )
    except (
        ValueError,
        TypeError,
        KeyError,
        IndexError,
        AttributeError,
        OSError,
        EOFError,
        OverflowError,
        RecursionError,
        tarfile.TarError,
        subprocess.SubprocessError,
    ) as exc:
        # Never echo arbitrary log text, private paths or source material on a failed check.
        print(
            json.dumps(
                {
                    "observation": "INCOMPLETE_OR_MISMATCH",
                    "reason": str(exc)
                    if isinstance(exc, evidence.Mismatch)
                    else type(exc).__name__,
                }
            )
        )
        return 1
    print(json.dumps(result, sort_keys=True, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
