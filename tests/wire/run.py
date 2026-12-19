"""Run independent wire checks against controller-verified native artifacts."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
import threading
import traceback
from pathlib import Path

if not __package__:  # Direct invocation under python3 -I -B
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    __package__ = "wire"

from . import suites
from .local import Artifact, Log, Stale
from .response import Mismatch

PRODUCTION = ("T04", "T05", "T06", "T07", "T09")
ALL = (*PRODUCTION, "T08", "T13")


def arguments() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--elf", required=True, type=Path)
    parser.add_argument("--sha256", required=True)
    parser.add_argument("--openapi", required=True, type=Path)
    parser.add_argument("--logs", required=True, type=Path, help="empty per-run directory")
    parser.add_argument("--run-id", help="controller ID, or set PROVEN_RUN_ID")
    parser.add_argument("--suite", action="append", choices=ALL, help="repeat to select wire subsets")
    parser.add_argument(
        "--extension", action="store_true", help="five-route profile, includes T13 wire vectors"
    )
    parser.add_argument(
        "--port", type=int, help="pass this port to the executable instead of its default 8080"
    )
    for role in ("instrumented", "pressure"):
        parser.add_argument(f"--{role}-elf", type=Path)
        parser.add_argument(f"--{role}-sha256")
    args = parser.parse_args()
    if args.port is not None and not 1 <= args.port <= 65535:
        parser.error("--port must be a nonzero TCP port")
    for role in ("instrumented", "pressure"):
        if bool(getattr(args, f"{role}_elf")) != bool(getattr(args, f"{role}_sha256")):
            parser.error(f"--{role}-elf and --{role}-sha256 are a pair")
    if args.suite:
        if len(set(args.suite)) != len(args.suite):
            parser.error("repeated suite ID")
        if "T08" in args.suite and not args.instrumented_elf:
            parser.error("T08 requires an instrumented ELF")
        if "T13" in args.suite and not args.extension:
            parser.error("T13 requires --extension")
    return args


def execute(args: argparse.Namespace) -> tuple[dict, int]:
    run = os.environ.get("PROVEN_RUN_ID")
    if args.run_id is not None and run is not None and args.run_id != run:
        raise Stale("Conflicting controller run IDs")
    run = args.run_id if args.run_id is not None else run
    if not run or not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]*", run):
        raise Stale("Missing or invalid controller run ID")

    production = Artifact(args.elf.absolute(), args.sha256, "production")
    artifacts = {"production": production}
    for role in ("instrumented", "pressure"):
        path = getattr(args, f"{role}_elf")
        if path:
            artifacts[role] = Artifact(path.absolute(), getattr(args, f"{role}_sha256"), role)
    if len({a.digest for a in artifacts.values()}) != len(artifacts):
        raise Stale("Use distinct verified artifacts for production, tracing and pressure")
    for artifact in artifacts.values():
        artifact.verify()
    if sys.platform != "linux" or os.uname().machine != "x86_64":
        raise OSError("Native acceptance requires a compatible Linux x86-64-v3 host")
    if args.openapi.is_symlink() or not args.openapi.is_file():
        raise Stale("Expected a regular OpenAPI artifact")
    oas = args.openapi.read_bytes()
    if not oas:
        raise Stale("Empty OpenAPI artifact")
    args.logs.mkdir(parents=True, exist_ok=True)
    if args.logs.is_symlink() or any(args.logs.iterdir()):
        raise Stale("Refusing to overwrite, mix or redirect wire evidence")

    default = list(PRODUCTION)
    if args.instrumented_elf:
        default.append("T08")
    if args.extension:
        default.append("T13")
    selected = args.suite or default
    observations = {}
    report = {
        "runId": run,
        "scope": "wire",
        "profile": "extension" if args.extension else "base",
        "sha256": {name: artifact.digest for name, artifact in artifacts.items()},
        "openapiSha256": hashlib.sha256(oas).hexdigest(),
        "selectionOnly": args.suite is not None,
        "results": observations,
        "omitted": [s for s in ALL if s not in selected and (s != "T13" or args.extension)],
    }
    errors = set()
    for suite in selected:
        log = Log(args.logs / suite, run, suite, args.port or 8080, args.port is not None)
        result = observations[suite] = {"logRef": f"{suite}/events.jsonl"}
        try:
            log.event("start", profile=report["profile"], openapiSha256=report["openapiSha256"])
            match suite:
                case "T04":
                    result.update(suites.journey(log, production, oas))
                case "T05":
                    result.update(suites.inputs(log, production, args.extension))
                case "T06":
                    result.update(suites.schema(log, production, oas))
                case "T07":
                    result.update(suites.network(log, production, artifacts.get("pressure")))
                case "T08":
                    result.update(suites.trace(log, artifacts["instrumented"], oas, args.extension))
                case "T09":
                    result.update(suites.state(log, production))
                case "T13":
                    result.update(suites.extension_vectors(log, production))
                case _:
                    raise ValueError(f"Unknown suite {suite}")
            result["status"] = "PASS"
        except (Stale, Mismatch, OSError, threading.BrokenBarrierError, ValueError) as exc:
            code = 3 if isinstance(exc, Stale) else 5 if isinstance(exc, Mismatch) else 6
            errors.add(code)
            result.update(status="FAIL" if code == 5 else "ERROR", reason=str(exc), exit=code)
            log.event("failure", error=type(exc).__name__, traceback=traceback.format_exc())
        result.update(sessions=log.sessions, exchanges=log.probes)
        log.event("finish", **result)
        if 3 in errors:
            break

    try:
        for artifact in artifacts.values():
            artifact.verify()
        if args.openapi.is_symlink() or args.openapi.read_bytes() != oas:
            raise Stale("OpenAPI changed during wire tests")
    except (OSError, Stale) as exc:
        report["reason"] = str(exc)
        errors.add(3)
    report["completeWireCoverage"] = (
        not args.suite and not errors and not report["omitted"] and "pressure" in artifacts
    )
    report["exit"] = next((code for code in (6, 3, 5) if code in errors), 0)
    report["status"] = {0: "PASS", 5: "FAIL"}.get(report["exit"], "ERROR")
    (args.logs / "wire.json").write_text(json.dumps(report, sort_keys=True) + "\n", encoding="utf-8")
    return report, report["exit"]


def main() -> int:
    try:
        report, code = execute(arguments())
    except (OSError, Stale) as exc:
        code = 3 if isinstance(exc, Stale) else 6
        report = {"scope": "wire", "status": "ERROR", "reason": str(exc), "exit": code}
    print(json.dumps(report, sort_keys=True))
    return code


if __name__ == "__main__":
    sys.exit(main())
