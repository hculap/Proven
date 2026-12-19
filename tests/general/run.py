"""Validate the independent G7 schema and exercise the controller-verified echo ELF."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
import traceback
from pathlib import Path

if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    __package__ = "general"

from wire.corpus import request
from wire.local import Artifact, Log, Session, Stale, encoded, now, receive
from wire.response import Mismatch, check_response, require

from .cases import Vector, coverage, vectors
from .expect import HERE, MANIFEST, check_declaration, decoded, exact_response
from .openapi import LOCK, validate


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _read(path: Path) -> bytes:
    if path.is_symlink() or not path.is_file():
        raise Stale(f"missing or redirected input {path.name}")
    return path.read_bytes()


def _inputs(args: argparse.Namespace) -> dict:
    protected = [MANIFEST, LOCK, *HERE.glob("*.py"), *(HERE.parent / "wire").glob("*.py")]
    files = {path.relative_to(HERE.parent).as_posix(): _sha(_read(path)) for path in protected}
    files["application/api.toml"] = _sha(_read(args.manifest))
    files["artifacts/openapi.json"] = _sha(_read(args.openapi))
    return files


def _exchange(server: Session, case: Vector, *, split: int | None = None) -> bytes:
    expected = {"operationId": case.operation, "field": case.field, "status": case.status, "allow": case.allow,
                "body": {"sha256": _sha(case.body)} if isinstance(case.body, bytes) else case.body}
    raw = bytearray()
    start = now()
    closed = None
    match = False
    try:
        with server.connected() as client:
            if split is not None:
                client.sendall(case.wire[:split])
                server.await_partial_read(client.getsockname()[1])
                client.sendall(case.wire[split:])
            else:
                client.sendall(case.wire)
            closed = receive(client, raw, start + 7)
        server.live()
        body = check_response(case, bytes(raw))
        if not case.head and isinstance(case.body, dict):
            exact_response(body, case.body)
        match = True
        return body
    except (TimeoutError, ConnectionError) as exc:
        raise Mismatch(f"{case.name}: {exc}") from exc
    finally:
        server.log.event("exchange", pid=server.pid, case=case.name, expected=expected,
                         requestBase64=encoded(case.wire), responseBase64=encoded(raw),
                         split=split, matched=match, close=closed, elapsed=now() - start)


def _live(args: argparse.Namespace, run_id: str, cases: list[Vector], oas: bytes) -> dict:
    binary = Artifact(args.elf.absolute(), args.sha256, "production")
    if not binary.path.is_file():
        raise Stale("published ELF is missing")
    binary.verify()
    if sys.platform != "linux" or os.uname().machine != "x86_64":
        raise OSError("the checked binary needs the supported Linux x86-64-v3 host")
    log = Log(args.logs / "wire", run_id, "G7", args.port or 8080, args.port is not None)
    fetch = request("GET", "/openapi.json")
    first = Vector("initial-oas", fetch, 200, oas, operation="openapi")
    last = Vector("final-oas", fetch, 200, oas, operation="openapi")
    with log.server(binary) as server:
        wire_oas = _exchange(server, first)
        (log.path / "openapi.http.json").write_bytes(wire_oas)
        before = server.settled("before")
        for case in cases:
            # Exercise arbitrary TCP splits within a UTF-8 scalar and between
            # the two escape sequences of a valid surrogate pair.
            split = None
            if case.name == "text-astral":
                split = case.wire.index("🗺".encode()) + 2
            elif case.name == "pair":
                split = case.wire.index(br"\uD83C") + 6
            _exchange(server, case, split=split)
        _exchange(server, last)
        require(server.settled("after") <= before, "increase in process-owned sockets")
    events = _read(log.path / "events.jsonl")
    count = _observed(events, server.pid, run_id, binary.digest, [first, *cases, last])
    return {"pid": server.pid, "elfSha256": binary.digest, "status": "PASS",
            "matched": count, "openapiBody": "wire/openapi.http.json",
            "logRef": "wire/events.jsonl", "logSha256": _sha(events)}


def _observed(events: bytes, pid: int, run_id: str, digest: str, schedule: list[Vector]) -> int:
    """Count captured exchanges only after matching the complete schedule and identity."""
    rows = [decoded(line, oas=True) for line in events.splitlines()]
    if not all(isinstance(row, dict) and row.get("runId") == run_id and row.get("pid") == pid
               and row.get("suite") == "G7" for row in rows):
        raise Stale("inconsistent wire log identity")
    identities = [row.get("sha256") for row in rows if row.get("event") == "live-identity"]
    if identities != [digest]:
        raise Stale("missing or inconsistent process digest")
    seen = [row for row in rows if row.get("event") == "exchange"]
    require(len(seen) == len(schedule), "incomplete exchange log")
    for row, case in zip(seen, schedule, strict=True):
        require(row.get("case") == case.name and row.get("matched") is True
                and row.get("requestBase64") == encoded(case.wire)
                and row.get("responseBase64") and row.get("close") in ("eof", "reset"),
                f"missing or incorrect capture for {case.name}")
    return len(seen)


def arguments() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--manifest", type=Path, default=MANIFEST)
    parser.add_argument("--run-id", help="controller ID, or set PROVEN_RUN_ID")
    parser.add_argument("--openapi", required=True, type=Path)
    parser.add_argument("--logs", required=True, type=Path, help="empty per-run directory")
    parser.add_argument("--oas-only", action="store_true", help="diagnostic OpenAPI check without execution")
    parser.add_argument("--elf", type=Path)
    parser.add_argument("--sha256")
    parser.add_argument("--port", type=int, help="alternate test port passed to the ELF as a decimal argument")
    args = parser.parse_args()
    if args.oas_only:
        if any(x is not None for x in (args.elf, args.sha256, args.port)):
            parser.error("--oas-only takes no executable or port")
    elif not args.elf or not args.sha256:
        parser.error("provide both --elf and --sha256, or use --oas-only")
    if args.port is not None and not 1 <= args.port <= 65535:
        parser.error("--port must be a nonzero TCP port")
    return args


def execute(args: argparse.Namespace, report: dict) -> int:
    supplied = os.environ.get("PROVEN_RUN_ID")
    if supplied is not None and args.run_id is not None and supplied != args.run_id:
        raise Stale("conflicting controller run IDs")
    run_id = supplied if supplied is not None else args.run_id
    if not run_id or not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]*", run_id):
        raise Stale("missing or invalid controller run ID")
    report.update(runId=run_id, diagnosticOnly=args.oas_only)
    args.logs.mkdir(parents=True, exist_ok=True)
    if args.logs.is_symlink() or any(args.logs.iterdir()):
        raise Stale("refusing to mix or redirect evidence")
    code = 0
    try:
        report["stage"] = "declaration"
        report["inputs"] = _inputs(args)
        for key, path in (("general/api.toml", MANIFEST), ("application/api.toml", args.manifest)):
            body = _read(path)
            if _sha(body) != report["inputs"][key]:
                raise Stale("fixture changed during declaration check")
            check_declaration(body)
        report["stage"] = "coverage"
        cases = vectors()
        report["coverage"] = coverage(cases)
        report["stage"] = "openapi"
        oas = _read(args.openapi)
        if _sha(oas) != report["inputs"]["artifacts/openapi.json"]:
            raise Stale("OpenAPI changed during schema check")
        report["openapi"] = validate(oas, cases)
        if not args.oas_only:
            report["stage"] = "wire"
            report["wire"] = _live(args, run_id, cases, oas)
        report["stage"] = "freshness"
        if _inputs(args) != report["inputs"]:
            raise Stale("inputs changed during the wire check")
        report["stage"] = "complete"
    except (Mismatch, Stale, OSError, ValueError, ImportError, RuntimeError) as exc:
        code = 3 if isinstance(exc, Stale) else 5 if isinstance(exc, Mismatch) else 6
        if report["stage"] == "wire":
            report["wire"] = {"status": "FAIL" if code == 5 else "ERROR"}
            if (args.logs / "wire/events.jsonl").is_file():
                report["wire"]["logRef"] = "wire/events.jsonl"
        report.update(reason=str(exc), logRef="failure.log")
        (args.logs / "failure.log").write_text(traceback.format_exc(), encoding="utf-8")
    report.update(exit=code, status={0: "PASS", 5: "FAIL"}.get(code, "ERROR"),
                  completeWireCoverage=not args.oas_only and code == 0)
    (args.logs / "general.json").write_text(json.dumps(report, sort_keys=True) + "\n", encoding="utf-8")
    return code


def main() -> int:
    report = {"scope": "G7-echo", "profile": "general-v1", "proofStatus": "UNVERIFIED",
              "wire": {"status": "NOT_RUN"}, "completeWireCoverage": False}
    try:
        code = execute(arguments(), report)
    except (Stale, OSError) as exc:
        code = 3 if isinstance(exc, Stale) else 6
        report.update(exit=code, status="ERROR", reason=str(exc))
    print(json.dumps(report, sort_keys=True))
    return code


if __name__ == "__main__":
    sys.exit(main())
