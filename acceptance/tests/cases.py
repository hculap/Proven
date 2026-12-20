"""Private v1 operator stimuli, with expected decisions fixed before execution.

These are synthetic records for the standalone checker. No imports from
the product. No real execution, authentication or approval is simulated.
"""

from __future__ import annotations

import argparse
from copy import deepcopy
import hashlib
import json
from pathlib import Path
import subprocess
import time
from typing import Any, Iterator

MAX = 2**64 - 1
PR = tuple(range(1, 13))
ORIGINAL = PR + (13, 14, 114, 101, 102, 103, 104, 105, 106)
PUBLIC = ORIGINAL + (107, 108, 109, 201, 202, 203, 204, 205, 206,
                     301, 302, 303, 304, 305, 306, 401, 402, 403, 404, 405)


def words(item: Any) -> Iterator[int]:
    """Ordered dicts and tuples are fixed-width groups, lists are vectors."""
    if type(item) is int:
        if not 0 <= item <= MAX:
            raise ValueError("unrepresentable integer")
        yield item
        return
    if isinstance(item, list):
        yield len(item)
    elif isinstance(item, dict):
        item = item.values()
    elif not isinstance(item, tuple):
        raise ValueError(f"unrepresentable record {type(item)}")
    for child in item:
        yield from words(child)


def line(item: Any) -> bytes:
    return (" ".join(map(str, words(item))) + "\n").encode("ascii")


def subject(profile: int, inputs: int, run: int) -> dict:
    scope = dict(project=7, profile=profile, inputs=inputs, revision=inputs + 100, run=run)
    seal = dict(verdict=run + 200, publication=run + 300,
                verdictBytes=run + 400, publishedBytes=run + 400, elf=run + 400)
    return dict(scope=scope, seal=seal)


def node(k: int, role: int) -> dict:
    return dict(key=k, role=role, operation=k + 10, formula=k + 20,
                target=k + 30, arguments=k + 40, edges=k + 50,
                source=k + 60, effects=k + 70)


def request(stage: int, *, standalone: bool = False, overlay: bool = False,
            transport: int = 1, shape: int | None = None) -> dict:
    scheme = 1 if standalone else 2
    parent = subject(scheme, 30, 101)
    trust = dict(project=7, profile=scheme, policy=8, specification=9, permissions=10,
                 roots=11, checker=12, scheme=scheme, transport=transport,
                 overlay=2 if overlay else 1)
    # A retained role 3 is distinct from the current insertion at index 3.
    nodes = [node(1, 1), node(2, 2), node(3, 3)]
    if overlay:
        nodes.append(node(4, 3))
    insertions = [dict(index=3, key=4, operation=14)] if overlay else []
    world = dict(trust=trust, protected=nodes, classes=[0, 1, 2, 3, 4, 5, 6],
                 extra=[1003, 1008], insertions=insertions)
    modes = [1] if stage == 2 else [2, 1]
    if stage == 1 and overlay:
        modes.extend([3, 4, 5, 6])
    effects = [dict(target=n, access=n) for n in modes]
    authority = dict(trust=deepcopy(trust), live=deepcopy(parent["scope"]),
                     reviewed=deepcopy(parent["scope"]), active=1, isolated=1,
                     rights=deepcopy(effects))
    proposal = dict(stage=stage, scope=deepcopy(parent["scope"]), request=92,
                    effects=deepcopy(effects), measured=deepcopy(world))
    if shape is None:
        shape = 0 if stage <= 2 else 1 if stage == 3 else 2
    data = dict(version=1, stage=stage, nonce=91, request=92, world=world,
                authority=authority, proposal=proposal, shape=shape)
    if shape == 0:
        return data
    data["seal"] = deepcopy(parent["seal"])
    if shape == 2:
        prefix = {5: ORIGINAL, 6: PUBLIC}.get(stage, () if standalone else PR)
        keys = prefix + tuple(world["extra"])
        roles = {
            8: deepcopy(parent) if standalone else subject(scheme, 31, 102),
            13: subject(3, 32, 103) if stage >= 5 else deepcopy(parent),
            14: subject(scheme, 30, 104) if stage >= 5 else deepcopy(parent),
            114: subject(3, 32, 105) if stage >= 5 else deepcopy(parent),
        }
        data["links"] = dict(probe=roles[8], extension=roles[13],
                             reproduction=roles[14], replay=roles[114],
                             transcript=93, traces=[10000 + k for k in keys])
    proofs = [dict(node=deepcopy(row), bound=deepcopy(parent),
                   status=2 if row["role"] == 2 else 1, full=1, executed=1,
                   production=1, log=5000 + row["key"]) for row in nodes]
    data["build"] = dict(before=deepcopy(parent["scope"]), after=deepcopy(parent["scope"]),
                         verdict=deepcopy(parent), published=deepcopy(parent),
                         transport=transport, obligations=proofs)
    if shape == 2:
        checks = []
        for key in keys:
            role = roles.get(key, parent)
            checks.append(dict(key=key, parent=deepcopy(parent), subject=deepcopy(role),
                               payload=role["seal"]["elf"], status=1, full=1,
                               executed=1, log=10000 + key))
        data["report"] = dict(live=deepcopy(parent), tested=parent["seal"]["elf"],
                              transcript=93, final=deepcopy(parent["scope"]), checks=checks)
    return data


def changed(data: dict, path: str, replacement: Any) -> dict:
    result = deepcopy(data)
    obj = result
    for part in path.split(".")[:-1]:
        obj = obj[int(part) if isinstance(obj, list) else part]
    final = path.split(".")[-1]
    key = int(final) if isinstance(obj, list) else final
    if obj[key] == replacement:
        raise ValueError(f"ineffective change to {path}")
    obj[key] = deepcopy(replacement)
    return result


def decisions() -> Iterator[tuple[str, dict, int]]:
    for stage, name in enumerate(("authorize", "read", "build", "b15", "native", "public"), 1):
        yield f"pass-{name}", request(stage), 0
    yield "pass-standalone", request(4, standalone=True), 0
    yield "pass-overlay", request(4, standalone=True, overlay=True), 0
    yield "pass-bridge-worker", request(3, transport=2), 0
    yield "bridge-cannot-release", request(5, transport=2), 4
    yield "standalone-cannot-release", request(5, standalone=True), 4
    yield "active-extension-cannot-release", request(5, overlay=True), 4
    yield "artifact-is-not-tested", request(4, shape=1), 2
    yield "artifact-is-not-release", request(5, shape=1), 2
    yield "preflight-is-not-build", request(3, shape=0), 2
    yield "preflight-is-not-release", request(6, shape=0), 2
    yield "display-rejects-proof-shape", request(2, shape=1), 2

    auth = request(1, overlay=True)
    yield "pass-all-writes", auth, 0
    yield "pass-largest-nonce", changed(auth, "nonce", MAX), 0
    for path, replacement in {
        "nonce": 0, "authority.active": 0, "authority.isolated": 0,
        "authority.trust.checker": 999, "authority.reviewed.inputs": 912,
        "authority.reviewed.revision": 913, "proposal.request": 999,
        "proposal.stage": 3, "proposal.scope.project": 999, "proposal.scope.profile": 999,
        "proposal.scope.inputs": 999, "proposal.scope.revision": 999, "proposal.scope.run": 999,
        "proposal.effects": [], "proposal.effects.2.access": 4,
        "proposal.measured.classes.1": 3, "proposal.measured.extra": [1003],
        "proposal.measured.insertions": [], "proposal.measured.protected.1.edges": 500,
        "proposal.measured.protected.0.formula": 500,
        "proposal.measured.protected.1.source": 500,
        "proposal.measured.protected.3.role": 1,
    }.items():
        yield f"authorization-{path}", changed(auth, path, replacement), 1
    for key in ("policy", "specification", "permissions", "roots", "checker", "overlay", "transport"):
        yield f"local-override-{key}", changed(auth, f"proposal.measured.trust.{key}", 17), 1
    for key, value in {
        "insertions.0.key": 3, "insertions.0.index": MAX, "insertions.0.operation": 13,
        "insertions": [], "protected": auth["world"]["protected"][:-1],
        "protected.3.role": 1, "protected.1.key": 1,
        "classes.0": 1, "classes.1": 0, "classes.2": 1, "classes.6": 7,
        "extra": [1003, 1003],
    }.items():
        data = changed(auth, f"world.{key}", value)
        data["proposal"]["measured"] = deepcopy(data["world"])
        yield f"malformed-baseline-{key}", data, 1
    for name, target, access in (
        ("reserved", 0, 1), ("protected-alias", 1, 3), ("wrong-write", 5, 3),
        ("past-last", 7, 1), ("max-slot", MAX, 1), ("unknown", 1, 7),
    ):
        data = changed(auth, "proposal.effects.2", dict(target=target, access=access))
        data["authority"]["rights"] = deepcopy(data["proposal"]["effects"])
        yield f"scope-{name}", data, 1
    base = request(1)
    for result in (base["authority"]["rights"], base["proposal"]["effects"]):
        result.append(dict(target=6, access=6))
    yield "no-overlay-write", base, 1
    read = request(2)
    read["authority"]["isolated"] = 0
    read["authority"]["reviewed"]["inputs"] = 999
    yield "pass-read-only-unreviewed", read, 0
    for result in (read["authority"]["rights"], read["proposal"]["effects"]):
        result.append(dict(target=2, access=2))
    yield "read-cannot-execute", read, 1

    proof = request(3, overlay=True)
    for code, name in ((0, "missing"), (2, "structural"), (3, "open"), (4, "assumed"),
                       (5, "partial"), (6, "error"), (77, "unknown")):
        yield f"unproved-{name}", changed(proof, "build.obligations.0.status", code), 3
    for field in ("key", "role", "operation", "formula", "target", "arguments", "edges", "source", "effects"):
        yield f"wrong-claim-{field}", changed(proof, f"build.obligations.0.node.{field}", 900), 3
    for field in ("project", "profile", "inputs", "revision", "run"):
        yield f"wrong-proof-{field}", changed(proof, f"build.obligations.0.bound.scope.{field}", 900), 3
    for field in ("verdict", "publication", "verdictBytes", "publishedBytes", "elf"):
        yield f"wrong-build-{field}", changed(proof, f"build.verdict.seal.{field}", 900), 3
    for path, value in {
        "before.inputs": 900, "after.inputs": 900, "published.seal.elf": 900,
        "published.scope.run": 900, "obligations.0.full": 0, "obligations.0.executed": 0,
        "obligations.0.production": 0, "obligations.0.log": 0, "obligations.1.production": 0,
        "obligations.3.status": 2, "transport": 2,
    }.items():
        yield f"build-{path}", changed(proof, f"build.{path}", value), 3
    rows = proof["build"]["obligations"]
    for name, replacement in {
        "short": rows[:-1], "extra": rows + [rows[0]], "reordered": rows[::-1],
        "duplicate": [rows[0], rows[0], *rows[2:]], "empty": [],
    }.items():
        yield f"proof-count-{name}", changed(proof, "build.obligations", replacement), 3
    mixed = deepcopy(proof)
    for seal in [mixed["seal"], mixed["build"]["verdict"]["seal"],
                 mixed["build"]["published"]["seal"],
                 *(row["bound"]["seal"] for row in mixed["build"]["obligations"])]:
        seal["publishedBytes"] = 900
    yield "all-observers-mismatched-payload", mixed, 3

    release = request(5)
    for path, value in {
        "links.probe.scope.run": 999, "links.extension.scope.run": 101,
        "links.reproduction.scope.run": 103, "links.replay.scope.run": 104,
        "links.replay.scope.profile": 2, "links.traces.0": 999, "links.traces": [],
        "report.live.seal.elf": 502, "report.tested": 502, "report.transcript": 0,
        "report.final.inputs": 999, "report.checks.0.key": 2,
        "report.checks.0.parent.scope.run": 999, "report.checks.0.subject.seal.elf": 999,
        "report.checks.0.payload": 999, "report.checks.0.status": 0,
        "report.checks.0.full": 0, "report.checks.0.executed": 0, "report.checks.0.log": 999,
        "report.checks.7.subject.seal.elf": 501, "report.checks.12.subject.scope.run": 101,
        "report.checks.13.subject.scope.run": 101, "report.checks.14.subject.scope.run": 101,
    }.items():
        yield f"test-{path}", changed(release, path, value), 4
    rows = release["report"]["checks"]
    for name, replacement in {
        "short": rows[:-1], "extra": rows + [rows[0]], "reordered": rows[::-1],
        "missing-mutation": rows[:9] + rows[10:], "empty": [],
    }.items():
        yield f"test-count-{name}", changed(release, "report.checks", replacement), 4
    reduced = request(4)
    reduced["stage"] = reduced["proposal"]["stage"] = 5
    yield "strict-is-not-original", reduced, 4
    reduced = request(5)
    reduced["stage"] = reduced["proposal"]["stage"] = 6
    yield "original-is-not-public", reduced, 4
    for key in (107, 108, 109, 201, 206, 301, 305, 306, 401, 405):
        data = request(6)
        position = PUBLIC.index(key)
        del data["report"]["checks"][position]
        del data["links"]["traces"][position]
        yield f"missing-public-role-{key}", data, 4


def malformed() -> Iterator[tuple[str, bytes]]:
    frame = line(request(1))
    records = frame.rstrip(b"\n").split(b" ")
    # The first ten trusted World columns follow the four-word header.
    bad_count = records.copy()
    bad_count[14] = str(MAX).encode("ascii")
    yield "empty", b""
    yield "lf", b"\n"
    yield "non-ascii", b"\xff" + frame
    yield "zero-padded", b"0" + frame
    yield "oversized-word", b"18446744073709551616" + frame[1:]
    yield "positive-sign", b"+" + frame
    yield "negative-sign", b"-" + frame
    yield "leading-space", b" " + frame
    yield "double-space", frame.replace(b" ", b"  ", 1)
    yield "tab", frame.replace(b" ", b"\t", 1)
    yield "trailing-space", frame[:-1] + b" \n"
    yield "crlf", frame[:-1] + b"\r\n"
    yield "no-lf", frame[:-1]
    yield "nul", frame[:-1] + b"\x00\n"
    yield "two-frames", frame + frame
    yield "second-lf", frame + b"\n"
    yield "trailing-word", frame[:-1] + b" 0\n"
    yield "body-missing", b" ".join(records[:-1]) + b"\n"
    yield "early-eof", b" ".join(records[:20]) + b"\n"
    yield "unbounded-count", b" ".join(bad_count) + b"\n"
    for field in ("version", "stage", "shape"):
        yield f"unknown-{field}", line(changed(request(1), field, 99))
    yield "missing-proof-field", line(request(3)).rsplit(b" ", 1)[0] + b"\n"
    yield "missing-test-field", line(request(6)).rsplit(b" ", 1)[0] + b"\n"
    yield "oversize", b"0" * 16_777_216 + b"\n"


def cases() -> Iterator[tuple[str, bytes, int, bytes]]:
    challenges: set[int] = set()
    requests: set[int] = set()
    for index, (name, template, reason) in enumerate(decisions(), start=1):
        # Some templates are reused as parents of negative cases. Assign
        # challenges to a private copy and never change other expectations.
        data = deepcopy(template)
        if data["nonce"] == 91:
            data["nonce"] += index * 100
        if data["proposal"]["request"] == data["request"]:
            data["proposal"]["request"] += index * 100
        data["request"] += index * 100
        if data["nonce"] in challenges or data["request"] in requests:
            raise ValueError(f"duplicate synthetic challenge in {name}")
        challenges.add(data["nonce"])
        requests.add(data["request"])
        response = line((1, data["stage"], data["nonce"], data["request"], reason))
        yield name, line(data), 0, response
    for name, raw in malformed():
        yield f"malformed-{name}", raw, 2, b""


def sha(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def digest(path: Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def execute(binary: Path, payload: bytes, folder: Path) -> dict:
    start = time.monotonic_ns()
    try:
        proc = subprocess.run(
            [str(binary)], input=payload, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, cwd=folder, env={}, timeout=10,
            check=False, close_fds=True,
        )
        out, err, code, error = proc.stdout, proc.stderr, proc.returncode, None
    except subprocess.TimeoutExpired as exc:
        out, err, code, error = exc.stdout or b"", exc.stderr or b"", None, "timeout"
    except OSError as exc:
        out, err, code, error = b"", b"", None, str(exc)
    elapsed = time.monotonic_ns() - start
    (folder / "stdout").write_bytes(out)
    (folder / "stderr").write_bytes(err)
    return dict(exit=code, stdoutSha256=sha(out), stderrSha256=sha(err),
                elapsedNs=elapsed, error=error)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("vectors", "run"))
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--binary", type=Path)
    parser.add_argument("--sha256")
    args = parser.parse_args()
    binary = None
    if args.action == "run":
        if not args.binary or not args.sha256:
            parser.error("run needs the checked binary and its trusted SHA-256")
        binary = args.binary.resolve(strict=True)
        if not binary.is_file() or digest(binary) != args.sha256:
            parser.error("checker identity differs from trusted digest")
    elif args.binary or args.sha256:
        parser.error("vectors takes no executable")
    args.out.mkdir(exist_ok=False, parents=True)
    total = 0
    failed = []
    with (args.out / "cases.jsonl").open("x", encoding="utf-8") as log:
        for name, payload, expected_exit, expected_stdout in cases():
            folder = args.out / name
            folder.mkdir()
            (folder / "stdin").write_bytes(payload)
            (folder / "expected").write_bytes(expected_stdout)
            row = dict(name=name, inputSha256=sha(payload), size=len(payload),
                       expectedExit=expected_exit, expectedStdout=expected_stdout.decode())
            if binary:
                observed = execute(binary, payload, folder)
                row["actual"] = observed
                if (observed["exit"] != expected_exit or observed["error"]
                        or (folder / "stdout").read_bytes() != expected_stdout
                        or (folder / "stderr").read_bytes()):
                    failed.append(name)
            print(json.dumps(row, sort_keys=True), file=log, flush=True)
            total += 1
    if binary and digest(binary) != args.sha256:
        failed.append("executable-changed")
    result = dict(mode=args.action, cases=total, checkerSha256=args.sha256,
                  casesSha256=digest(args.out / "cases.jsonl"), driverSha256=digest(Path(__file__)),
                  failed=failed if binary else None,
                  result=("FAIL" if failed else "PASS") if binary else "NOT_RUN")
    summary = json.dumps(result, sort_keys=True)
    (args.out / "summary.json").write_text(summary + "\n", encoding="utf-8")
    print(summary)
    return 5 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
