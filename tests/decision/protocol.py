"""Independent process tests for Proven's private numeric decision protocol v1."""

import argparse
import hashlib
import json
import platform
import re
import stat
import subprocess
import sys
import time
from pathlib import Path

MAX_WORD = 2**64 - 1
MAX_FRAME = 16_777_216

# Independent transcription of the required ordered roles in acceptance/README.md.
PR = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12]
NATIVE = PR + [13, 14, 114, 101, 102, 103, 104, 105, 106]
PUBLIC = NATIVE + [
    107,
    108,
    109,
    201,
    202,
    203,
    204,
    205,
    206,
    301,
    302,
    303,
    304,
    305,
    306,
    401,
    402,
    403,
    404,
    405,
]
ROLES = {8: "probe", 13: "extension", 14: "reproduction", 114: "replay"}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def encode(value):
    """Records concatenate fields in insertion order. Only vectors get counts."""
    if isinstance(value, dict):
        return b" ".join(encode(v) for v in value.values())
    if isinstance(value, list):
        return b" ".join([encode(len(value)), *(encode(v) for v in value)])
    if isinstance(value, bytes):  # Pre-encoded count corruption or large zero run.
        return value
    require(type(value) is int and 0 <= value <= MAX_WORD, "bad fixture word")
    return str(value).encode("ascii")


def edit(record, path, value):
    """Copy only the named occurrence, even if it shares a positive fixture."""
    key, _, tail = path.partition(".")
    key = int(key) if isinstance(record, list) else key
    old = record[key]
    new = record.copy()
    new[key] = edit(old, tail, value) if tail else value
    require(old != new[key], f"no change to {path}")
    return new


def node(key, role, op):
    return {
        "key": key,
        "role": role,
        "op": op,
        "formula": key + 100,
        "target": key + 200,
        "arguments": key + 300,
        "edges": key + 400,
        "source": key + 500,
        "effects": key + 1300,
    }


def bound(run, profile, inputs, revision, elf):
    scope = {"project": 70, "profile": profile, "inputs": inputs, "revision": revision, "run": run}
    seal = {
        "verdict": run + 2000,
        "publication": run + 3000,
        "verified": elf,
        "published": elf,
        "elf": elf,
    }
    return {"scope": scope, "seal": seal}


def packet(stage, *, scheme=2, transport=1, overlay=1, extra=(1001, 9999)):
    # Two distinct operations use a shared dependency. A retained historical
    # extension is separate from the two active insertions in the overlay case.
    nodes = [node(101, 1, 55), node(108, 2, 56), node(109, 1, 57), node(117, 3, 58)]
    insertions = []
    if overlay == 2:
        nodes = [node(90, 3, 53), *nodes, node(120, 3, 59)]
        insertions = [{"index": 0, "key": 90, "op": 53}, {"index": 5, "key": 120, "op": 59}]
    trust = {
        "project": 70,
        "profile": 71,
        "policy": 72,
        "spec": 73,
        "permissions": 74,
        "roots": 75,
        "checker": 76,
        "scheme": scheme,
        "transport": transport,
        "overlay": overlay,
    }
    world = {
        "trust": trust,
        "nodes": nodes,
        "classes": [0, 2, 0, 1, 4, 5, 6, 3],
        "extra": list(extra),
        "insertions": insertions,
    }
    effects = [{"target": 1, "access": 2}, {"target": 3, "access": 1}]
    if stage == 2:
        effects = [{"target": 3, "access": 1}, {"target": 7, "access": 1}]
    parent = bound(701, 71, 801, 901, 1201)
    scope = parent["scope"]
    auth = {
        "trust": trust,
        "live": scope,
        "reviewed": scope,
        "active": 1,
        "isolated": 1,
        "rights": effects,
    }
    proposed = {
        "stage": stage,
        "scope": scope,
        "request": 4801,
        "effects": effects,
        "measured": world,
    }
    request = {
        "version": 1,
        "stage": stage,
        "nonce": 3901,
        "request": 4801,
        "world": world,
        "auth": auth,
        "proposed": proposed,
        "shape": 0,
    }
    if stage < 3:
        return request
    proofs = [
        {
            "node": n,
            "bound": parent,
            "status": 2 if n["role"] == 2 else 1,
            "full": 1,
            "executed": 1,
            "production": 1,
            "log": 5000 + n["key"],
        }
        for n in nodes
    ]
    build = {
        "before": scope,
        "after": scope,
        "verdict": parent,
        "published": parent,
        "transport": transport,
        "proofs": proofs,
    }
    if stage == 3:
        return request | {"shape": 1, "seal": parent["seal"], "build": build}
    keys = {4: PR if scheme == 2 else [], 5: NATIVE, 6: PUBLIC}[stage] + list(extra)
    subjects = {
        "probe": bound(702, 71, 802, 901, 1202) if scheme == 2 else parent,
        "extension": bound(703, 79, 803, 903, 1203) if stage >= 5 else parent,
        "reproduction": bound(704, 71, 801, 901, 1204) if stage >= 5 else parent,
        "replay": bound(705, 79, 803, 903, 1205) if stage >= 5 else parent,
    }
    links = subjects | {"transcript": 1999, "traces": [6000 + key for key in keys]}
    checks = []
    for key in keys:
        subject = subjects[ROLES[key]] if key in ROLES else parent
        checks.append(
            {
                "key": key,
                "parent": parent,
                "subject": subject,
                "payload": subject["seal"]["elf"],
                "status": 1,
                "full": 1,
                "executed": 1,
                "log": 6000 + key,
            }
        )
    report = {"live": parent, "tested": 1201, "transcript": 1999, "final": scope, "checks": checks}
    return request | {
        "shape": 2,
        "seal": parent["seal"],
        "links": links,
        "build": build,
        "report": report,
    }


def paired(p, path, value):
    """Exercise validity even when the measured copy exactly matches the baseline."""
    return edit(edit(p, "world." + path, value), "proposed.measured." + path, value)


def both_effects(p, effects):
    return edit(edit(p, "auth.rights", effects), "proposed.effects", effects)


def linked(p, role, path, value):
    """Change one linked identity on both sides to isolate its semantic check."""
    pos = PUBLIC.index(role)
    p = edit(p, f"links.{ROLES[role]}.{path}", value)
    return edit(p, f"report.checks.{pos}.subject.{path}", value)


def permissions():
    p = packet(1)
    read = packet(2)
    overlay = packet(1, overlay=2)
    execute = {"target": 1, "access": 2}
    for stage in range(1, 7):
        yield f"stage-{stage}", packet(stage), 0
    yield "u64-nonce", edit(p, "nonce", MAX_WORD), 0
    yield "u64-request", edit(edit(p, "request", MAX_WORD), "proposed.request", MAX_WORD), 0
    absent = dict.fromkeys(read["auth"]["reviewed"], 0)
    yield "unreviewed-display", edit(edit(read, "auth.reviewed", absent), "auth.isolated", 0), 0
    yield (
        "approved-edits",
        both_effects(
            overlay,
            [
                execute,
                {"target": 7, "access": 3},
                {"target": 4, "access": 4},
                {"target": 5, "access": 5},
                {"target": 6, "access": 6},
            ],
        ),
        0,
    )
    yield "overlay-proof", packet(3, overlay=2), 0
    yield "standalone", packet(4, scheme=1), 0
    yield "strict-overlay", packet(4, overlay=2), 0
    yield "strict-no-extra", packet(4, extra=()), 0
    yield "bridge-worker", packet(3, transport=2), 0
    for path in ["nonce", "auth.active", "auth.isolated", "auth.live.inputs"]:
        yield f"zero-{path}", edit(p, path, 0), 1
    yield "zero-request", edit(edit(p, "request", 0), "proposed.request", 0), 1
    for path in ["proposed.request", "proposed.stage", "auth.active", "auth.isolated"]:
        yield f"invalid-{path}", edit(p, path, MAX_WORD), 1
    for group in ["auth.trust", "proposed.measured.trust"]:
        for field in p["world"]["trust"]:
            yield f"{group}-{field}", edit(p, f"{group}.{field}", 88), 1
    for group in ["auth.reviewed", "proposed.scope"]:
        for field in p["auth"]["live"]:
            yield f"{group}-{field}", edit(p, f"{group}.{field}", 77), 1
    for name, target, access in [
        ("reserved", 0, 1),
        ("hole", 2, 1),
        ("past-end", 8, 1),
        ("huge", MAX_WORD, 1),
        ("protected-body", 3, 3),
        ("wrong-class", 7, 4),
        ("frozen-overlay", 6, 6),
        ("unknown", 1, 7),
        ("no-access", 1, 0),
    ]:
        yield name, both_effects(p, [execute, {"target": target, "access": access}]), 1
    yield "no-effects", both_effects(p, []), 1
    yield "read-as-primary", both_effects(p, [{"target": 3, "access": 1}, execute]), 1
    yield "execute-in-display", both_effects(read, [{"target": 3, "access": 1}, execute]), 1
    yield "write-in-build", both_effects(packet(3), [execute, {"target": 7, "access": 3}]), 1
    yield "extra-effective-write", edit(p, "proposed.effects.1", {"target": 4, "access": 4}), 1
    yield "missing-effect", edit(p, "proposed.effects", [execute]), 1
    yield "extra-grant", edit(p, "auth.rights", [*p["auth"]["rights"], execute]), 1
    nodes = p["world"]["nodes"]
    for name, path, value in [
        ("structural-only", "nodes", [nodes[1]]),
        ("empty-graph", "nodes", []),
        ("bad-node-order", "nodes", list(reversed(nodes))),
        ("duplicate-key", "nodes.1.key", 101),
        ("unknown-role", "nodes.2.role", 4),
        ("absent-edge", "nodes.1.edges", 0),
        ("empty-class-table", "classes", []),
        ("slot-zero", "classes.0", 2),
        ("invalid-class", "classes.7", 7),
        ("low-extra", "extra.0", 1000),
        ("duplicate-extra", "extra.1", 1001),
        ("disordered-extra", "extra", [9999, 1001]),
        ("prior-active", "insertions", [{"index": 3, "key": 117, "op": 58}]),
    ]:
        yield name, paired(p, path, value), 1
    for name, path, value in [
        ("missing-active", "insertions", []),
        ("wrong-slot", "insertions.0.index", 1),
        ("past-last-slot", "insertions.1.index", 6),
        ("huge-slot", "insertions.1.index", MAX_WORD),
        ("wrong-last-op", "insertions.1.op", 58),
        ("downgraded", "nodes.5.role", 1),
        ("unsorted-active", "insertions", list(reversed(overlay["world"]["insertions"]))),
    ]:
        yield name, paired(overlay, path, value), 1
    yield (
        "dropped-current-insertion",
        edit(overlay, "proposed.measured.insertions", [overlay["world"]["insertions"][0]]),
        1,
    )
    for field in nodes[1]:
        yield "changed-" + field, edit(p, "proposed.measured.nodes.1." + field, 99), 1
    for path, value in [
        ("nodes", [nodes[0], *nodes[2:]]),
        ("classes.7", 2),
        ("extra", []),
    ]:
        yield "changed-" + path, edit(p, "proposed.measured." + path, value), 1
    # The kernel cannot infer which imports and insertions should exist.
    yield "host-hidden-import", paired(p, "nodes", [nodes[0], *nodes[2:]]), 0
    yield (
        "host-hidden-insertion",
        paired(overlay, "insertions", overlay["world"]["insertions"][:1]),
        0,
    )


def build_and_tests():
    artifact = packet(3)
    suite = packet(6)
    for stage in range(1, 7):
        other = artifact if stage != 3 else suite
        mixed = packet(stage)
        common = list(mixed)[:7]
        mixed = {k: mixed[k] for k in common} | {k: v for k, v in other.items() if k not in common}
        yield f"wrong-shape-{stage}", mixed, 2
    no_tail = {**packet(1), "stage": 3, "proposed": artifact["proposed"]}
    yield "authority-before-shape", edit(no_tail, "auth.active", 0), 1
    yield "preflight-as-proof", no_tail, 2
    for index in (0, 1, 3):
        proof = artifact["build"]["proofs"][index]
        for status in (0, 1, 2, 3, 4, 5, 6, MAX_WORD):
            if status != proof["status"]:
                yield (
                    f"proof-{index}-status-{status}",
                    edit(artifact, f"build.proofs.{index}.status", status),
                    3,
                )
        for field in ("full", "executed", "production", "log"):
            yield f"proof-{index}-no-{field}", edit(artifact, f"build.proofs.{index}.{field}", 0), 3
    for path in ["build.before", "build.after"]:
        for field in artifact["auth"]["live"]:
            yield f"{path}-{field}", edit(artifact, f"{path}.{field}", 42), 3
    for path in [
        "build.verdict",
        "build.published",
        "build.proofs.2.bound",
        "report.live",
        "report.checks.7.parent",
        "report.checks.7.subject",
    ]:
        for part, fields in suite["report"]["live"].items():
            for field in fields:
                reason = 3 if path.startswith("build") else 4
                yield f"{path}-{part}-{field}", edit(suite, f"{path}.{part}.{field}", 42), reason
    for field in artifact["world"]["nodes"][0]:
        yield f"offered-{field}", edit(artifact, f"build.proofs.0.node.{field}", 77), 3
    rows = artifact["build"]["proofs"]
    for name, value in [
        ("no-proofs", []),
        ("missing-support", [rows[0], *rows[2:]]),
        ("duplicate", [rows[0], rows[0], *rows[2:]]),
        ("trailing-proof", [*rows, rows[0]]),
    ]:
        yield name, edit(artifact, "build.proofs", value), 3
    yield "wrong-build-transport", edit(artifact, "build.transport", 2), 3
    # A seal repeated consistently still has to be internally valid.
    for field in artifact["seal"]:
        for value in [0, 7133] if field in ("verified", "published", "elf") else [0]:
            changed = edit(artifact, f"seal.{field}", value)
            for path in [
                "build.verdict",
                "build.published",
                *(f"build.proofs.{i}.bound" for i in range(len(rows))),
            ]:
                changed = edit(changed, f"{path}.seal.{field}", value)
            yield f"consistent-seal-{field}-{value}", changed, 3
    yield "build-before-tests", edit(edit(suite, "report.tested", 0), "build.proofs.0.full", 0), 3
    yield "standalone-empty", packet(4, scheme=1, extra=()), 4
    for stage in (5, 6):
        yield f"bridge-release-{stage}", packet(stage, transport=2), 4
        yield f"overlay-release-{stage}", packet(stage, overlay=2), 4
        yield f"standalone-release-{stage}", packet(stage, scheme=1), 4
    for role in ROLES:
        yield f"foreign-role-{role}", linked(suite, role, "scope.project", 72), 4
        yield f"wrong-published-role-{role}", linked(suite, role, "seal.published", 42), 4
    for role, run in [(13, 701), (14, 703), (114, 704), (114, 703)]:
        yield f"mixed-run-{role}-{run}", linked(suite, role, "scope.run", run), 4
    for role in (14, 114):
        yield f"wrong-profile-{role}", linked(suite, role, "scope.profile", 77), 4
    same = suite
    for field in ("verified", "published", "elf"):
        same = linked(same, 8, "seal." + field, 1201)
    yield "production-for-probe", edit(same, "report.checks.7.payload", 1201), 4
    for path in [
        "report.tested",
        "report.transcript",
        "links.transcript",
        "links.traces.0",
        "report.final.run",
        "report.checks.0.key",
        "report.checks.0.status",
        "report.checks.0.executed",
        "report.checks.0.full",
        "report.checks.0.payload",
        "report.checks.0.log",
        "report.checks.42.log",
    ]:
        yield "empty-" + path, edit(suite, path, 0), 4
    yield "nonzero-stale-trace", edit(suite, "report.checks.20.log", 1999), 4
    yield "stale-transcript", edit(suite, "links.transcript", 1998), 4
    checks, traces = suite["report"]["checks"], suite["links"]["traces"]
    for i, row in enumerate(checks):
        # Delete the role from BOTH vectors. Its requirement must survive.
        omitted = edit(suite, "report.checks", checks[:i] + checks[i + 1 :])
        yield (
            f"omit-role-{row['key']}",
            edit(omitted, "links.traces", traces[:i] + traces[i + 1 :]),
            4,
        )
    yield "surplus-trace", edit(suite, "links.traces", [*traces, 999]), 4
    yield "surplus-check", edit(suite, "report.checks", [*checks, checks[-1]]), 4
    yield "reordered-checks", edit(suite, "report.checks", list(reversed(checks))), 4
    # These are intentionally *positive* at the numeric interface. The host
    # must refuse equivalent dishonest observations outside this interface.
    yield "host-proof-log", edit(artifact, "build.proofs.0.log", 88), 0
    yield "host-source-drift", linked(suite, 14, "scope.inputs", 88), 0
    yield "host-unused-subject", edit(packet(4), "links.replay.scope.project", 88), 0
    yield "host-replay", packet(3), 0


def frame_at_limit():
    """Pad both class tables with denied slots. All bytes remain meaningful."""
    p = packet(1)
    original = p["world"]["classes"]
    start = encode(original).partition(b" ")[2]
    # Each new zero adds two bytes per table. Vary nonce width for the residue.
    padding = (MAX_FRAME - len(encode(p)) - 1) // 4 - 3
    classes = encode(len(original) + padding) + b" " + start + b" 0" * padding
    raw = encode(paired(p, "classes", classes)) + b"\n"
    nonce = b"3901" + b"1" * (MAX_FRAME - len(raw))
    require(len(nonce) <= 18, "bad nonce width")
    frame = raw.replace(b" 3901 ", b" " + nonce + b" ", 1)
    require(len(frame) == MAX_FRAME, "bad frame ceiling")
    return frame, nonce


def malformed():
    p = packet(1)
    line = encode(p) + b"\n"
    yield from [
        ("empty", b""),
        ("empty-line", b"\n"),
        ("no-lf", line[:-1]),
        ("extra-lf", line + b"\n"),
        ("crlf", line[:-1] + b"\r\n"),
        ("plus", b"+" + line),
        ("minus", b"-" + line),
        ("leading-zero", b"0" + line),
        ("double-space", line.replace(b" ", b"  ", 1)),
        ("trailing-space", line[:-1] + b" \n"),
        ("leading-space", b" " + line),
        ("tab", line.replace(b" ", b"\t", 1)),
        ("nul", line[:-1] + b"\0\n"),
        ("non-ascii", line.replace(b"3901", b"\xff", 1)),
        ("two-requests", line * 2),
        ("suffix-word", line[:-1] + b" 0\n"),
        ("truncated", line.rsplit(b" ", 1)[0] + b"\n"),
        ("version", b"2" + line[1:]),
        ("unknown-phase", b"1 7" + line[3:]),
        ("unknown-shape", line[:-2] + b"3\n"),
        ("overflow-by-one", line.replace(b"3901", str(MAX_WORD + 1).encode(), 1)),
        ("overflow-zero", line.replace(b"3901", b"18446744073709551620", 1)),
    ]
    full = packet(6)
    for field in (
        "world.nodes",
        "world.classes",
        "world.extra",
        "world.insertions",
        "auth.rights",
        "proposed.effects",
        "proposed.measured.nodes",
        "proposed.measured.classes",
        "proposed.measured.extra",
        "proposed.measured.insertions",
        "links.traces",
        "build.proofs",
        "report.checks",
    ):
        yield "oversized-" + field, encode(edit(full, field, encode(MAX_WORD))) + b"\n"
    line = encode(full)
    for missing in (1, 25, 26, 27, 52):
        yield f"short-{missing}", line.rsplit(b" ", missing)[0] + b"\n"


def vectors():
    for group in (permissions, build_and_tests):
        for name, p, reason in group():
            response = f"1 {p['stage']} {p['nonce']} {p['request']} {reason}\n".encode()
            yield name, encode(p) + b"\n", 0, response
    for name, payload in malformed():
        yield name, payload, 2, b""
    full, nonce = frame_at_limit()
    for delta, substitute in [(-1, nonce[:-1]), (0, nonce), (1, nonce + b"1")]:
        frame = full.replace(b" " + nonce + b" ", b" " + substitute + b" ", 1)
        require(len(frame) == MAX_FRAME + delta, "incorrect frame size")
        if delta > 0:
            yield "above-max", frame, 2, b""
        else:
            yield (
                ("below-max" if delta else "at-max"),
                frame,
                0,
                b"1 1 " + substitute + b" 4801 0\n",
            )


def sha(data):
    return hashlib.sha256(data).hexdigest()


def line(record):
    return json.dumps(record, sort_keys=True, separators=(",", ":"), allow_nan=False) + "\n"


def fingerprint(binary):
    st = binary.lstat()
    require(binary.is_absolute() and binary.resolve(strict=True) == binary, "indirect executable")
    require(
        stat.S_ISREG(st.st_mode) and st.st_mode & 0o100 and not st.st_mode & 0o6022,
        "expected owner's executable with safe permissions",
    )
    return st.st_dev, st.st_ino, st.st_size, st.st_ctime_ns, st.st_mtime_ns


def checked(args):
    require(
        platform.system() == "Linux" and platform.machine() == "x86_64", "native x86-64 required"
    )
    require("avx2" in Path("/proc/cpuinfo").read_text().split(), "AVX2 required")
    original = fingerprint(args.binary)
    data = args.binary.read_bytes()
    require(data[:6] == b"\x7fELF\x02\x01" and data[18:20] == b"\x3e\x00", "wrong executable type")
    require(
        sha(data) == args.sha256 and original == fingerprint(args.binary), "wrong checker bytes"
    )
    return original


def execute(args, identity, folder, data):
    require(fingerprint(args.binary) == identity, "checker replaced")
    start = time.monotonic_ns()
    try:
        run = subprocess.run(
            [args.binary],
            cwd=folder,
            env={},
            input=data,
            capture_output=True,
            timeout=15,
            check=False,
        )
        out, err, status, failure = run.stdout, run.stderr, run.returncode, None
    except subprocess.TimeoutExpired as e:
        out, err, status, failure = e.stdout or b"", e.stderr or b"", None, "timeout"
    elapsed = time.monotonic_ns() - start
    (folder / "stdout").write_bytes(out)
    (folder / "stderr").write_bytes(err)
    require(fingerprint(args.binary) == identity, "checker replaced during case")
    return {
        "exit": status,
        "error": failure,
        "elapsedNs": elapsed,
        "stdoutSha256": sha(out),
        "stderrSha256": sha(err),
    }


def single_regular(path):
    info = path.lstat()
    return stat.S_ISREG(info.st_mode) and info.st_nlink == 1


def matrix(args):
    live = args.mode == "run"
    replay = args.mode == "replay"
    identity = checked(args) if live else None
    root = args.out
    if not replay:
        root.mkdir(mode=0o700, parents=True, exist_ok=False)
    else:
        require(root.is_dir() and not root.is_symlink(), "invalid archive")
        require(
            single_regular(root / "cases.jsonl") and single_regular(root / "summary.json"),
            "invalid archive metadata",
        )
    table = root / "cases.jsonl"
    seen = set()
    failures = []
    counts = {}
    with table.open("r" if replay else "x", encoding="ascii", newline="") as log:
        for name, data, status, expected in vectors():
            require(name not in seen, "duplicate case " + name)
            seen.add(name)
            category = (
                "host"
                if name.startswith("host-")
                else "framing"
                if status
                else "reason-" + expected.split()[-1].decode()
            )
            counts[category] = counts.get(category, 0) + 1
            row = {
                "name": name,
                "category": category,
                "inputBytes": len(data),
                "inputSha256": sha(data),
                "expectedExit": status,
                "expectedStdout": expected.decode(),
                "actual": None,
            }
            folder = root / name
            if replay:
                require(folder.is_dir() and not folder.is_symlink(), name + " invalid directory")
                files = {"stdin", "expected", "stdout", "stderr"}
                require(
                    {f.name for f in folder.iterdir()} == files
                    and all(single_regular(folder / f) for f in files),
                    name + " unexpected case files",
                )
                require(
                    (folder / "stdin").read_bytes() == data
                    and (folder / "expected").read_bytes() == expected,
                    name + " altered vector",
                )
                raw = log.readline()
                row["actual"] = json.loads(raw)["actual"]
                require(raw == line(row), name + " altered metadata")
            else:
                folder.mkdir()
                (folder / "stdin").write_bytes(data)
                (folder / "expected").write_bytes(expected)
                if live:
                    row["actual"] = execute(args, identity, folder, data)
                log.write(line(row))
                log.flush()
            if live or replay:
                actual = row["actual"]
                output = (folder / "stdout").read_bytes()
                err = (folder / "stderr").read_bytes()
                require(
                    isinstance(actual, dict)
                    and type(actual.get("elapsedNs")) is int
                    and actual["elapsedNs"] > 0,
                    "missing execution for " + name,
                )
                wanted = {
                    "exit": status,
                    "error": None,
                    "elapsedNs": actual["elapsedNs"],
                    "stdoutSha256": sha(output),
                    "stderrSha256": sha(err),
                }
                if output != expected or err or line(actual) != line(wanted):
                    failures.append(name)
        if replay:
            require(log.read() == "", "extra records")
    if live:
        require(checked(args) == identity, "changed executable")
    summary = {
        "schema": "decision-protocol-v1",
        "runId": args.run_id,
        "cases": len(seen),
        "counts": counts,
        "driverSha256": sha(Path(__file__).read_bytes()),
        "checkerSha256": args.sha256,
        "recordsSha256": sha(table.read_bytes()),
        "failed": failures,
        "result": "NOT_RUN" if args.mode == "vectors" else "FAIL" if failures else "PASS",
    }
    if replay:
        require((root / "summary.json").read_bytes() == line(summary).encode(), "summary disagrees")
        require(
            {f.name for f in root.iterdir()} == seen | {"cases.jsonl", "summary.json"},
            "unexpected archive entries",
        )
    else:
        (root / "summary.json").write_text(line(summary), encoding="ascii")
    print(line(summary), end="")
    return 5 if failures else 0


def main():
    cli = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    cli.add_argument("mode", choices=("run", "vectors", "replay"))
    cli.add_argument("--out", type=Path, required=True)
    cli.add_argument("--run-id", required=True)
    cli.add_argument("--binary", type=Path)
    cli.add_argument("--sha256")
    args = cli.parse_args()
    if not re.fullmatch(r"[a-zA-Z0-9._-]{1,128}", args.run_id):
        cli.error("invalid run ID")
    if (args.mode == "run") != bool(args.binary):
        cli.error("only run requires --binary")
    if args.mode == "vectors":
        if args.sha256 is not None:
            cli.error("unexecuted fixtures have no checker identity")
    elif not re.fullmatch("[a-f0-9]{64}", args.sha256 or ""):
        cli.error("run and replay require the operator's authenticated --sha256")
    try:
        return matrix(args)
    except (OSError, ValueError, KeyError, TypeError) as e:
        print(f"decision protocol error: {e}", file=sys.stderr)
        return 6


if __name__ == "__main__":
    sys.exit(main())
