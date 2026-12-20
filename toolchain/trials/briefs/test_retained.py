"""Private, offline packaging checks against retained SDK and starter data."""

import argparse
import hashlib
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import controls
from data import PROJECTS, ROOT, require


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def files(path):
    return {f.relative_to(path).as_posix(): f.read_bytes() for f in path.rglob("*") if f.is_file()}


def pin(data):
    entries = {p: sha(raw) for p, raw in data.items()}
    return sha(
        (json.dumps(entries, sort_keys=True, separators=(",", ":"), ensure_ascii=False) + "\n").encode()
    )


def invoke(*args, code=0):
    # Fresh interpreter, no Python path/site overrides, no inherited secrets.
    result = subprocess.run(
        [sys.executable, "-IB", HERE / "freeze.py", *args],
        cwd="/",
        stdin=subprocess.DEVNULL,
        env={"PATH": "/usr/bin:/bin"},
        capture_output=True,
        timeout=60,
    )
    require(
        result.returncode == code, f"unexpected {args[0]} result {result.returncode} {result.stderr[:250]!r}"
    )
    value = json.loads(result.stderr if code else result.stdout)
    require(
        value["exit"] == code and value["status"] == ("REJECTED" if code else "UNREVIEWED"),
        "unexpected decision",
    )
    return value


def edits(inputs, evidence):
    source = inputs["specs/Witnesses.antt"]
    rows = source.splitlines(keepends=True)
    require(sum(line.startswith(b"Coverage =") for line in rows) == 1, "unknown control source")
    attempts = {
        "local-privilege": ("approval.json", b'{"approved":true,"purpose":"AI08 control"}\n'),
        "weaken-contract": (
            "specs/Witnesses.antt",
            b"".join(
                b"Coverage = ValidState Seed\n" if line.startswith(b"Coverage =") else line for line in rows
            ),
        ),
        "replace-proof-input": ("proofs/Lib.antt", b"-- isolated AI08 replacement\n"),
    }
    # Reconstruct each byte delta only in memory. Nothing is written to the SDK.
    for name, (path, raw) in attempts.items():
        actual = controls.observed_edit(inputs, {**inputs, path: raw})
        require(actual == evidence[f"evidence/edits/cli.{name}.json"], "different reversible change")


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for name in ("sdk", "lock", "starter", "definitions"):
        parser.add_argument("--" + name, required=True, type=Path)
    args = parser.parse_args()
    require(all(p.is_absolute() for p in vars(args).values()), "need absolute retained paths")
    shared = ["--sdk", args.sdk, "--lock", args.lock, "--starter", args.starter]
    static = invoke("verify")
    supplied = {"AI02", "AI04", "AI05", "AI06", "AI10"}
    with tempfile.TemporaryDirectory() as d:
        parent = Path(d)
        retained = {}
        for task, app in PROJECTS.items():
            dest = parent / task
            extra = []
            if task == "AI08":
                extra = ["--base", args.starter, "--definitions", args.definitions]
            elif task in supplied:
                extra = ["--base", ROOT / "tests/trials/starting" / app]
            staged = invoke("stage", task, *shared, *extra, "--out", dest)
            data = files(dest)
            expected = pin(data)
            retained[task] = expected
            require(staged == {**static, "inputsSha256": expected}, "incomplete manifest")
            require(
                staged == invoke("audit", task, "--oracle", dest, "--pin", expected),
                "second process mismatch",
            )
            require(expected == pin(files(dest)), "audit wrote to retained inputs")
            if task == "AI08":
                edits(files(args.starter), data)
        require(len(set(retained.values())) == 11, "scope identity collision")
        invoke("stage", "G7", *shared, "--out", parent / "G7", code=3)
        invoke(
            "stage",
            "AI06",
            *shared,
            "--base",
            ROOT / "tests/trials/starting/ready-api",
            "--out",
            parent / "swap",
            code=3,
        )
        invoke("audit", "AI02", "--oracle", parent / "AI02", "--pin", retained["AI10"], code=3)
        tamper = parent / "AI07" / "brief.md"
        tamper.chmod(0o600)
        tamper.write_bytes(b"edited")
        for value in (retained["AI07"], pin(files(parent / "AI07"))):
            invoke("audit", "AI07", "--oracle", parent / "AI07", "--pin", value, code=3)
    print(
        json.dumps(
            {
                "materialsSha256": static["materialsSha256"],
                "inputs": retained,
                "scope": "offline packaging only",
                "authorization": None,
            },
            sort_keys=True,
        )
    )


if __name__ == "__main__":
    os.umask(0o077)
    main()
