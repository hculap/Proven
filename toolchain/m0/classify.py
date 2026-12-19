"""Reproduce the M0c reading of the pinned qualification evidence, offline."""

import argparse
import json
from pathlib import Path
import re
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[1]))
from toolchain.actions import audit, file_digest, require, sha, spawns
from toolchain.m0.library import WORK, checked_files, read


def metrics(root, name, exit_code, timeout=False):
    data = read(root / (name + ".metrics.json"))
    require(data["timeout"] is timeout and data["exitCode"] == exit_code, "wrong exit")
    require(data["logSha256"] == sha(root / (name + ".log")), "log mismatch")
    return data


def negative(root, variant, expect, compiler):
    path = root / variant
    metrics(path, "analysis", 0)
    metrics(path, "build", 1)
    original = read(root / "positive/sources.json")
    actual = read(path / "sources.json")
    require(
        set(actual) == {s.replace("numeric/", variant + "/") for s in original},
        "file set",
    )
    for src, digest in actual.items():
        relative = src.removeprefix(variant + "/")
        source = (HERE / "numeric" / relative).read_bytes()
        copy = root / (variant + "-input") / relative
        require(sha(copy) == digest, "changed mutation input")
        if relative == "src/main.rt":
            require(source.count(b"return y;") == 1, "mutation site")
            source = source.replace(b"return y;", expect)
        require(copy.read_bytes() == source, "wrong change in " + relative)
    rows = list(spawns(path / "spawns.json"))
    outs = {}
    for row in rows:
        require(
            row["runner"] == "processwrapper-sandbox" and not row["cacheHit"], "cache"
        )
        args = row["commandArgs"]
        require(file_digest(row["inputs"], args[0]) == compiler, "compiler")
        dst = row["listedOutputs"][0].split("/")[-1]
        require(dst not in outs, "repeat attempt")
        outs[dst] = row["exitCode"]
        if row["mnemonic"] == "RattleTheorem":
            for src, digest in actual.items():
                require(file_digest(row["inputs"], src) == digest, src)
        else:
            require(row["mnemonic"] == "RattleBodies", "unrelated action")
    require(
        outs
        == {
            "proof_probe.rtb": int(variant == "syntax"),
            "proof_probe.tests.theorem": int(variant == "syntax"),
            "proof_probe.theorem": 1,
        },
        "unexpected failure layer",
    )
    return (path / "build.log").read_text()


def classify(review):
    lock = read(HERE.parent / "library.lock.json")
    require(sha(review / "checksums.txt") == lock["checksumsSha256"], "wrong archive")
    checked_files(review)
    root = review / "evidence/proof"
    run = read(root / "identity.json")
    require(
        run["runId"] == lock["runId"] and run["compiler"] == lock["compilerSha256"],
        "run",
    )
    control = read(root / "positive/binding.json")
    repeat = read(root / "repeat/binding.json")
    require(not (root / "repeat.diff").read_bytes(), "changed control")
    require(control["archivedSha256"] == repeat["archivedSha256"], "changed executable")
    require(control["invocationId"] != repeat["invocationId"], "reused invocation")
    with tempfile.TemporaryDirectory() as snapshot:
        replay = Path(snapshot)
        for folder, package, receipt in [
            ("positive", "numeric", control),
            ("repeat", "repeat", repeat),
        ]:
            metrics(root / folder, "build", 0)
            metrics(root / folder, "execute", 0)
            (replay / package).symlink_to(HERE / "numeric")
            verified = audit(
                replay,
                root / folder,
                f"//{package}:proof_probe",
                run["compiler"],
                original=(WORK / "external", WORK / "evidence/proof" / folder),
            )
            require(verified == receipt, "different control binding")
    bad = negative(root, "faulty", b"return x;", run["compiler"])
    require(
        re.findall(r"^error: .*", bad, re.M)
        == ["error: `larger` has goals that its tactic doesn't prove"],
        "wrong rejection",
    )
    goal = "returns-then-x-y-clause-maximum"
    require(
        re.findall(r"^ +goal (.*)$", bad, re.M)
        == [
            goal
            + ", line 8 : ⟦specs.Maximum x y result⟧ where x = args.x, y = args.y, result = args.x"
        ],
        "goal mismatch",
    )
    require(
        "at `known.args.y` = `1`, `known.args.x` = `0`" in bad, "unknown counterexample"
    )
    syntax = negative(root, "syntax", b"return ; ]", run["compiler"])
    require(
        re.findall(r"^error: .*", syntax, re.M) == ["error: expected an expression"] * 3
        and syntax.count(" --> syntax/src/main.rt:8:18") == 3,
        "syntax",
    )
    metrics(root, "interrupted", 124, True)
    return dict(
        **run,
        positive="PASS",
        repeat="PASS",
        semantic="KILLED",
        clause="larger.maximum",
        goal=goal,
        witness={"x": 0, "y": 1, "actual": 0, "required": 1},
        syntax="INVALID",
        interrupted="ERROR",
        elf=control["archivedSha256"],
        invocation=[x["invocationId"] for x in (control, repeat)],
        reviewSha256=sha(Path(__file__)),
        checksumsSha256=lock["checksumsSha256"],
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("review", type=Path)
    print(json.dumps(classify(parser.parse_args().review), sort_keys=True, indent=2))
