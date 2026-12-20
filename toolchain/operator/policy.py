"""Exact admission targets for the hosted operator rehearsal.

The package identity and the independent review inventory have separate
pins. A measured package cannot grant its own execution permissions.
"""

import json
import re
import sys
import time
from pathlib import Path

HERE = Path(__file__).absolute().parent
REPO = HERE.parents[1]
sys.path.insert(0, str(REPO / "toolchain/install-checks"))
from common import (
    checksum,
    digest,
    direct,
    fresh,
    read,
    require,
    sha,
    token,
    tree,
    write,
)

TARGETS = REPO / "docs/operator/targets"
POLICY = HERE / "qualification.json"
OWNER = REPO / "docs/operator/owner-intent.txt"
INTENT = "c0a42df46bfba8822a9643a3f6794acf6173bed4a673708204d936b312951561"
FIXTURE = REPO / "toolchain/cli/hello-control.json"
CONTROL = "a43d45132daeb613d4200ddec8c8fd454de668756e1f60fbb4c63b9a747f0035"
STRACE = "28f957c227012de0b18d1bd7fff2d396cb693ea60ed8013be68de071e84b5001"
PROFILES = {"starter": "hello", "draft": "studio"}
SLOTS = {
    "policy/bindings.json",
    "policy/documentation.json",
    "specs/Contract.antt",
    "specs/Witnesses.antt",
    "tests/caller.rt",
}
SDK_KEYS = ("sdkLockSha256", "cliSha256", "operatorSha256", "compilerSha256", "measurementToolSha256")
REPOSITORY = "hculap/Proven"
BRANCH = "feat/proven-native"
WORKFLOW = ".github/workflows/distribution.yml"


def compact(item):
    return (
        json.dumps(
            item, sort_keys=True, ensure_ascii=False, allow_nan=False, separators=(",", ":")
        ).encode()
        + b"\n"
    )


def file(path, raw):
    with path.open("xb") as stream:
        stream.write(raw)
    require(sha(path) == digest(raw), "changed output")


def records():
    doc = direct(OWNER).read_text().splitlines()
    require(
        doc[:5]
        == [
            "role=domainOwner",
            "reviewer=project-owner",
            "target=" + INTENT,
            "decision=INTENT_ONLY",
            "statement=Approve the operation intent in 5a6e00d",
        ]
        and sha(REPO / "docs/reviews/intent-v1.md") == INTENT,
        "different owner intent",
    )
    fixture = read(FIXTURE, CONTROL)
    require(
        set(fixture["edit"]) == SLOTS and fixture["editedMessage"] == "Hello, Proven!",
        "unexpected development input",
    )
    return fixture


def plan(profile, sdk):
    require(profile in PROFILES, "unknown qualification")
    draft = profile == "draft"
    return {
        "format": "proven.scope.v1",
        "id": "greeting-draft" if draft else "hello-read",
        "project": "greeting-draft" if draft else "hello",
        "profile": "general-v1",
        "kind": "development" if draft else "installed",
        "rules": "reviews/greeting-draft.json" if draft else "reviews/hello.json",
        "sdkLockSha256": checksum(sdk["sdkLockSha256"]),
        "cliSha256": checksum(sdk["cliSha256"]),
        "intentSha256": INTENT,
        "files": {},
        "editable": sorted(SLOTS) if draft else [],
        "timeoutSeconds": 3600,
        "mcp": [],
    }


def identify(receipt, pin, artifact):
    report = read(receipt, pin)
    job = report["identity"]
    run = job["run"]
    attempt = job["attempt"]
    steps = {step["name"]: step for step in report["steps"]}
    require(
        report["mode"] == "preflight"
        and report["status"] == "ASSEMBLED"
        and report["signed"] is False
        and report["sequence"] is None
        and job["ref"] == "refs/heads/" + BRANCH
        and re.fullmatch("[0-9a-f]{40}", job["revision"])
        and all(type(i) is int and i > 0 for i in [run, attempt])
        and job["runId"] == f"gh-{run}-{attempt}"
        and len(steps) == len(report["steps"])
        and all(s["expectedExit"] == s["exit"] for s in steps.values())
        and all(
            steps[k]["exit"] == 0
            for k in (
                "compile-proven-prepare",
                "compile-proven",
                "seal",
                "archive-replay",
                "replayed",
                "create-starter",
                "after-creation",
            )
        ),
        "expected one complete, unsigned assembly exercise with the native operator",
    )
    expect = f"unsigned-sdk-{attempt}"
    require(
        artifact["name"] == expect
        and type(artifact["id"]) is int
        and artifact["id"] > 0
        and type(artifact["size_in_bytes"]) is int
        and artifact["size_in_bytes"] > 0
        and re.fullmatch("sha256:[0-9a-f]{64}", artifact["digest"]),
        "wrong SDK artifact descriptor",
    )
    return {
        "format": "proven.operator.sdk.v1",
        "identity": job,
        "artifact": {k: artifact[k] for k in ("id", "digest", "name", "size_in_bytes")},
        "receiptSha256": pin,
        **{k: checksum(report[k]) for k in SDK_KEYS},
        "archiveSha256": checksum(report["assets"]["archive"]["sha256"]),
        "intentSha256": INTENT,
        "fixtureSha256": CONTROL,
        "straceSha256": STRACE,
    }


def targets(sdk):
    name = token(sdk["identity"]["runId"])
    require(name == f"gh-{sdk['identity']['run']}-{sdk['identity']['attempt']}", "different SDK run")
    return TARGETS / name


def proposed(root, sdk):
    records()
    fresh(root)
    write(root / "sdk.json", sdk)
    for profile in PROFILES:
        scope = fresh(root / profile)
        file(scope / "scope.json", compact(plan(profile, sdk)))
    return {p: sha(root / p / "scope.json") for p in PROFILES}


def marked(path, key):
    fields = [
        line[len(key) + 1 :] for line in direct(path).read_text().splitlines() if line.startswith(key + "=")
    ]
    require(
        len(fields) == 1 and fields[0].strip() == fields[0] and fields[0],
        f"{path.name} missing unique {key}",
    )
    return fields[0]


def decisions(path, profile, sdk):
    raw = compact(plan(profile, sdk))
    require(direct(path / "scope.json").read_bytes() == raw, "different operator scope")
    pin = digest(raw)
    rows = {"domainOwner": {"reviewer": "project-owner", "sha256": sha(OWNER), "evidence": "owner.txt"}}
    timestamps = []
    for role, filename in (
        ("verificationReviewer", "verification.txt"),
        ("executionReviewer", "execution.txt"),
    ):
        evidence = path / filename
        ident = token(marked(evidence, "reviewer"))
        stamp = marked(evidence, "reviewedAtNs")
        require(
            marked(evidence, "role") == role
            and marked(evidence, "target") == pin
            and marked(evidence, "decision") == "APPROVE"
            and marked(evidence, "sdk") == sdk["receiptSha256"]
            and marked(evidence, "fixture") == CONTROL
            and stamp.isdecimal()
            and 0 < int(stamp) <= time.time_ns()
            and ident.lower() != "project-owner",
            "unbound or incomplete " + role,
        )
        timestamps.append(int(stamp))
        rows[role] = {"reviewer": ident, "evidence": filename, "sha256": sha(evidence)}
    require(len({x["sha256"] for x in rows.values()}) == 3, "reused evidence")
    return {
        "format": "proven.review.v1",
        "scopeSha256": pin,
        "projectPath": "/work/guest/" + PROFILES[profile],
        "changes": "exact" if profile == "starter" else "bounded",
        "trialStartNs": None,
        "reviewedAtNs": max(timestamps),
        **rows,
    }


def review(path, profile, sdk, when):
    record = decisions(path, profile, sdk)
    require(record["reviewedAtNs"] <= when <= time.time_ns(), "invalid review chronology")
    return {**record, "frozenAtNs": when}


def binding(root, sdk, when):
    records()
    material = tree(root)
    expected = {"sdk.json"}
    pins = {}
    for profile in PROFILES:
        expected.update(
            profile + "/" + file
            for file in ("scope.json", "verification.txt", "execution.txt", "review.json")
        )
        row = review(root / profile, profile, sdk, when)
        name = f"{profile}/review.json"
        value = material.get(name)
        require(value == digest(compact(row)), "changed final review")
        pins[profile] = {"reviewSha256": value, "scopeSha256": row["scopeSha256"]}
    require(material.keys() == expected and read(root / "sdk.json") == sdk, "unexpected operator material")
    scripts = {
        REPO / ".github/workflows/operator.yml",
        REPO / "tests/sdk/probes.py",
        REPO / "toolchain/artifacts.py",
        REPO / "toolchain/swap.sh",
    }
    for folder in (HERE, REPO / "tests/operator", REPO / "toolchain/install-checks"):
        scripts.update(p for p in folder.iterdir() if p.suffix in {".py", ".sh"})
    return {
        "format": "proven.operator.qualification.v1",
        "sdk": sdk,
        "frozenAtNs": when,
        "targets": pins,
        "files": material,
        "controller": {str(p.relative_to(REPO)): sha(p) for p in sorted(scripts)},
        "ownerSha256": sha(OWNER),
        "documents": {
            f: sha(REPO / f)
            for f in (
                "docs/reviews/intent-v1.md",
                "docs/reviews/owner-decisions.md",
                "docs/reviews/sdk-controls.md",
                "docs/operator/qualification.md",
            )
        },
    }


def pinned():
    qualification = read(POLICY)
    sdk = qualification["sdk"]
    root = targets(sdk)
    require(binding(root, sdk, qualification["frozenAtNs"]) == qualification, "different review package")
    return sdk, qualification, root
