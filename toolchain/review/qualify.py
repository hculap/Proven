"""SI review and negative policy captures in the sealed native operator guest.

Run from out/build immediately after a successful proof. No source under
the primary authorization is edited and no pilot may obtain a publication.
"""

from __future__ import annotations

import argparse
import os
import subprocess
import sys
import time
import traceback
from pathlib import Path
from types import SimpleNamespace

HERE = Path(__file__).resolve(strict=True).parent
sys.path.insert(0, str(HERE))
from authority import (
    INPUTS,
    REPO,
    compact,
    digest,
    direct,
    hashes,
    key,
    parse,
    pinned,
    read,
    read_controller,
    require,
    save,
    slug,
    snapshot,
    stamp,
    verify_pin,
    write,
)
from changes import CONTRACT, LOCAL, REQUIRED, control
from report import publish, record
import refresh

# The external process observer is shared with T11. It imports no Proven
# implementation or project code. Both source files must be measured.
sys.path.insert(0, str(REPO / "toolchain/cli/acceptance"))
import capture

WORK = REPO / "out/build"
ERRORS = (
    ValueError,
    TypeError,
    KeyError,
    OSError,
    RuntimeError,
    IndexError,
    AttributeError,
    subprocess.SubprocessError,
)


def profile_controls(profile, plan, controls, root=REPO):
    """Keep SI semantics and permissions fixed across the two evidence profiles."""
    project = "inventory"
    require(profile in {project, project + "-ci"}, "unexpected operator slot")
    policy = f"reviews/{profile}.json"
    roster = f"checks/{profile}.json"
    require(plan["rules"] == policy, "unexpected policy")
    old_rules = parse(controls[INPUTS + "reviews/inventory.json"])
    old_checks = parse(controls[INPUTS + "checks/inventory.json"])
    if profile != project:
        old_rules.update(b15=True, required=[], tests=roster)
        kinds = ["outside", "outside", "unit", *(["wire"] * 6), "mutation", "outside", "outside"]
        old_checks = {
            "cases": [{"id": f"T{i:02d}", "key": i, "kind": kind} for i, kind in enumerate(kinds, 1)]
        }
    measured = {}
    for path, expected in ((policy, old_rules), (roster, old_checks)):
        raw = read(root / (INPUTS + path))
        require(
            compact(parse(raw)) == compact(expected) and plan["bundleFiles"][path] == digest(raw),
            f"changed operator policy or coverage {path}",
        )
        measured[path] = digest(raw)
    return measured


def sealed(folder, run_id, baseline):
    plan = capture.issued(folder)
    source = Path(plan["application"])
    bundle = Path(plan["bundle"])
    root = source / "out" / run_id
    state = parse(read(root / "state.json"))
    anchor = parse(read(Path(plan["private"]) / "records" / (run_id + ".json")))
    proof = state["proof"]
    require(
        proof
        and proof["status"] == "PROVED"
        and state["runId"] == anchor["runId"] == run_id
        and state["revision"] == plan["revision"]
        and state["inputs"] == state["after"]
        and state["project"] == anchor["project"] == baseline["project"]
        and not state["diagnostics"]
        and state["profile"] == baseline["permissions"]["profile"]
        and anchor["files"] == capture.snapshot(root)
        and anchor["inputsSha256"] == proof["inputSha256"] == stamp(state["inputs"])
        and anchor["sourceId"] == state["sourceId"]
        and state["sourceId"]
        == stamp(
            [
                state["project"],
                state["profile"],
                plan["reviewed"],
                plan["bundleFiles"],
                plan["revision"],
                plan["cliSha256"],
            ]
        )
        and proof["receipt"] in state["checkerReceipts"]
        and proof == parse(read(root / "bin/publication.json"))
        and proof["identity"]
        == capture.sha(root / key(proof["executable"]))
        == capture.sha(root / key(proof["directory"]) / "link/products" / slug(proof["name"]))
        == capture.sha(
            root / key(proof["directory"]) / "link/products" / (slug(proof["name"]) + ".verdict")
        ),
        "the parent lacks an authenticated successful publication",
    )
    project = baseline["project"]
    controls = read_controller(REPO, project)
    for name, value in controls.items():
        dest = name.removeprefix(INPUTS)
        if name.startswith("docs/") or name in {"Proven-PRD.md", "Proven-Backlog.yaml"}:
            continue
        require(plan["bundleFiles"][dest] == digest(value), f"changed external control {name}")
    policy = profile_controls(folder.name, plan, controls)
    approved = snapshot(bundle / "examples" / project)
    generated = snapshot(root / "generated")
    require(
        hashes(generated) == state["generated"] == baseline["generated"], "changed published generated tree"
    )
    for role, expected in (
        ("authority", plan["bundleFiles"]),
        ("project", plan["reviewed"]),
        ("generated", state["generated"]),
    ):
        require(
            {k.partition("/")[2]: v for k, v in state["inputs"].items() if k.startswith(role + "/")}
            == expected,
            f"unrelated {role} input set",
        )
    for name in ("ir.json", "bindings.json", "openapi.json", "instance.json", "sources.json"):
        require(read(root / name) == generated[name], f"changed generated sidecar {name}")
    artifacts = {
        "authoritySha256": capture.sha(folder / "authority.json"),
        "sealSha256": stamp(anchor),
        "operatorProfile": folder.name,
        "effectivePolicy": policy,
        "inputsSha256": proof["inputSha256"],
        "elfSha256": proof["identity"],
        "cliSha256": plan["cliSha256"],
        "runId": run_id,
        "revision": plan["revision"],
        "receipt": proof["receipt"],
        "receiptSha256": capture.sha(root / key(proof["receipt"])),
        "sourceId": state["sourceId"],
        "straceSha256": capture.sha(capture.STRACE),
        "controllerSha256": capture.sha(WORK / "evidence/proven.sha256"),
    }
    trusted = {"application": approved, "generated": generated, "controller": controls}
    candidate = trusted | {"application": snapshot(source, project=True)}
    return plan, trusted, candidate, artifacts


def validate_guest():
    require(
        Path.cwd() == WORK
        and os.geteuid() != 0
        and os.uname().machine == "x86_64"
        and os.statvfs(REPO).f_flag & os.ST_RDONLY
        and [line.split(":")[0].strip() for line in Path("/proc/net/dev").read_text().splitlines()[2:]]
        == ["lo"],
        "requires the isolated x86-64-v3 guest",
    )
    measured = {}
    for line in read(WORK / "evidence/proven.sha256").decode().splitlines():
        checksum, separator, filename = line.partition("  ")
        require(separator and filename not in measured, "bad trusted inventory")
        measured[key(filename)] = checksum
    for path in [
        *HERE.glob("*.py"),
        HERE / "anchors/inventory.json",
        REPO / "toolchain/cli/acceptance/capture.py",
        REPO / "tests/report/validate.py",
        REPO / "schemas/report-v1.json",
    ]:
        require(
            measured[path.relative_to(REPO).as_posix()] == digest(read(path)),
            f"unmeasured observer {path.name}",
        )


def authority(template, area, sources):
    app = area / "application"
    private = area / "private"
    private.mkdir(parents=True, mode=0o700)
    for name, raw in sources.items():
        write(app / key(name), raw)
    plan = template | {"application": str(app), "private": str(private)}
    grant = area / "authority.json"
    save(grant, plan)
    return SimpleNamespace(
        op=SimpleNamespace(qualification=None),
        app=app,
        private=private,
        plan=plan,
        bundle=Path(plan["bundle"]),
        authority=grant,
        authority_sha=digest(read(grant)),
    )


def negative(name, area, template, trusted, baseline, pin, publication):
    clause, property_id, term = REQUIRED[name]
    changed = control(trusted["application"], name)
    pilot = authority(template, area, changed)
    require(
        parse(read(pilot.authority))
        == template | {"application": str(pilot.app), "private": str(pilot.private)}
        and template["reviewed"] == hashes(trusted["application"]),
        "semantic controls retain the original authorization and policy",
    )
    candidate = trusted | {"application": snapshot(pilot.app, project=True)}
    run_id = publication["runId"]
    doc = record(pin, baseline, trusted, candidate, template["revision"], run_id)
    links = publish(area, doc)
    diff = doc["comparison"]
    proof = diff["witness"]
    require(
        doc["decision"] == "REJECTED"
        and not doc["externalReviews"]
        and proof["case"] == name
        and proof["clause"] == clause
        and proof["propertyId"] == property_id
        and proof["changedDefinition"] == term
        and proof["oldOutcome"] != proof["newOutcome"],
        "missed reviewed semantic difference",
    )
    command = {
        "argv": [
            str(capture.BIN),
            "report",
            "--strict",
            "--run-id",
            run_id,
            "--app",
            str(pilot.app),
            "--json",
        ],
        "cwd": str(REPO),
        "envRunId": None,
    }
    required = {CONTRACT, LOCAL} if name == "self-approval" else {CONTRACT}
    request = {
        "case": name,
        "command": command,
        "controller": doc["subjectSha256"],
        "parent": publication,
        "review": links,
        "authoritySha256": pilot.authority_sha,
        "expected": "REVIEW_DRIFT",
        "expectedPaths": sorted(required),
        "expectedExit": 3,
        "expectedChildExecutions": 0,
    }
    save(area / "expected.json", request)
    raw = area / "capture"
    event = capture.invoke(pilot, command, raw, stage="preflight", trace=True)
    parsed = parse(event["stdout"])
    location = key(parsed["data"]["refusalRoot"])
    target = direct(pilot.app / location, True)
    require(
        location.startswith("out/") and target.name == run_id and not (pilot.app / "out" / run_id).exists(),
        "a primary record was reused or overwritten",
    )
    result = parse(read(target / "report.json"))
    diagnostics = parsed["diagnostics"]
    require(len(diagnostics) == len(required), "wrong refusal count")
    for d in diagnostics:
        (path,) = d["protectedDependencies"]
        prior = template["reviewed"].get(path, "<absent>")
        require(
            path in required
            and set(d["permittedEdits"]) == set(baseline["permissions"]["writable"])
            and {f"baseline {prior}", f"authorized {prior}", f"observed {digest(changed[path])}"}
            <= set(d["facts"]),
            "drift diagnostic does not identify the original and rejected inputs",
        )
    require(
        event["status"] == parsed["exit"] == 3
        and event["codeRuns"] == 0
        and len(capture.read(raw / "launches.json")) == 1
        and not capture.read(raw / "checker-processes.json")
        and parsed["projectId"] == baseline["project"]
        and parsed["runId"] == run_id
        and parsed["data"]["report"] == result
        and diagnostics == result["diagnostics"]
        and diagnostics
        and all(
            d["phase"] == "policy" and d["code"] == "REVIEW_DRIFT" and d["exit"] == 3 for d in diagnostics
        )
        and set().union(*(set(d["protectedDependencies"]) for d in diagnostics)) == required
        and result["run"]["commit"] == template["revision"]
        and result["run"]["runId"] == run_id
        and result["run"]["status"] == parsed["decision"] == "REJECTED",
        "wrong rejection, switched binding or unexpected launch",
    )
    capture.external_validator("tests/report/validate.py", [target], raw / "schema")
    require(
        snapshot(pilot.app, project=True) == changed
        and digest(read(pilot.authority)) == pilot.authority_sha,
        "changed pilot source or authority",
    )
    return {
        "status": "REJECTED_AS_REQUIRED",
        "case": name,
        "obligation": clause,
        "property": property_id,
        "parent": run_id,
        "subjectSha256": doc["subjectSha256"],
        "refusal": location,
        "exit": event["status"],
        "childExecutions": event["codeRuns"],
        "files": capture.snapshot(area),
    }


def exercise(project, run_id, source, pin, out, supplement=None, supplement_sha=None):
    original = pinned(source, pin)
    verify_pin(original, "inventory")
    require(
        pin == refresh.PINS["inventory"] and original == refresh.baseline("inventory"),
        "qualification requires the original Inventory authority",
    )
    baseline, selected = refresh.select(original, pin, supplement, supplement_sha)
    location = WORK / "cli" / project
    before = sealed(location, run_id, baseline)
    template, trusted, candidate, publication = before
    capture.measured_tools(WORK / "evidence/guest-image.jsonl", template, {capture.STRACE})
    framework = None
    if supplement is not None:
        framework = refresh.evidence(
            original,
            pin,
            supplement,
            supplement_sha,
            trusted,
            template["revision"],
            run_id,
            out / "framework",
        )
    reviewed = record(
        selected, baseline, trusted, candidate, template["revision"], run_id, evidence=publication
    )
    result = {
        "scope": "SI01 structural mapping, SI03 independent comparison and real denial pilots",
        "revision": template["revision"],
        "runId": run_id,
        "project": baseline["project"],
        "operatorProfile": project,
        "publication": publication,
        "sourceRevision": original["revision"],
        "baselineSha256": pin,
        "framework": framework,
        "controls": {},
        "review": publish(out, reviewed),
        "subjectSha256": reviewed["subjectSha256"],
    }
    require(reviewed["decision"] == "UNCHANGED", "different positive control")
    failed = []
    for name in REQUIRED:
        folder = out / "controls" / name
        try:
            case = negative(name, folder, template, trusted, baseline, selected, publication)
        except ERRORS:
            failed.append(name)
            write(folder / "failure.log", traceback.format_exc().encode())
            case = {"status": "FAILED", "case": name, "files": capture.snapshot(folder)}
        require(
            before == sealed(location, run_id, baseline), "the primary proof, authority or input changed"
        )
        save(folder / "result.json", case)
        result["controls"][name] = {
            "status": case["status"],
            "sha256": digest(read(folder / "result.json")),
        }
    validate_guest()
    require(pinned(source, pin) == original, "stale baseline")
    require(
        refresh.select(original, pin, supplement, supplement_sha) == (baseline, selected),
        "stale supplement",
    )
    result["failed"] = failed
    result["exit"] = 5 if failed else 0
    result["approvals"] = "No new owner or verification decisions granted."
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("project", choices=["inventory", "inventory-ci"])
    parser.add_argument("run_id")
    parser.add_argument("--baseline", required=True, type=Path)
    parser.add_argument("--sha256", required=True)
    parser.add_argument("--supplement", type=lambda p: Path(os.path.abspath(p)))
    parser.add_argument("--supplement-sha256")
    args = parser.parse_args()
    os.umask(0o077)
    validate_guest()
    path = direct(WORK / "evidence/cli", True) / "semantic" / args.project / slug(args.run_id)
    path.mkdir(mode=0o700, parents=True)
    start = time.monotonic_ns()
    try:
        result = exercise(
            args.project,
            args.run_id,
            Path(os.path.abspath(args.baseline)),
            args.sha256,
            path,
            args.supplement,
            args.supplement_sha256,
        )
    except ERRORS:
        write(path / "failure.log", traceback.format_exc().encode())
        raise
    result.update(argv=sys.argv, clock="CLOCK_MONOTONIC", startNs=start, finishNs=time.monotonic_ns())
    save(path / "summary.json", result)
    print(path / "summary.json", result["exit"], flush=True)
    return result["exit"]


if __name__ == "__main__":
    sys.exit(main())
