"""Replay selected files from existing, authenticated hosted calibrations. Never issue or execute."""

import argparse
import copy
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import observation as audit
import observe
from common import direct, read, require, sha, tree

# Original checksums.txt in each hosted archive. The selected files must be
# verified independently even when the SDK install action is only a preflight.
INSTALLED = "5226c1de9eae4efde7fe48b6ee46f5e31da9e7612d4e328869997cd0ed5b533a"
OPERATOR = "ecf67120aa263af85b3f3c2442f937dbc9960a20d5b76d15b6e9bd0971aaf592"
POLICY = audit.ROOT / "toolchain/cli/inputs"
TARGET = audit.ROOT / "docs/operator/targets/gh-50572984497-1"


def verify(root, pin):
    inventory = root / "checksums.txt"
    require(sha(inventory) == pin, "unrecognized archive inventory")
    rows = {}
    for line in inventory.read_text().splitlines():
        value, name = line.split("  ", 1)
        require(name not in rows, "duplicate archived input")
        rows[name] = value
    for name, value in tree(root / "evidence").items():
        require(rows["evidence/" + name] == value, "substituted archive member")
    return root / "evidence"


def refuse(check, *args):
    try:
        check(*args)
    except ValueError:
        return
    raise AssertionError("altered record accepted")


def standalone(root):
    folder = verify(root, INSTALLED)
    result = read(folder / "result.json")
    require(
        result["job"]["runId"] == "gh-50572374495-1"
        and result["exit"] == 6
        and result["status"] == "NEEDS_PURPOSE_REVIEW",
        "expected original unaccepted preflight",
    )
    launch = read(folder / "actions.json", result["actionsSha256"])["prove"]
    remote = Path("/work/guest/my-api/out") / launch["runId"]
    run = folder / "exercise-state/guest/my-api/out" / launch["runId"]
    release = read(folder / "manifest.json")
    bundle = audit.ledger.share(read(folder / "sdk.lock.json", release["sdkLockSha256"]))
    rules = read(POLICY / "reviews/hello.json", bundle["reviews/hello.json"])
    source = audit.ledger.sub(bundle, "examples/hello/")
    elf = launch["publishedElfSha256"]
    observation = audit.inspect_run(run, remote, release, bundle, source, rules, POLICY, elf)
    require(
        observation["mutationStatus"]
        == {"M-UNCHANGED": "PASSED", "M-SYNTAX": "INVALID", "M-DEADLINE": "ERROR"}
        and observation["binding"]["shared"] == ["U01", "U02", "U03"]
        and observation["httpCases"] == 2
        and observation["embeddedSchemaChecks"] == 1,
        "changed starter observations",
    )
    # Negative controls change in-memory copies only. The archive stays intact.
    state = read(run / "state.json")
    report = read(run / "report.json")
    scope = observation["scope"]
    cases = read(POLICY / "checks/hello.json")["cases"]
    changed = copy.deepcopy(state)
    changed["tests"]["quickstart"]["detail"]["pid"] += 1
    refuse(audit.strict, run, changed, report, scope, elf, cases, set())
    changed = copy.deepcopy(report)
    changed["properties"][1]["proofStatus"] = "PROVED"
    refuse(audit.claims, run, state, changed, rules, bundle, POLICY, read(POLICY / rules["claims"]))
    altered = copy.deepcopy(cases[1]["probes"])
    altered[0]["body"] = {"status": "substituted"}
    refuse(
        audit.http, run, state["tests"]["quickstart"], altered, (run / "openapi.json").read_bytes()
    )
    changed = copy.deepcopy(report)
    changed["build"]["publishedSha256"] = "0" * 64
    refuse(audit.run_status, run, state, changed, scope, elf, "hello")
    verdict = audit.records(report["checks"]["mutations"], "id")["M-SYNTAX"]
    trial = read(POLICY / rules["mutations"])["cases"][1]
    refuse(
        audit.mutation,
        run,
        state,
        trial,
        state["mutations"]["M-SYNTAX"],
        {**verdict, "status": "KILLED"},
        elf,
        "hello",
    )
    return {"job": result["job"]["runId"], "external": result["status"], "observation": observation}


def granted(root):
    folder = verify(root, OPERATOR)
    sdk = read(TARGET / "sdk.json")
    result = read(folder / "result.json")
    require(
        result["controller"]["runId"] == "gh-50575197787-1"
        and result["signed"] is False
        and result["decision"] == "OBSERVED",
        "unrelated operator sample",
    )
    manifest = folder / "manifest.json"
    release, share = observe.installed(manifest, sha(manifest), folder / "sdk.lock.json", sdk)
    scope = read(TARGET / "starter/scope.json")
    reviewed = read(TARGET / "starter/review.json")
    release_pin = result["authorities"]["starter"]["authoritySha256"]
    proof = result["applications"]["starter"]
    remote = Path(reviewed["projectPath"]) / "out" / proof["proved"]
    run = folder / "state/guest/hello/out" / proof["proved"]
    grant = folder / "state/operator/issued/starter"
    # This is the operator's earlier installed scope. It has no measurement
    # plan or post-submission approval. Use only its own pinned source data.
    record = {
        "scopeSha256": sha(TARGET / "starter/scope.json"),
        "reviewSha256": sha(TARGET / "starter/review.json"),
        "projectPath": reviewed["projectPath"],
        "sourceFiles": audit.ledger.sub(share, "examples/hello/"),
    }
    bundle = observe.issued(grant, release_pin, record, scope, sdk, share)
    refuse(observe.issued, grant, "0" * 64, record, scope, sdk, share)
    refuse(
        observe.issued, grant, release_pin, {**record, "reviewSha256": "0" * 64}, scope, sdk, share
    )
    state = read(run / "state.json")
    source = record["sourceFiles"]
    require(source == tree(run / "source"), "changed starter")
    custody = audit.ledger.compare_world(
        state, run.name, release, bundle, source, tree(run / "generated")
    )
    elf = proof["elfSha256"]
    _, _, summary = audit.ledger.verify_run(
        run, remote, custody, state, bundle, elf, None, set(), name="hello"
    )
    try:
        audit.inspect_run(
            run, remote, release, bundle, source, read(POLICY / scope["rules"]), POLICY, elf
        )
    except FileNotFoundError as e:
        require(e.filename == str(run / "report.json"), "unexpected missing evidence")
    else:
        raise AssertionError("proof-only run accepted as a standalone report")
    return {
        "job": result["controller"]["runId"],
        "scope": custody,
        "proof": summary,
        "strict": "MISSING_REPORT",
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for name in ("installed", "operator"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    observed = {
        "assessment": "ARCHIVED_CALIBRATION_ONLY",
        "installed": standalone(direct(args.installed, True)),
        "operator": granted(direct(args.operator, True)),
    }
    print(audit.normalized(observed))


if __name__ == "__main__":
    main()
