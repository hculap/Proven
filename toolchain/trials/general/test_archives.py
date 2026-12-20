"""Replay selected files from existing, authenticated hosted calibrations. Never issue or execute."""

import argparse
import copy
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import observation as audit
import observe
import replay
from common import digest, direct, read, require, sha, tree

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


def compare_settings(run, rules, grant, release):
    state, report, inputs = (read(run / (name + ".json")) for name in ("state", "report", "inputs"))
    pin = replay.settings(grant, rules, release, state, report, inputs)
    alternatives = {
        "revision": "0" * 40,
        "image": grant["image"] + ".changed",
        "timeoutSeconds": grant["timeoutSeconds"] - 1,
        "mcp": ["check"],
    }
    for key, value in alternatives.items():
        changed = {**grant, key: value}
        require(replay.settings_digest(changed, rules) != pin, "unchanged grant digest " + key)
        refuse(replay.settings, changed, rules, release, state, report, inputs)
    changed = {
        "project": "other",
        "profile": "other",
        "baseline": "other",
        "parents": ["parent"],
        "added": ["another"],
        "publication": "other",
        "reference": "different",
        "writable": [],
        "approvedEdits": [{"proofs/Lib.antt": "0" * 64}],
        "required": rules["required"][::-1],
        "tests": "other",
        "mutations": "other",
        "claims": "other",
    }
    for key, value in changed.items():
        policy = {**rules, key: value}
        require(replay.settings_digest(grant, policy) != pin, "unchanged policy digest " + key)
        refuse(replay.settings, grant, policy, release, state, report, inputs)
    for key, value in (("operator", "other"), ("b15", True)):
        refuse(replay.settings_digest, grant, {**rules, key: value})
    for key, value in (("mcp", ["check", "check"]), ("mcp", ["write"]), ("timeoutSeconds", True)):
        refuse(replay.settings_digest, {**grant, key: value}, rules)
    explicit = {**rules, "parents": [], "added": [], "approvedEdits": [], "operator": None}
    require(pin == replay.settings_digest(grant, explicit), "wrong rule defaults")
    mappings = [
        state["inputs"],
        state["after"],
        report["inputs"]["files"],
        report["inputs"]["after"],
        inputs["files"],
        inputs["after"],
    ]
    for entry in mappings:
        entry["toolchain/settings"] = "0" * 64
        refuse(replay.settings, grant, rules, release, state, report, inputs)
        entry["toolchain/settings"] = pin
    for entry in mappings:
        entry["toolchain/settings"] = "0" * 64
    refuse(replay.settings, grant, rules, release, state, report, inputs)


def compare_proof(run, remote, release, bundle, source, rules, grant, scope, elf, state, report):
    authority = release["sdkLockSha256"]
    joined, _, _ = audit.ledger.verify_run(
        run, remote, scope, state, bundle, elf, None, set(), name="hello"
    )
    subject = replay.approved_subject(
        run,
        remote,
        release,
        bundle,
        source,
        rules,
        POLICY,
        grant,
        authority,
        scope,
        elf,
        state,
        joined,
    )
    proof = read(run / Path(state["proof"]["receipt"]).parent / "invocation.json")
    suite = read(run / Path(report["checks"]["checkerReceipt"]).parent / "invocation.json")
    action = replay.command(run, remote, "strict", release, authority)
    publish = replay.command(run, remote, "prove", release, authority)
    replay.check(proof, subject, publish)
    replay.check(suite, subject, action)
    refuse(replay.check, suite, subject, replay.command(run, remote, "strict", release, "0" * 64))
    for stage, message in ((publish, proof), (action, suite)):
        # A mutually consistent, unrelated value in both copies must fail too.
        bad = copy.deepcopy(message)
        bad["authority"]["baseline"]["protected"][0]["formula"] = "0" * 64
        bad["proposal"]["measured"] = bad["authority"]["baseline"]
        bad["observed"]["build"]["obligations"][0]["node"] = bad["proposal"]["measured"][
            "protected"
        ][0]
        refuse(replay.check, bad, subject, stage)
        bad = copy.deepcopy(message)
        bad["authority"]["rights"][0]["access"] = "read"
        bad["proposal"]["effects"] = bad["authority"]["rights"]
        refuse(replay.check, bad, subject, stage)
        bad = copy.deepcopy(message)
        item = bad["observed"]["build"]["obligations"][0]
        bad["trusted"]["proof"]["logs"][item["node"]["key"]] = item["log"] = "0" * 64
        refuse(replay.check, bad, subject, stage)
        for field in ("verdict", "publication"):
            bad = copy.deepcopy(message)
            bad["trusted"]["proof"]["seal"][field] = "0" * 64
            refuse(replay.check, bad, subject, stage)
    link = run / "build/link"
    program = read(link / "engine.json")["program"]
    for field in ("actionKey", "inputCount", "metrics"):
        changed = copy.deepcopy(program)
        item = next(row for row in changed["actions"] if row["mnemonic"] == "RattlePublish")
        if field == "metrics":
            item[field]["startTime"] = "different"
        else:
            item[field] = 0
        refuse(replay.measured_actions, link, changed, joined["actions"], "//app:hello")
    return subject, action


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
    # This installation predates the separate operator. Recover the distribution
    # policy through its authenticated SDK registry and the installed defaults.
    image = read(TARGET / "sdk.json")["identity"]["image"]
    registry = {
        "revision": release["source"]["revision"],
        "image": image,
        "starter": "examples/hello",
        "policies": ["reviews/hello.json", "reviews/hello-edited.json"],
    }
    require(
        digest((json.dumps(registry, sort_keys=True) + "\n").encode()) == bundle["projects.json"]
        and "/".join(result["job"]["image"]) == image.split("@")[0],
        "wrong installed policy",
    )
    grant = {"image": image, "revision": registry["revision"], "mcp": [], "timeoutSeconds": 10800}
    observation = audit.inspect_run(
        run, remote, release, bundle, source, rules, POLICY, elf, grant, release["sdkLockSha256"]
    )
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
    compare_settings(run, rules, grant, release)
    subject, action = compare_proof(
        run, remote, release, bundle, source, rules, grant, scope, elf, state, report
    )
    changed = copy.deepcopy(state)
    changed["tests"]["quickstart"]["detail"]["pid"] += 1
    refuse(audit.strict, run, changed, report, scope, elf, cases, set(), subject, action)
    bad_cases = copy.deepcopy(cases)
    bad_cases[1]["probes"][0]["body"] = {"status": "substituted"}
    refuse(audit.strict, run, state, report, scope, elf, bad_cases, set(), subject, action)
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
    markdown = direct(run / "report.md").read_text()
    changed = copy.deepcopy(report)
    changed["build"]["actions"][0]["id"] = "0" * 64
    refuse(audit.report_views, run, changed, markdown)
    refuse(
        audit.report_views,
        run,
        report,
        markdown.replace("HTTP_CONTENT | UNVERIFIED", "HTTP_CONTENT | PROVED"),
    )
    refuse(audit.report_views, run, report, markdown.replace(elf, "0" * 64))
    refuse(audit.report_views, run, report, markdown.replace("G1 | PENDING", "G1 | PASS"))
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
            run,
            remote,
            release,
            bundle,
            source,
            read(POLICY / scope["rules"]),
            POLICY,
            elf,
            read(grant / "authority.json", release_pin),
            release_pin,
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
