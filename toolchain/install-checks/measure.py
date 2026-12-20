"""Independent installed-SDK timing, grant and CLI/MCP comparison controller."""

import argparse
import os
import shutil
import sys
import time
import traceback
from pathlib import Path

HERE = Path(__file__).absolute().parent
sys.path.insert(0, str(HERE))

import ledger
import package
import proofs
from common import (
    REPO,
    canonical,
    capture,
    checksum,
    digest,
    fresh,
    hosted,
    local,
    read,
    require,
    sha,
    token,
    tree,
    write,
)


def grant(registry, release, bundle, rules, reviewed, *, alternate=False):
    """The operator authorizes only an independently measured exact snapshot."""
    return {
        "schemaVersion": 1,
        "application": "/work/guest/another" if alternate else str(ledger.EXERCISE),
        "private": "/work/alternate" if alternate else "/work/controller",
        "bundle": "/operator/bundle" if alternate else "/sdk/share",
        "bundleFiles": bundle,
        "rules": rules,
        "reviewed": reviewed,
        "revision": registry["revision"],
        "image": registry["image"],
        "cliSha256": release["cliSha256"],
        "mcp": [] if alternate else ["check"],
        "timeoutSeconds": 10800,
        "active": True,
        "prepared": None,
    }


def supplement(args, sdk, controls, release, bundle, registry):
    if args.operator is None:
        require(args.operator_sha256 is None, "missing independent policy")
        return "-", None
    policy = read(args.operator, args.operator_sha256)
    require(
        args.operator_sha256 is not None
        and policy.keys()
        == {"format", "files", "rules", "project", "revision", "reviewer", "operations", "approval"}
        and policy["format"] == "proven.measurement.v1"
        and policy["revision"] == registry["revision"]
        and policy["reviewer"]
        and policy["approval"]
        and policy["operations"],
        "unbound operator profile",
    )
    # Keep one immutable SDK view and add only authenticated per-project files.
    custom = fresh(args.work / "bundle")
    origin = args.operator.parent / "bundle"
    require(
        tree(origin) == policy["files"] and not set(policy["files"]).intersection(bundle),
        "operator file set overlaps or differs",
    )
    for key in policy["files"]:
        require(
            key.startswith(
                ("reviews/", "claims/", "references/", "examples/", "clauses/", "checks/", "mutations/")
            ),
            "operator input outside project policy",
        )
    expected = {**bundle, **policy["files"]}
    for source, files in ((sdk / "share", bundle), (origin, policy["files"])):
        for path, pin in files.items():
            dest = local(custom, path)
            dest.parent.mkdir(parents=True, exist_ok=True)
            require(not dest.exists(), "overlapping operator dependency")
            # Only the sealed checker is executed from the operator bundle.
            # Never inherit execution rights from additional review inputs.
            shutil.copyfile(local(source, path), dest)
            dest.chmod(0o555 if path == "checker/program" else 0o444)
            require(sha(dest) == pin, "copied operator input differs")
    require(tree(custom) == expected, "unbound operator tree")
    rules = policy["rules"]
    rule = read(local(custom, rules), policy["files"][rules])
    require(
        rule["project"] == policy["project"]
        and rule["profile"] == "general-v1"
        and rule["b15"] is False
        and not rule.get("operator")
        and rule["baseline"].startswith("examples/")
        and rule["baseline"] not in {"examples/hello", "examples/hello-edited"},
        "expected separate general project",
    )
    source = ledger.sub(policy["files"], rule["baseline"] + "/")
    require(source == tree(local(custom, rule["baseline"])), "indirect custom baseline")
    write(controls / "additional.json", policy)
    write(controls / "another.json", grant(registry, release, expected, rules, source, alternate=True))
    return custom, policy


def prepare(args, sdk, release):
    manifest = read(args.out / "sdk.lock.json", release["sdkLockSha256"])
    bundle = ledger.share(manifest)
    registry = read(sdk / "share/projects.json", bundle["projects.json"])
    rules = "reviews/hello-edited.json"
    require(
        rules in registry["policies"]
        and registry["starter"] == "examples/hello"
        and registry["revision"] == release["source"]["revision"],
        "missing reviewed timing profile",
    )
    policy = read(sdk / "share" / rules, bundle[rules])
    expected = ledger.sub(bundle, registry["starter"] + "/")
    edited = ledger.sub(bundle, policy["baseline"] + "/")
    fixture = read(args.fixture, args.fixture_sha256)
    package.fixture(sdk / "share/templates/hello", fixture)
    require(
        expected == ledger.sub(bundle, "templates/hello/")
        and policy["baseline"] == "examples/hello-edited"
        and {**expected, **{path: digest(v["text"].encode()) for path, v in fixture["edit"].items()}}
        == edited,
        "different starter or changed control fixture",
    )
    changes = {k: digest(x["text"].encode()) for k, x in fixture["broken"].items()}
    require(
        changes.keys() == {"proofs/Lib.antt"}
        and policy["approvedEdits"] == [changes]
        and changes.keys() <= set(policy["writable"]),
        "unapproved proof edit",
    )
    changed = {**edited, **changes}
    controls = fresh(args.out / "controls")
    for name, profile in (("broken", changed), ("restored", edited)):
        write(controls / (name + ".json"), grant(registry, release, bundle, rules, profile))
    custom, extra = supplement(args, sdk, controls, release, bundle, registry)
    write(
        controls / "plan.json",
        {
            "session": args.session,
            "release": release["source"],
            "cliSha256": release["cliSha256"],
            "sdkLockSha256": release["sdkLockSha256"],
            "fixture": fixture,
            "starter": expected,
            "custom": extra is not None,
            "cacheSha256": proofs.PIN["cacheSha256"],
            "cacheContents": sub_cache(manifest),
        },
    )
    write(args.out / "controls.json", tree(controls))
    return custom, bundle


def sub_cache(manifest):
    return {
        path: row["sha256"]
        for path, row in ledger.sub(manifest["entries"], "lib/upstream-cache/").items()
        if row["kind"] == "file"
    }


def audit(args, release, bundle):
    raw = args.out / "samples"
    result = read(raw / "session.json")
    require(
        result["session"] == args.session
        and result["status"] == "OBSERVED"
        and result["cliSha256"] == release["cliSha256"],
        "incomplete measurement",
    )
    state = args.out / "measurement-state"
    run_id = token(result["publication"]["runId"])
    directory = state / "guest/my-api/out" / run_id
    source = tree(directory / "source")
    require(source == ledger.sub(bundle, "examples/hello-edited/"), "repaired quickstart mismatch")
    record = read(directory / "state.json")
    generated = tree(directory / "generated")
    scope = ledger.compare_world(record, run_id, release, bundle, source, generated)
    seen = set()
    audit, files, _ = ledger.verify_run(
        directory,
        ledger.EXERCISE / "out" / run_id,
        scope,
        record,
        bundle,
        result["publication"]["sha256"],
        None,
        seen,
    )
    strict = [rel for rel in record["checkerReceipts"] if read(local(directory, rel))["stage"] == "strict"]
    require(
        len(strict) == 1 and record["verifiedTests"] and record["verifiedMutations"] and not record["subset"],
        "repaired snapshot lacks a unique strict decision",
    )
    ledger.receipt(directory, strict[0], scope, result["publication"]["sha256"], seen, "strict")
    files["strict"] = directory / strict[0]
    samples(raw, result)
    write(
        args.out / "actions.json",
        {
            "runId": run_id,
            "events": audit,
            "files": {key: ledger.reference(args.out, path) for key, path in files.items()},
        },
    )
    require(tree(args.out / "controls") == read(args.out / "controls.json"), "modified operator files")
    if args.operator is not None:
        additional(args, state, result, release, seen)
    return {
        "publication": result["publication"],
        "sessionSha256": sha(raw / "session.json"),
        "timingsNs": result["timingsNs"],
        "actionsSha256": sha(args.out / "actions.json"),
        "operatorProject": result["operatorProject"],
    }


def samples(raw, session):
    """Reconstruct latencies from immutable per-process records and frame arrivals."""
    steps = {step["name"]: step for step in session["steps"]}
    require(
        len(steps) == len(session["steps"])
        and {
            "new",
            "help",
            "default-mcp",
            "baseline-check",
            "broken-cli",
            "scoped-mcp",
            "broken-report",
            "restored-check",
            "restored-unfiltered",
            "restored-prove",
            "restored-report",
            "cache-change",
            "protected-change",
            "restored-dev",
        }
        <= steps.keys(),
        "missing or repeated measurement",
    )
    for label, step in steps.items():
        root = local(raw, label)
        require(
            read(root / "process.json") == step
            and not step.get("forcedShutdown")
            and step["startNs"] < step["endNs"]
            and step["peakProcessKiB"] > 0
            and step["inputsSha256"] == canonical(step["inputs"])
            and step["stderrSha256"] == sha(root / "stderr"),
            "incomplete measurement for " + label,
        )
        if "frames" not in step:
            require(step["stdoutSha256"] == sha(root / "stdout"), "changed output for " + label)
        if "receivedNs" in step:
            require(
                step["startNs"] < step["receivedNs"] <= step["endNs"]
                and step["receivedNs"] - step["startNs"] == session["timingsNs"][label],
                "bad sample " + label,
            )
        for frame in step.get("frames", []):
            name = token(frame["name"])
            require(
                frame["inputSha256"] == sha(root / (name + ".input"))
                and frame["outputSha256"] == sha(root / (name + ".output"))
                and step["startNs"] <= frame["startNs"] < frame["receivedNs"] <= step["endNs"]
                and frame["receivedNs"] - frame["startNs"] == frame["elapsedNs"],
                "modified MCP event",
            )
    checked = [frame for frame in steps["scoped-mcp"]["frames"] if frame["name"] == "check"]
    require(
        len(checked) == 1
        and checked[0]["elapsedNs"] == session["timingsNs"]["broken-mcp"]
        and steps["broken-cli"]["inputs"] == steps["scoped-mcp"]["inputs"]
        and steps["baseline-check"]["inputs"]
        == steps["restored-check"]["inputs"]
        == steps["restored-prove"]["inputs"]
        == steps["restored-report"]["inputs"]
        and steps["broken-cli"]["inputs"] != steps["restored-check"]["inputs"]
        and len(session["controls"]) == 2
        and all(r["before"] == r["restored"] != r["after"] for r in session["controls"]),
        "changed subjects or unconfirmed recovery",
    )


def additional(args, state, result, release, seen):
    project = result["operatorProject"]
    run_id = token(project["runId"])
    folder = state / "guest/another/out" / run_id
    delegated = read(args.out / "controls/another.json")
    policy = read(args.operator, args.operator_sha256)
    require(
        policy == read(args.out / "controls/additional.json") and project["projectId"] == policy["project"],
        "external review changed after verification",
    )
    source = tree(folder / "source")
    require(source == delegated["reviewed"], "foreign secondary project")
    files = delegated["bundleFiles"]
    rules = read(args.work / "bundle" / policy["rules"], files[policy["rules"]])
    state = read(folder / "state.json")
    scope = ledger.compare_world(state, run_id, release, files, source, tree(folder / "generated"))
    require(
        scope["project"] == policy["project"] and scope["profile"] == "general-v1", "secondary scope mismatch"
    )
    events, paths, _ = ledger.verify_run(
        folder,
        Path("/work/guest/another/out") / run_id,
        scope,
        state,
        files,
        project["sha256"],
        None,
        seen,
        name=rules["publication"],
    )
    write(
        args.out / "additional-actions.json",
        {
            "runId": run_id,
            "events": events,
            "files": {key: ledger.reference(args.out, path) for key, path in paths.items()},
        },
    )


def measure(args):
    sdk, release = package.install(args)
    before = package.inspect(sdk, release, args.out / "sdk.lock.json")
    write(args.out / "installed.json", before)
    custom, bundle = prepare(args, sdk, release)
    state = fresh(args.out / "measurement-state")
    fresh(state / "tmp")
    raw = fresh(args.out / "samples")
    try:
        job = capture(
            args.out,
            "driver",
            [HERE / "guest.sh", sdk, args.out / "controls", state, raw, custom],
            markers=True,
        )
        return {
            **audit(args, release, bundle),
            "driver": job,
            "signedInstall": args.policy is not None,
            "sourceRevision": release["source"]["revision"],
            "package": release["package"],
            "archive": release["archive"]["sha256"],
            "buildReceiptSha256": args.receipt_sha256,
        }
    finally:
        after = package.inspect(sdk, release, args.out / "sdk.lock.json")
        write(args.out / "installed-after.json", after)
        require(before == after, "SDK changed during benchmark")


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for name in ("work", "out", "assets", "receipt", "fixture"):
        parser.add_argument("--" + name, type=Path, required=True)
    for name in ("fixture-sha256", "receipt-sha256"):
        parser.add_argument("--" + name, type=checksum, required=True)
    for name in ("policy", "roots", "operator"):
        parser.add_argument("--" + name, type=Path)
    parser.add_argument("--operator-sha256", type=checksum)
    parser.add_argument("--session", type=token, required=True)
    args = parser.parse_args()
    job = hosted()
    os.umask(0o022)
    require(
        not args.work.is_relative_to(args.out) and not args.out.is_relative_to(args.work),
        "overlapping measurement directories",
    )
    fresh(args.out)
    fresh(args.work)
    controls = {
        p.relative_to(REPO).as_posix(): sha(p)
        for d in (HERE, REPO / "release", REPO / "tests/sdk")
        for p in d.rglob("*")
        if p.is_file() and p.suffix in {".py", ".sh", ".c"}
    }
    for path in (
        "toolchain/actions.py",
        "toolchain/edges.json",
        "toolchain/stdlib.json",
        "toolchain/library.lock.json",
        "toolchain/compiler.lock.json",
        "toolchain/cycle/acceptance.lock.json",
    ):
        controls[path] = sha(REPO / path)
    write(
        args.out / "controller.json",
        {"job": job, "sources": controls, "argv": sys.argv, "session": args.session},
    )
    result = {"session": args.session, "job": job, "status": "FAILED"}
    started = time.monotonic_ns()
    try:
        result.update(measure(args))
        result["status"] = "OBSERVED"
    except (OSError, ValueError, TypeError, KeyError, AttributeError, RuntimeError, IndexError) as error:
        with (args.out / "failure.log").open("x") as stream:
            traceback.print_exc(file=stream)
        print(f"Timing aborted. {error}", file=sys.stderr)
        return 6
    finally:
        result["elapsedNs"] = time.monotonic_ns() - started
        result["finishUtcNs"] = time.time_ns()
        write(args.out / "result.json", result)
    return 0


if __name__ == "__main__":
    sys.exit(main())
