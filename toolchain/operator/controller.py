"""Independent hosted controller for a separately pinned installed operator."""

import argparse
import os
import shutil
import sys
import time
import traceback
from pathlib import Path

HERE = Path(__file__).absolute().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent / "install-checks"))
import ledger
import package
import policy
from common import (
    canonical,
    capture,
    checksum,
    digest,
    fresh,
    hosted,
    read,
    require,
    sha,
    token,
    tree,
    write,
)

BASE = policy.REPO / "out/operator"
WORK = BASE / "workspace"
EVIDENCE = BASE / "evidence"
STATE = EVIDENCE / "state"


def install(sdk):
    artifact = read(BASE / "source/artifact.json")
    receipt = BASE / "download/result.json"
    builder = read(BASE / "source/builder.json")
    require(
        builder["runId"] == sdk["identity"]["runId"]
        and builder["revision"] == sdk["identity"]["revision"]
        and builder["conclusion"] == "success"
        and builder["name"] == "distribution"
        and artifact == sdk["artifact"]
        and policy.identify(receipt, sdk["receiptSha256"], artifact) == sdk,
        "different measured transport",
    )
    args = argparse.Namespace(
        policy=None,
        roots=None,
        out=EVIDENCE,
        work=WORK,
        receipt=receipt,
        assets=BASE / "download/assets",
        receipt_sha256=sdk["receiptSha256"],
    )
    root, release = package.install(args)
    lock = read(EVIDENCE / "sdk.lock.json", sdk["sdkLockSha256"])
    before = package.inspect(root, release, EVIDENCE / "sdk.lock.json")
    bill = read(EVIDENCE / "sbom.json")
    (operator,) = [c for c in bill["components"] if c["bom-ref"] == "operator"]
    require(
        operator["hashes"] == [{"alg": "SHA-256", "content": sdk["operatorSha256"]}]
        and sha(root / "bin/proven-prepare") == sdk["operatorSha256"]
        and lock["entries"]["bin/proven-prepare"]
        == {"kind": "file", "executable": True, "sha256": sdk["operatorSha256"]}
        and before["cliSha256"] == sdk["cliSha256"]
        and sha(Path("/usr/bin/strace")) == sdk["straceSha256"],
        "wrong installed operator, CLI or OS tool",
    )
    write(EVIDENCE / "installed.json", before)
    return root, release, before, ledger.share(lock)


def templates(sdk, authorization, dest):
    """Derive review inputs from the independent pinned target, never the installed SDK."""
    root = policy.targets(sdk)
    require(
        authorization["sdk"] == sdk and tree(root) == authorization["files"],
        "qualification no longer matches the SDK and reviewed documents",
    )
    fresh(dest)
    shutil.copyfile(policy.FIXTURE, dest / "fixture.json")
    for profile in policy.PROFILES:
        target = fresh(dest / profile)
        scope = fresh(target / "scope")
        review = fresh(target / "review")
        shutil.copyfile(root / profile / "scope.json", scope / "scope.json")
        for name in ("review.json", "verification.txt", "execution.txt"):
            shutil.copyfile(root / profile / name, review / name)
        shutil.copyfile(policy.OWNER, review / "owner.txt")
        expected = {
            key.split("/", 1)[1]: v
            for key, v in authorization["files"].items()
            if key.startswith(profile + "/") and not key.endswith("/scope.json")
        }
        require(
            tree(review) == {**expected, "owner.txt": authorization["ownerSha256"]}
            and sha(scope / "scope.json") == authorization["targets"][profile]["scopeSha256"],
            "different authority inputs",
        )


def controls(sdk, authorization, share, session):
    starter = ledger.sub(share, "examples/hello/")
    fixture = policy.records()
    edited = {**starter, **{k: digest(c["text"].encode()) for k, c in fixture["edit"].items()}}
    require(
        starter
        and starter == ledger.sub(share, "templates/hello/")
        and edited == ledger.sub(share, "examples/hello-edited/")
        and all(starter.get(k) == c["before"] for k, c in fixture["edit"].items()),
        "unexpected installed starter or development target",
    )
    templates(sdk, authorization, EVIDENCE / "templates")
    return {
        "session": session,
        "sdk": sdk,
        "starter": starter,
        "edited": edited,
        "reviews": authorization["targets"],
    }


def guest(stage, root, plan):
    profile = EVIDENCE / (stage + "-controls")
    shutil.copytree(EVIDENCE / "templates", profile)
    digest = write(profile / "plan.json", plan)
    inputs = tree(profile)
    result = fresh(EVIDENCE / stage)
    capture(
        EVIDENCE, stage + "-driver", [HERE / "guest.sh", root, profile, STATE, result, stage], markers=True
    )
    require(tree(profile) == inputs and sha(profile / "plan.json") == digest, "changed controls in guest")
    observed = read(result / "result.json")
    require(
        observed["session"] == plan["session"]
        and observed["phase"] == stage
        and observed["planSha256"] == digest,
        "different guest session",
    )
    return observed["observed"]


def source_world(directory, release, auth, src, draft):
    generated = tree(directory / "generated")
    state = read(directory / "state.json")
    require(
        tree(directory / "source") == src
        and src == auth["reviewed"]
        and all(
            sha(directory / key) == generated[key]
            for key in ("ir.json", "openapi.json", "bindings.json", "sources.json", "instance.json")
        ),
        "unrelated command sources",
    )
    bundle = auth["bundleFiles"]
    if draft:
        require(
            state["profile"] == "general-v1"
            and state["project"] == "greeting-draft"
            and state["runId"] == directory.name
            and state["schemaVersion"] == 1
            and state["generated"] == generated
            and state["revision"] == release["source"]["revision"]
            and state["sourceId"]
            == canonical(
                ["greeting-draft", "general-v1", src, bundle, state["revision"], release["cliSha256"]]
            ),
            "wrong draft identity",
        )
        expected = {
            "scope/development-only": digest(b"no verdict or publication"),
            "toolchain/cli": release["cliSha256"],
            "toolchain/sdk.lock.json": release["sdkLockSha256"],
            "toolchain/library.lock.json": sha(policy.REPO / "toolchain/library.lock.json"),
            "toolchain/acceptance.lock.json": sha(policy.REPO / "toolchain/cycle/acceptance.lock.json"),
            "toolchain/settings": checksum(state["inputs"]["toolchain/settings"]),
        }
        for path, entries in (("authority", bundle), ("project", src), ("generated", generated)):
            expected.update({f"{path}/{k}": v for k, v in entries.items()})
        require(
            expected == state["inputs"] == state["after"]
            and state["proof"] is None
            and not (directory / "bin").exists(),
            "draft scope or verdict changed",
        )
        return state, None
    scope = ledger.compare_world(state, directory.name, release, bundle, src, generated)
    require(scope["project"] == "hello" and scope["profile"] == "general-v1", "wrong starter identity")
    return state, scope


def observations(plan, release, commands):
    published = {}
    runs = set()
    for profile, app in policy.PROFILES.items():
        data = commands[profile]
        draft = profile == "draft"
        pin = plan["authorities"][profile]
        evidence = EVIDENCE / "issue" / profile
        summary = read(evidence / "summary.json", pin["summarySha256"])
        relevant = tree(evidence)
        del relevant["summary.json"]
        location = STATE / "operator/issued" / profile
        auth = read(location / "authority.json", pin["authoritySha256"])
        require(
            auth["bundleFiles"] == tree(location / "bundle")
            and summary["logs"] == relevant
            and data["sourceId"] == summary["sourceId"] == pin["sourceId"]
            and auth["developmentOnly"] is draft
            and data["developmentOnly"] is draft
            and summary["scopeSha256"] == plan["reviews"][profile]["scopeSha256"]
            and summary["reviewSha256"] == plan["reviews"][profile]["reviewSha256"],
            "authorization or historical observer changed",
        )
        src = plan["edited" if draft else "starter"]
        for stage in ["check", "openapi"] if draft else ["check", "openapi", "proved"]:
            run = token(data[stage])
            require(run not in runs, "reused command run")
            runs.add(run)
            directory = STATE / "guest" / app / "out" / run
            state, scope = source_world(directory, release, auth, src, draft)
            require(
                not state["diagnostics"]
                and state["sourceId"] == data["sourceId"]
                and sha(directory / "openapi.json") == data["schemaSha256"],
                "different command inputs",
            )
            if stage != "proved":
                require(
                    state["proof"] is None and not (directory / "bin").exists(),
                    "non-proof command published a program",
                )
                continue
            elf = checksum(data["elfSha256"])
            remote = Path("/work/guest") / app / "out" / run
            audit, files, status = ledger.verify_run(
                directory, remote, scope, state, auth["bundleFiles"], elf, None, set()
            )
            require(
                status["verifiedElfSha256"] == elf
                and status["publishExecuted"]
                and status["verdictExecuted"]
                and status["fullProgram"],
                "wrong proof execution",
            )
            observed = {
                "scope": scope,
                "audit": audit,
                "status": status,
                "files": {k: ledger.reference(EVIDENCE, p) for k, p in files.items()},
            }
            published = {
                "runId": run,
                "elfSha256": elf,
                "observerSha256": write(EVIDENCE / "proof.json", observed),
            }
    require(published and len(runs) == 5, "incomplete exercise")
    return published


def run(job, sdk, authorization):
    fresh(WORK)
    fresh(STATE)
    for name in ("tmp", "guest", "guest/home", "guest/cache", "guest/tmp", "operator", "operator/issued"):
        fresh(STATE / name)
    root, release, before, share = install(sdk)
    try:
        plan = controls(sdk, authorization, share, job["runId"])
        apps = guest("create", root, plan)
        require(apps == {"starter": plan["starter"], "draft": plan["edited"]}, "unrelated project inputs")
        identities = guest("issue", root, plan)
        require(
            set(identities) == set(policy.PROFILES)
            and len({d["sourceId"] for d in identities.values()}) == 2
            and len({d["authoritySha256"] for d in identities.values()}) == 2,
            "shared project identity",
        )
        plan["authorities"] = identities
        observed = guest("commands", root, plan)
        publication = observations(plan, release, observed)
        plan["smoke"] = publication
        live = guest("live", root, plan)
        require(
            live["runId"] == publication["runId"]
            and live["live"]["sha256"] == publication["elfSha256"]
            and live["observerSha256"] == publication["observerSha256"] == sha(EVIDENCE / "proof.json")
            and sha(STATE / "guest/hello/out" / publication["runId"] / "bin/hello")
            == publication["elfSha256"]
            and live["live"]["tracerPid"] == 0,
            "wrong executable launched",
        )
        return {
            "applications": observed,
            "authorities": identities,
            "live": live,
            "sdkRun": sdk["identity"]["runId"],
            "sdkRevision": sdk["identity"]["revision"],
            "sdkLockSha256": sdk["sdkLockSha256"],
            "cliSha256": sdk["cliSha256"],
            "operatorSha256": sdk["operatorSha256"],
            "receiptSha256": sdk["receiptSha256"],
            "archiveSha256": sdk["archiveSha256"],
            "signed": False,
        }
    finally:
        after = package.inspect(root, release, EVIDENCE / "sdk.lock.json")
        write(EVIDENCE / "installed-after.json", after)
        require(after == before, "installed SDK changed")


def main():
    job = hosted()
    os.umask(0o022)
    fresh(EVIDENCE)
    start = time.monotonic_ns()
    report = {
        "controller": job,
        "decision": "FAILED",
        "release": "NOT_ASSESSED",
        "clock": "CLOCK_MONOTONIC",
    }
    try:
        sdk, authorization, _ = policy.pinned()
        input_sha = sha(policy.POLICY)
        write(EVIDENCE / "authorization.json", authorization)
        report.update(run(job, sdk, authorization))
        require(
            sha(policy.POLICY) == input_sha and policy.pinned()[1] == authorization,
            "authorization changed during qualification",
        )
        report.update(decision="OBSERVED", authorizationSha256=input_sha)
    except BaseException:
        with (EVIDENCE / "failure.log").open("x") as log:
            traceback.print_exc(file=log)
        raise
    finally:
        report.update(startNs=start, finishNs=time.monotonic_ns(), endedUtcNs=time.time_ns())
        write(EVIDENCE / "result.json", report)


if __name__ == "__main__":
    main()
