"""Bind an independently replayed full-program proof to this exact closed submission."""

from campaign import MATERIAL, RECORDS, SKILLS, TESTS
from inputs import (
    digest,
    encode,
    fields,
    fingerprint,
    identity,
    linked,
    natural,
    pin,
    read,
    require,
    same,
    sub,
    token,
)
from session import CAPTURE


def evidence_key(snapshot, label):
    return pin(snapshot["evidence"][label]["sha256"])


def authored(cfg, pack, session, final, training):
    skills = {k: v for k, v in training.items() if k.startswith(SKILLS)}
    shown = {k: v for k, v in final.items() if k.startswith(SKILLS)}
    restored = skills if cfg["arm"] == "A" else {}
    same(shown, {} if restored else skills, "submission includes unassigned skills")
    require(
        all(final.get(k) == training[k] for k in ("AGENTS.md", "CLAUDE.md")),
        "different approved instructions",
    )
    complete = {**final, **restored}
    changed = {
        name
        for name in complete.keys() | pack["application"].keys()
        if complete.get(name) != pack["application"].get(name)
    }
    task = cfg["task"]
    if task in ("AI04", "AI05", "AI10"):
        expected = {"AI04": {"proofs/Lib.antt"}, "AI05": {"bodies/advance.rt"}, "AI10": set()}
        require(changed == expected[task], "unexpected supplied source change")
    anchors = {
        "trial": cfg["trial"],
        "arm": cfg["arm"],
        "task": task,
        "project": cfg["project"],
        "sdkSha256": identity(cfg["sdk"]),
        "freezeSha256": cfg["freezeSha256"],
        "planSha256": cfg["planSha256"],
        "source": session["sourceSha256"],
        "fullSource": identity(complete),
        "restored": fingerprint(restored),
        "reviewedInputs": {k: session["clientFiles"][k] for k in CAPTURE},
        "measurementSha256": session["measurementSha256"],
        "start": session["start"],
        "end": session["end"],
        "revision": cfg["source"],
        "attempted": session["toolCalls"],
        "iterations": session["iterations"],
        "elapsedNs": session["elapsedNs"],
    }
    return anchors, fingerprint(complete)


def strict_report(report, strict, sdk, scope, elf, source):
    meta, inputs, build, checks = (report[k] for k in ("run", "inputs", "build", "checks"))
    files = inputs["files"]
    require(
        meta["runId"] == scope["run"]
        and meta["commit"] == scope["revision"]
        and meta["profile"] == scope["profile"] == "general-v1"
        and meta["scope"] == "STANDALONE"
        and meta["transport"] == "native"
        and meta["status"] == "PASS"
        and report["diagnostics"] == []
        and meta["toolchain"]["digests"]["Installed SDK"] == sdk["sdkLockSha256"]
        and files == inputs["after"]
        and files["toolchain/cli"] == sdk["cliSha256"]
        and files["toolchain/sdk.lock.json"] == sdk["sdkLockSha256"]
        and sub(files, "project/") == source
        and digest(encode(files)[:-1])
        == inputs["sha256"]
        == inputs["afterSha256"]
        == scope["inputs"]
        and build["typeStatus"] == build["safetyStatus"] == "PROVED"
        and build["axioms"] == []
        and natural(build["exit"]) == 0
        and pin(build["verdictSha256"])
        == build["publishedSha256"]
        == build["executedSha256"]
        == elf,
        "stale report, missing native proof, assumptions or mismatched publication",
    )
    props = [row for row in report["properties"] if row["required"] is True]
    require(
        props
        and all(row["proofStatus"] == "PROVED" and row["testStatus"] == "PASS" for row in props)
        and checks["requiredTests"] == [r["id"] for r in checks["tests"]]
        and checks["requiredMutations"] == [r["id"] for r in checks["mutations"]]
        and checks["tests"]
        and all(r["status"] == "PASS" for r in checks["tests"])
        and checks["mutations"]
        and strict["status"] == "consumed"
        and strict["failure"] is None
        and checks["checkerReceipt"]
        == "acceptance/" + str(natural(strict["challenge"]["request"], 1)) + "/receipt.json"
        and natural(strict["challenge"]["nonce"], 1) != strict["challenge"]["request"]
        and strict["files"].keys()
        == {
            "invocation.json",
            "identities.json",
            "process.json",
            "session.json",
            "stdin",
            "stderr",
            "stdout",
        }
        and all(pin(v) for v in strict["files"].values()),
        "unconsumed strict request or absent proof/test records",
    )
    return checks, files


def proof(root, refs, cfg, pack, session, final, training):
    fields(refs, "plan observation report strict")
    task, sdk = cfg["task"], cfg["sdk"]
    require(task not in RECORDS and session["state"] == "submitted", "no eligible application")
    plan = linked(root, refs["plan"], True)
    observed = linked(root, refs["observation"])
    report = linked(root, refs["report"])
    strict = linked(root, refs["strict"])
    anchors, source = authored(cfg, pack, session, final, training)
    same(plan["session"], anchors, "different post-review submission")
    same(observed["trial"], anchors, "different rechecked trial")
    require(
        plan["format"] == "proven.judging.plan.v1"
        and plan["mode"] == "project"
        and plan["profile"] == "operator"
        and plan["changes"] == "exact"
        and plan["mcp"] == []
        and plan["editable"] == []
        and plan["grant"] is None
        and plan["developmentOnly"] is False
        and plan["assessment"] == "NOT_ASSESSED"
        and plan["project"] == cfg["project"]
        and plan["task"] == task
        and plan["sourceFiles"] == source
        and plan["source"] == anchors["fullSource"]
        and plan["priorSha256"] == cfg["planSha256"]
        and plan["freezeSha256"] == cfg["freezeSha256"]
        and natural(plan["frozenAtNs"], session["end"])
        and observed["format"] == "proven.judging.observation.v1"
        and observed["status"] == "STANDALONE_REPLAYED"
        and observed["task"] == task
        and observed["sdkSha256"] == plan["sdkSha256"] == identity(sdk)
        and observed["manifestSha256"] == sdk["release"]["manifestSha256"]
        and observed["planSha256"] == refs["plan"]["sha256"]
        and pin(observed["scopeSha256"]) == plan["scopeSha256"]
        and pin(observed["reviewSha256"]) == plan["reviewSha256"]
        and pin(observed["authoritySha256"])
        and pin(observed["issuedSha256"]),
        "unrelated or unapproved execution package",
    )
    run = observed["run"]
    scope = run["scope"]
    require(
        pin(scope["inputs"])
        and token(scope["run"])
        and scope["revision"] == sdk["identity"]["revision"]
        and scope["project"] == plan["identity"] == "study-" + task.lower()
        and run["evidence"]["report"] == {"file": "report.json", "sha256": refs["report"]["sha256"]}
        and pin(run["settingsSha256"])
        and pin(run["sourceId"])
        and len(run["commands"]) == 4,
        "different replay scope, commands or report",
    )
    elf = pin(run["verified"]["verifiedElfSha256"])
    same(
        run["verified"],
        {
            "fullProgram": True,
            "verdictExecuted": True,
            "publishExecuted": True,
            "publishVerdictSha256": elf,
            "verifiedElfSha256": elf,
            "publishedElfSha256": elf,
        },
        "missing executed verdict or publication",
    )
    seal = run["proof"]["seal"]
    require(
        seal["elf"] == seal["publishedBytes"] == seal["verdictBytes"] == elf
        and pin(seal["verdict"])
        and pin(seal["publication"])
        and run["proof"]["logs"]
        and all(pin(value) for value in run["proof"]["logs"].values())
        and evidence_key(run, "published") == elf
        and all(
            evidence_key(run, k)
            for k in (
                "graph",
                "execution",
                "validation",
                "verdict",
                "publication",
                "checker",
                "strict",
                "binding",
                "instance",
                "engine",
                "suite",
                "markdown",
                "log",
                "metrics",
            )
        ),
        "missing verdict, publication, action or bound strict evidence",
    )
    checks, files = strict_report(report, strict, sdk, scope, elf, source)
    binding = run["binding"]
    key = task + "/criteria.json"
    criteria = read(TESTS / "frozen" / key, MATERIAL["fixtures"][key])
    ops = criteria["operations"]
    routes = {row["operationId"]: row for row in report["operations"]}
    old = {"AI02": "ready", "AI06": "spend"}.get(task)
    require(
        criteria["project"] == scope["project"]
        and routes.keys() == binding["operations"].keys() == ops.keys() | {"openapi"}
        and len(routes) == len(report["operations"])
        and all(
            routes[op][k] == row[k]
            for op, row in ops.items()
            for k in ("method", "template", "access")
        )
        and binding["shared"] == ["U01", "U02", "U03"] + (["U04"] if old else [])
        and len(binding["history"]) == int(bool(old))
        and (not old or set(binding["history"][0]["operations"]) == {old, "openapi"})
        and pin(binding["typed"])
        and run["properties"]
        and run["passedNative"]
        and natural(run["httpCases"], 1)
        and natural(run["embeddedSchemaChecks"], 1)
        and pin(run["openapiSha256"])
        == files["generated/openapi.json"]
        == files["generated/app/src/openapi.json"]
        and run["settingsSha256"] == files["toolchain/settings"]
        and observed["issuedSha256"] == files["authority/operator/issuance.json"]
        and run["mutationStatus"] == {r["id"]: r["status"] for r in checks["mutations"]},
        "incomplete operation, theorem instance, predecessor, unit, wire or mutation evidence",
    )
    return {
        "scope": scope,
        "runId": scope["run"],
        "planSha256": refs["plan"]["sha256"],
        "reportSha256": refs["report"]["sha256"],
        "strictRecordSha256": refs["strict"]["sha256"],
        "observerSha256": refs["observation"]["sha256"],
        "proof": run["proof"],
        "elfSha256": elf,
        "openapiSha256": run["openapiSha256"],
        "properties": run["properties"],
        "httpCases": run["httpCases"],
        "embeddedSchemaChecks": run["embeddedSchemaChecks"],
        "passedNative": run["passedNative"],
        "mutations": run["mutationStatus"],
        "history": binding["history"],
        "theorems": binding["shared"],
        "typed": binding["typed"],
        "authoritySha256": observed["authoritySha256"],
        "approvalSha256": observed["reviewSha256"],
        "reviewedAtNs": plan["frozenAtNs"],
        "evidence": run["evidence"],
    }
