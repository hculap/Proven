"""Immutable production joins shared by the hosted operator and the read-only collector."""

import re

from toolchain.trials.channel import TRIAL, canonical, identity, require
from toolchain.trials.judge.records import (
    checksum,
    direct,
    publication,
    read,
    sha,
    token,
    tree,
)
from toolchain.trials.judge.run import validate

RUN = re.compile("p-[0-9a-f]{32}")
ROLES = ("primary", "replay")
COMMANDS = (
    ["check"],
    ["openapi", "--check"],
    ["prove", "--strict"],
    ["test"],
    ["mutate"],
    ["report", "--strict"],
)


def select(doc, trial, role):
    require(
        TRIAL.fullmatch(trial) and trial in doc["trials"] and role in ROLES,
        "unknown controller assignment",
    )
    row = doc["trials"][trial]
    require(role == "primary" or row["replay"] is True, "unrequested reproduction")
    return row


def assignment(doc, trial, role, measured):
    row = select(doc, trial, role)
    require(
        identity(measured) == row["configSha256"]
        and identity(measured["sdk"]) == row["sdkSha256"],
        "other trial or SDK",
    )
    cfg = {
        "format": "proven.operator.exercise.v1",
        "exercise": "assessment" if role == "primary" else "reproduction",
        "commandSeconds": 5400,
        "task": row["task"],
        "profile": "operator",
        "start": "supplied",
        "arm": row["arm"],
        "trial": trial,
        "project": row["project"],
        "source": doc["source"],
        "sdk": measured["sdk"],
        "planSha256": row["planSha256"],
        "reviewSha256": row["reviewSha256"],
        "scopeSha256": row["scopeSha256"],
        "freezeSha256": measured["freezeSha256"],
        "exerciseInputs": measured_source(doc, row)["source"],
    }
    if "predecessor" in measured:
        cfg["predecessor"] = measured["predecessor"]
    return cfg


def measured_source(doc, row):
    from toolchain.trials.channel import decode

    plan = decode(doc["blobs"][row["planSha256"]].encode())
    return plan["session"]


def project(root, row):
    return root / "state/guest" / token(row["project"])


def authority(root, row):
    return root / "state/operator/issued" / checksum(row["sourcesSha256"])


def expected_command(i, run):
    extra = ["--run-id", run] if i >= 4 else []
    return [*COMMANDS[i - 1], *extra, "--json"]


def workspaces(row, packet, plan, grant, issuer, isolation, client):
    """Translate the public command root once. Authenticate every guest path separately."""
    project_id = token(row["project"])
    public = "/work/" + project_id
    app = "/work/guest/" + project_id
    issued = "/work/operator/issued/" + checksum(row["sourcesSha256"])
    require(
        packet["cwd"] == public
        and plan["project"] == project_id
        and plan["projectPath"] == app
        and grant["application"] == app
        and grant["private"] == issued + "/private"
        and grant["bundle"] == issued + "/bundle"
        and isolation["application"] == app
        and isolation["authority"] == issued + "/authority.json"
        and client["cwd"] == app,
        "different public and mounted project assignment",
    )
    require(
        issuer["cwd"] == "/work"
        and issuer["argv"]
        == [
            "/sdk/bin/proven-prepare",
            "issue",
            "--sdk",
            "/sdk",
            "--scope",
            "/operator/controls/scope",
            "--app",
            app,
            "--review",
            "/operator/controls/review",
            "--review-sha256",
            row["reviewSha256"],
            "--out",
            issued,
            "--json",
        ]
        and isolation["writable"]
        == [
            "/work/guest/home",
            "/work/guest/cache",
            "/tmp",
            app + "/out",
            issued + "/private",
        ]
        and {
            app,
            app + "/api.toml",
            issued + "/authority.json",
            "/sdk",
            "/operator/controls",
        }
        <= isolation["denied"].keys()
        and set(isolation["denied"].values()) <= {"EROFS", "EACCES"},
        "different issuer or project write boundary",
    )


def command(root, row, cfg, i, run):
    folder = root / "evidence/calls" / str(i)
    payload = read(folder / "message.json")
    handoff = read(folder / "handoff.json")
    packet = payload["call"]
    issue = read(folder / "issue.stdout")
    isolation = read(folder / "isolation.json")
    command = read(folder / "client.command.json")
    issuer = read(folder / "issue.command.json")
    result = read(folder / "result.json")
    answer = result["answer"]
    auth = sha(authority(root, row) / "authority.json")
    grant = read(authority(root, row) / "authority.json", auth)
    plan = read(root / "evidence/operator/post/plan.json", row["planSha256"])
    workspaces(row, packet, plan, grant, issuer, isolation, command)
    require(
        payload["configSha256"] == identity(cfg)
        and identity(payload["files"]) == cfg["exerciseInputs"]
        and TRIAL.fullmatch(packet["id"])
        and packet["request"] == {"argv": expected_command(i, run)}
        and handoff
        == {
            "mode": "operator",
            "messageSha256": identity(payload),
            "source": row["sourcesSha256"],
            "applicationSha256": row["sourcesSha256"],
            "authoritySha256": auth,
        }
        and issue["decision"] == "ISSUED"
        and issue["scopeSha256"] == row["scopeSha256"]
        and issue["grant"]["authoritySha256"] == auth
        and result["layer"] == "sdk"
        and answer["code"] == 0
        and all(isolation[k] == handoff[k] for k in handoff)
        and isolation["format"] == "proven.trial.isolation.v1"
        and isolation["uid"] > 0
        and isolation["denied"]
        and isolation["writable"]
        and isolation["sdkLockSha256"] == cfg["sdk"]["sdkLockSha256"]
        and issuer["image"] == cfg["sdk"]["operatorSha256"]
        and command["image"] == cfg["sdk"]["cliSha256"]
        and command["argv"] == ["/sdk/bin/proven", *expected_command(i, run)]
        and command["authority"] == auth
        and all(
            read(folder / (k + ".metrics.json"))["exit"] == 0
            for k in ("issue", "client")
        )
        and read(folder / "cost.json")["returncode"] == 0,
        "different control, arguments, source, grant or command status",
    )
    line = read(folder / "client.stdout")
    require(
        answer["stdout"].encode() == direct(folder / "client.stdout").read_bytes()
        and line["exit"] == 0
        and (i < 3 or result["runId"] == line["runId"] == run)
        and tree(project(root, row), project=True)
        == plan["sourceFiles"]
        == grant["reviewed"],
        "different run or application after SDK execution",
    )
    return identity(payload)


def release(root, cfg, host, release_hashes=None):
    evidence = root / "evidence"
    sdk = cfg["sdk"]
    expected = sdk["release"]
    src = read(evidence / "source.json")
    before = read(evidence / "before.json")
    if release_hashes is None:
        release_hashes = tree(evidence / "signed-release")
    require(
        canonical(src["assignment"]) == canonical(cfg)
        and canonical(src["sdk"]) == canonical(sdk)
        and src["job"] == host["runId"]
        and src["controller"] == host["controller"]
        and src["run"] == sdk["identity"]["run"]
        and src["builder"] == expected["jobs"]["build"]
        and src["recordsSha256"] == identity(release_hashes)
        and src["transfer"]["exit"] == 0
        and sha(evidence / "installed-manifest.json") == expected["manifestSha256"]
        and sha(evidence / "installed-sigstore.json") == expected["bundleSha256"]
        and sha(evidence / "sdk.lock.json") == sdk["sdkLockSha256"]
        and all(
            before[k] == sdk[k]
            for k in ("cliSha256", "compilerSha256", "sdkLockSha256")
        )
        and before["sourceRevision"] == sdk["identity"]["revision"]
        and before == read(evidence / "after.json"),
        "inconsistent signed SDK or custody records",
    )


def native(root, row, run, cfg):
    require(RUN.fullmatch(run), "unbound published run")
    base = project(root, row) / "out" / run
    report = read(base / "report.json")
    receipt = report["checks"]["checkerReceipt"]
    require(
        re.fullmatch(r"acceptance/[1-9][0-9]{0,19}/receipt\.json", receipt),
        "unexpected strict receipt path",
    )
    strict = (base / receipt).parent / "final.json"
    executable = base / "bin" / token(read(base / "bin/publication.json")["name"])
    pins = {
        "runId": run,
        "reportSha256": sha(base / "report.json"),
        "strictRecordSha256": sha(strict),
        "elfSha256": sha(executable),
        "openapiSha256": sha(base / "openapi.json"),
    }
    live = publication(
        base,
        pins,
        cfg["sdk"]["sdkLockSha256"],
        "general-v1",
        "study-" + row["task"].lower(),
    )
    require(
        tree(project(root, row), project=True) == live.source
        and identity(live.source) == row["sourcesSha256"]
        and report["run"]["commit"] == cfg["sdk"]["identity"]["revision"],
        "published source or revision mismatch",
    )
    return pins, live, strict


def request(doc, row, cfg, pins, workspace, prior=None, comparison=None):
    value = {
        "format": "proven.oracle.request.v1",
        "task": row["task"],
        "arm": row["arm"],
        "trial": row["trial"],
        "planSha256": row["planSha256"],
        "project": row["project"],
        "driverSha256": doc["judge"]["driverSha256"],
        "sdkLockSha256": cfg["sdk"]["sdkLockSha256"],
        "evaluatorSha256": doc["judge"]["evaluatorSha256"],
        **pins,
    }
    if row["task"] == "AI10":
        require(
            prior and comparison and prior["workspace"] != workspace,
            "AI10 requires a separate authenticated acquisition",
        )
        old = prior["publication"]
        require(
            pins["elfSha256"] == old["elfSha256"],
            "ELF mismatch needs separate operator review of actual records",
        )
        value["comparison"] = {
            "workspace": token(workspace),
            "clean": True,
            "sha256": checksum(comparison),
            "elfDifference": None,
            "reference": {
                "workspace": token(prior["workspace"]),
                "clean": True,
                **{
                    k: old[k]
                    for k in (
                        "runId",
                        "reportSha256",
                        "strictRecordSha256",
                        "elfSha256",
                    )
                },
            },
        }
    validate(value, pins["runId"])
    return value


def inspection(root, row, cfg, pins, live):
    evidence = root / "evidence"
    observed = read(evidence / "observe/stdout")
    inspected = read(evidence / "inspect/stdout")
    plan = read(evidence / "operator/post/plan.json", row["planSha256"])
    require(
        observed["format"] == "proven.judging.observation.v1"
        and observed["status"] == "STANDALONE_REPLAYED"
        and all(
            observed[k] == row[k]
            for k in ("planSha256", "scopeSha256", "reviewSha256", "task", "sdkSha256")
        )
        and observed["manifestSha256"] == cfg["sdk"]["release"]["manifestSha256"]
        and observed["trial"] == plan["session"]
        and observed["run"]["scope"] == live.scope
        and observed["run"]["verified"]["verifiedElfSha256"] == pins["elfSha256"]
        and observed["run"]["evidence"]["report"]
        == {"file": "report.json", "sha256": pins["reportSha256"]}
        and observed["authoritySha256"] == sha(authority(root, row) / "authority.json")
        and observed["issuedSha256"]
        == sha(authority(root, row) / "bundle/operator/issuance.json")
        and inspected["observation"] == "strict"
        and inspected["run"] == pins["runId"]
        and canonical(inspected["receipt"])
        == canonical(read(live.root / live.report["checks"]["checkerReceipt"]))
        and canonical(inspected["binding"]) == canonical(live.binding),
        "independent confirmation differs from actual SDK publication",
    )


def trace(evidence, stage):
    root = evidence / stage
    proc = read(root / "process.json")
    require(
        proc["stdoutSha256"] == sha(root / "stdout")
        and proc["stderrSha256"] == sha(root / "stderr")
        and proc["elapsedNs"] == proc["endNs"] - proc["startNs"] > 0
        and type(proc["exit"]) is int,
        "substituted process receipt",
    )
    return proc["exit"]


def judged(evidence, req):
    output = evidence / "output/judge"
    logs = tree(output)
    result = read(output / "result.json", logs.pop("result.json"))
    require(
        result["format"] == "proven.oracle.result.v1"
        and result["scope"] == "FROZEN_ORACLE_ONLY"
        and result["requestSha256"]
        == sha(evidence / "operator/judge.json")
        == identity(req)
        and all(
            result[k] == req[k]
            for k in (
                "task",
                "arm",
                "trial",
                "planSha256",
                "project",
                "sdkLockSha256",
                "driverSha256",
                "evaluatorSha256",
                "runId",
                "elfSha256",
                "openapiSha256",
            )
        )
        and result["logs"] == logs
        and result["exit"] == result["oracleExit"] == trace(evidence, "judge")
        and result["exit"] in (0, 3, 5, 6)
        and (result["status"] == "PASS") == (result["exit"] == 0),
        "unbound or incomplete evaluator output",
    )
    return result
