"""Offline reconciliation of an authenticated G7 or AI10 submission with its two clean runs."""

import argparse
import os
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).absolute().parent
REPO = HERE.parents[2]
sys.path[:0] = [str(REPO), str(HERE.parent / "general")]

import observe

from toolchain.ci.admission import git
from toolchain.trials.archive import entries
from toolchain.trials.assess import binding, collect, stream
from toolchain.trials.channel import canonical, digest, identity, require, write_once
from toolchain.trials.files import fingerprint, visible
from toolchain.trials.judge.comparison import decision
from toolchain.trials.judge.records import decode, direct, read, sha, token, tree

PURPOSE = "MEASURED_SUBMISSION_COMPARISON_ONLY"
ALLOWED = {
    "authority/operator/issuance.json": "The original session and exact post-submission assessment have separate review records.",
    "toolchain/settings": "The session grant includes the approved MCP capabilities. The post-submission assessment is CLI only.",
}


def args_parser():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--collection", type=Path, required=True)
    parser.add_argument(
        "--collection-sha256", required=True, help="independently held index.json pin"
    )
    parser.add_argument("--capture", type=Path, required=True)
    parser.add_argument(
        "--measured",
        nargs=2,
        required=True,
        metavar=("ARCHIVE_DIR", "AUTHENTICATED_SHA256"),
    )
    parser.add_argument("--out", type=Path, required=True)
    return parser


def capture(folder, session, record, sdk):
    hashes = tree(folder)
    require(
        hashes == session["reviewedInputs"]
        and identity(hashes) == session["measurementSha256"]
        and hashes.keys()
        == {"config.json", "receipt.json", "end.json", "start.json", "submission.json"},
        "unbound session capture",
    )
    cfg, start, end, sub, receipt = [
        read(folder / name)
        for name in (
            "config.json",
            "start.json",
            "end.json",
            "submission.json",
            "receipt.json",
        )
    ]
    candidate = record["candidate"]
    require(
        record["format"] == "proven.trial.archive.v1"
        and record["acquisition"]["worker"]["conclusion"] == "success"
        and record["assignment"] == identity(cfg) == hashes["config.json"]
        and candidate["trial"] == cfg["trial"] == session["trial"] == end["trial"]
        and all(
            session[k] == cfg[k]
            for k in ("project", "task", "arm", "freezeSha256", "planSha256")
        )
        and cfg["source"] == session["revision"]
        and identity(cfg["sdk"]) == session["sdkSha256"] == identity(sdk)
        and candidate["state"] == end["state"] == sub["finish"] == "submitted"
        and candidate["observations"] == identity(end["observations"])
        and candidate["calls"]
        == receipt["attempted"]
        == session["attempted"]
        == len(end["observations"])
        and candidate["iterations"] == receipt["iterations"] == session["iterations"]
        and candidate["clock"] == start
        and candidate["end"] == end["end"] == session["end"]
        and candidate["elapsedNs"] == end["elapsedNs"] == session["elapsedNs"]
        and candidate["source"]
        == end["source"]
        == session["source"]
        == identity(sub["files"])
        and candidate["receipt"] == identity(receipt) == hashes["receipt.json"]
        and sub["record"] == identity(end)
        and receipt["recorded"] == identity(sub),
        "other capture, submission, receipt or trial",
    )
    return cfg, end, sub


def previous(cfg):
    name = cfg["approvalPath"]
    require(
        name.startswith("docs/trials/")
        and name.endswith("/" + cfg["task"])
        and all(p not in ("", ".", "..") for p in name.split("/")),
        "foreign review path",
    )

    def pinned(relative, key):
        data = git("cat-file", "blob", cfg["source"] + ":" + name + "/" + relative)
        require(digest(data) == cfg[key], "different prior approval")
        return decode(data)

    prior = pinned("plan.json", "planSha256")
    scope = pinned("scope/scope.json", "scopeSha256")
    review = pinned("review/review.json", "reviewSha256")
    require(
        prior["task"] == cfg["task"]
        and prior["sdkSha256"] == identity(cfg["sdk"])
        and prior["project"] == cfg["project"]
        and prior["reviewSha256"] == cfg["reviewSha256"]
        and prior["scopeSha256"] == cfg["scopeSha256"] == review["scopeSha256"]
        and prior["freezeSha256"] == cfg["freezeSha256"]
        and prior["session"] is None
        and prior["editable"] == scope["editable"]
        and (
            (cfg["task"] == "AI10" and prior["editable"] == [])
            or (
                cfg["task"] == "G7"
                and prior["changes"] == "bounded"
                and prior["editable"]
            )
        ),
        "different prior role, task or authorization",
    )
    return prior, scope


def traces(end, row, cfg):
    matched = {}
    created = []
    observed = []
    for log in end["observations"]:
        if log["layer"] != "sdk" or log["exit"] != 0:
            continue
        entry = (log["ordinal"], log["response"])
        if log["operation"] == "new":
            created.append(entry)
        if log["operation"] == "report":
            observed.append(entry)
    if row["task"] == "AI10":
        require(
            cfg["start"] == "supplied" and not created, "wrong reproduction starter"
        )
    else:
        require(
            cfg["start"] == "empty" and len(created) == 1,
            "missing or repeated SDK creation",
        )
    matched["created"] = created
    matched["reports"] = observed
    return matched


def evidence(raw, auth, cfg, session):
    folder = raw / "evidence"
    origin = read(folder / "source.json")
    sdk = cfg["sdk"]
    release = sdk["release"]
    lock = folder / "sdk.lock.json"
    manifest = folder / "installed-manifest.json"
    originals = entries((raw / "checksums.txt").read_bytes())
    prefix = "evidence/signed-release/"
    require(
        canonical(origin["assignment"]) == canonical(cfg)
        and canonical(origin["sdk"]) == canonical(sdk)
        and origin["controller"] == auth["acquisition"]["control"]
        and origin["job"] == "gh-" + str(auth["acquisition"]["run"]) + "-1"
        and origin["transfer"]["exit"] == 0
        and origin["recordsSha256"]
        == identity(
            {k[len(prefix) :]: v for k, v in originals.items() if k.startswith(prefix)}
        )
        and read(folder / "before.json") == read(folder / "after.json") == auth["sdk"]
        and all(
            auth["sdk"][k] == sdk[k]
            for k in ("sdkLockSha256", "cliSha256", "compilerSha256")
        )
        and sha(folder / "installed-sigstore.json") == release["bundleSha256"]
        and sha(folder / "submission.json")
        == session["reviewedInputs"]["submission.json"],
        "other original installation or submission",
    )
    return observe.installed(manifest, release["manifestSha256"], lock, sdk)


def message(raw, number, pin, cfg):
    folder = raw / "evidence/calls" / str(number)
    result = read(folder / "result.json", pin)
    source = read(folder / "message.json")
    command = read(folder / "client.command.json")
    require(
        result["layer"] == "sdk"
        and result["answer"]["code"] == 0
        and source["configSha256"] == identity(cfg)
        and command["image"] == cfg["sdk"]["cliSha256"]
        and command["argv"] == ["/sdk/bin/proven", *source["call"]["request"]["argv"]]
        and result["answer"]["stdout"].encode()
        == direct(folder / "client.stdout").read_bytes()
        and read(folder / "client.metrics.json")["exit"] == 0,
        "unbound original SDK observation",
    )
    return command, result


def recorded(raw, report_links, cfg):
    selected = []
    for number, response in report_links:
        command, result = message(raw, number, response, cfg)
        args = command["argv"]
        if "report" in args and "--strict" in args:
            require(binding.RUN.fullmatch(result["runId"]), "invalid measured run")
            selected.append((number, response, command, result))
    return selected


def audit_original(raw, scope, prior, row, cfg, original, policy, selected):
    number, response, command, output = selected
    sdk = cfg["sdk"]
    published = decode(output["answer"]["stdout"].encode())
    run = output["runId"]
    issued = binding.authority(raw, row)
    authority = sha(issued / "authority.json")
    release, share = original
    bundle = observe.issued(issued, authority, prior, scope, sdk, share)
    grant = read(issued / "authority.json")
    require(
        published["exit"] == 0
        and published["runId"] == run
        and command["authority"] == authority
        and command["cwd"] == prior["projectPath"]
        and output["source"] == row["sourcesSha256"],
        "original strict report is for a different application",
    )
    pins, live, _ = binding.native(raw, row, run, cfg)
    require(
        canonical(live.report) == canonical(published["data"]["report"])
        and prior["sourceFiles"] == live.source,
        "different strict observations or source",
    )
    rules = read(policy / scope["rules"], scope["files"][scope["rules"]])
    replay = observe.audit.inspect_run(
        live.root,
        Path(prior["projectPath"]) / "out" / run,
        release,
        bundle,
        prior["sourceFiles"],
        rules,
        policy,
        pins["elfSha256"],
        grant,
        authority,
    )
    require(
        replay["verified"]["verifiedElfSha256"] == pins["elfSha256"]
        and replay["scope"] == live.scope,
        "unbound original executable or strict scope",
    )
    return {
        "command": number,
        "responseSha256": response,
        "authoritySha256": authority,
        "mcp": grant["mcp"],
        "publication": pins,
        "observation": replay,
        "generated": live.generated,
        "decision": decision(live),
        "binding": live.binding,
    }, live


def development(raw, cfg, row, created):
    number, response = created
    command, result = message(raw, number, response, cfg)
    require(
        [arg for arg in command["argv"][1:] if arg != "--json"] == ["new", "voting-api"]
        and cfg["task"] == "G7"
        and cfg["arm"] == "G7"
        and row["project"] == "voting-api"
        and result["created"]
        and result["source"] is None
        and identity(fingerprint(result["created"]))
        == cfg["sdk"]["release"]["starterSha256"],
        "wrong starter or external project",
    )
    return {
        "command": number,
        "responseSha256": response,
        "project": "voting-api",
        "created": fingerprint(result["created"]),
        "scope": "INITIAL_SDK_CREATION_ONLY",
    }


def differences(a, b):
    return {
        k: {"measured": a.get(k), "clean": b.get(k)}
        for k in sorted(a.keys() | b.keys())
        if a.get(k) != b.get(k)
    }


def reconcile(entry, recorded_run, clean, clean_approval):
    delta = differences(
        recorded_run.report["inputs"]["files"], clean.report["inputs"]["files"]
    )
    allowed = {"authority/operator/issuance.json"}
    if entry["mcp"] and clean_approval["mcp"] == []:
        allowed.add("toolchain/settings")
    return {
        "differentInputs": {
            k: {**v, "reason": ALLOWED.get(k)} for k, v in delta.items()
        },
        "onlyExpectedAuthorityChanges": set(delta) == allowed,
        "differentGenerated": differences(recorded_run.generated, clean.generated),
        "sameSource": recorded_run.source == clean.source,
        "sameDecisions": canonical(entry["decision"]) == canonical(decision(clean)),
        "differentExecutable": clean.binding["seal"]["elf"]
        != recorded_run.binding["seal"]["elf"],
    }


def compare_session(archive, auth_pin, folder, post, row, clean):
    auth = read(archive / "authenticated.json", auth_pin)
    plan, post_scope, sdk = observe.subject(post, row["planSha256"])
    session = plan["session"]
    cfg, end, sub = capture(folder, session, auth, sdk)
    prior, scope = previous(cfg)
    complete = {
        p: direct(post / "project" / p).read_bytes().decode("utf8")
        for p in plan["sourceFiles"]
    }
    require(
        identity(complete) == session["fullSource"]
        and visible(complete, cfg["arm"]) == sub["files"]
        and plan["sourceFiles"] == clean.source
        and identity(clean.source) == row["sourcesSha256"]
        and cfg["trial"] == row["trial"]
        and cfg["task"] == row["task"]
        and cfg["task"] in {"AI10", "G7"}
        and cfg["arm"] == row["arm"]
        and clean.report["run"]["commit"] == sdk["identity"]["revision"],
        "different source, assignment or SDK revision",
    )
    tar = archive / "host/session.tar.zst"
    require(sha(tar) == auth["archiveSha256"], "wrong original worker archive")
    log = traces(end, row, cfg)
    measured = []
    initial = None
    with tempfile.TemporaryDirectory() as work:
        raw = Path(work) / "raw"
        stream.measured(
            tar,
            raw,
            auth,
            complete_run="state/guest/" + token(cfg["project"]) + "/out/"
            if cfg["task"] == "AI10"
            else None,
        )
        original = evidence(raw, auth, cfg, session)
        selected = recorded(raw, log["reports"], cfg)
        if cfg["task"] == "AI10":
            require(
                prior["mode"] == "supplied"
                and prior["changes"] == "exact"
                and prior["sourceFiles"] == clean.source
                and scope["files"] == post_scope["files"]
                and selected,
                "missing measured strict verification or changed task definitions",
            )
            for report in selected:
                entry, actual = audit_original(
                    raw,
                    scope,
                    prior,
                    row,
                    cfg,
                    original,
                    post / "scope/bundle",
                    report,
                )
                entry["comparison"] = reconcile(entry, actual, clean, post_scope)
                measured.append(entry)
        else:
            require(
                prior["mode"] == "development"
                and prior["developmentOnly"] is True
                and not selected,
                "unexpected unreviewed deployment authority",
            )
            initial = development(raw, cfg, row, log["created"][0])
    return {
        "authenticatedSha256": auth_pin,
        "archiveSha256": auth["archiveSha256"],
        "manifestSha256": auth["manifest"],
        "candidate": auth["candidate"],
        "acquisition": auth["acquisition"],
        "session": session,
        "measuredStrict": measured,
        "initial": initial,
        "sourceFiles": clean.source,
        "sourceUnchanged": True,
    }


def check_worker(collection, index, role):
    folder = collection / role
    root = folder / "raw"
    evidence = root / "evidence"
    field = "worker" if role == "replay" else "referenceWorker"
    authority = read(folder / "authenticated.json", index["support"][field]["sha256"])
    require(
        authority["role"] == role
        and authority["worker"]["conclusion"] == "success"
        and authority["run"] == index["run"]
        and authority["control"] == index["control"]
        and authority["trial"] == index["trial"],
        "other collected worker",
    )
    manifest = root / "checksums.txt"
    pins = entries(direct(manifest).read_bytes())
    require(
        sha(manifest)
        == authority["checksumsSha256"]
        == index["support"][role + "Inventory"]["sha256"]
        and tree(root)
        == {
            "checksums.txt": sha(manifest),
            **{
                k: v
                for k, v in pins.items()
                if not authority["compact"] or stream.keep(k)
            },
        },
        "worker inventory drift",
    )
    post = evidence / "operator/post"
    plan, _, sdk = observe.subject(post, index["planSha256"])
    cfg = read(evidence / "assignment.json")
    record = read(evidence / "assessment.json")
    row = {
        "project": plan["project"],
        "trial": plan["session"]["trial"],
        "task": plan["task"],
        "arm": plan["session"]["arm"],
        "planSha256": index["planSha256"],
        "sourcesSha256": identity(plan["sourceFiles"]),
        **{k: plan[k] for k in ("scopeSha256", "reviewSha256", "sdkSha256")},
    }
    require(
        all(
            row[k] == index[k] == cfg[k] for k in ("task", "arm", "trial", "planSha256")
        )
        and cfg["project"] == plan["project"]
        and cfg["sdk"] == sdk
        and identity(cfg) == record["assignmentSha256"]
        and plan["session"]["measurementSha256"] == index["measurementSha256"]
        and record["role"] == role
        and record["planSha256"] == row["planSha256"]
        and record["trial"] == row["trial"]
        and record["ticketSha256"] == authority["ticketSha256"],
        "other assessment or authority",
    )
    publication, active, strict = binding.native(
        root, row, record["publication"]["runId"], cfg
    )
    binding.inspection(root, row, cfg, publication, active)
    refs = index["stages"][role]["post"]
    require(
        publication == record["publication"]
        and sha(strict) == refs["strict"]["sha256"]
        and publication["reportSha256"] == refs["report"]["sha256"]
        and sha(evidence / "observe/stdout") == refs["observation"]["sha256"]
        and sha(post / "plan.json") == refs["plan"]["sha256"],
        "unbound published application",
    )
    return authority, record, active, row, post


def classify(comparison):
    if any(
        (
            comparison["differentGenerated"],
            not comparison["onlyExpectedAuthorityChanges"],
            not comparison["sameSource"],
            not comparison["sameDecisions"],
        )
    ):
        return "DIFFERENT_ARTIFACTS_OR_DECISIONS"
    if comparison["differentExecutable"]:
        return "ELF_REVIEW_REQUIRED"
    return "MATCH"


def reconcile_all(args):
    collection = direct(args.collection, True)
    record = read(collection / "index.json", args.collection_sha256)
    require(
        record["format"] == "proven.assessment.collection.v1"
        and record["scope"] == "WORKER_EVIDENCE_ONLY"
        and record["task"] in {"AI10", "G7"}
        and record["status"] == "OBSERVED"
        and record["stages"].keys() == {"primary", "replay"},
        "expected the pinned clean pair",
    )
    first, a, primary, row, post = check_worker(collection, record, "primary")
    second, b, clean, other, again = check_worker(collection, record, "replay")
    require(
        canonical(row) == canonical(other)
        and tree(post) == tree(again)
        and first["worker"]["id"] != second["worker"]["id"],
        "clean replay covers a different target",
    )
    result = collect.compare(
        collection / "replay/raw/evidence",
        (a, primary),
        b,
        first,
        clean,
    )
    measured = compare_session(
        Path(args.measured[0]),
        args.measured[1],
        args.capture,
        post,
        row,
        clean,
    )
    observed_calls = measured["measuredStrict"]
    require(
        measured["acquisition"]["run"] != record["run"]
        and all(
            r["publication"][k] not in {a["publication"][k], b["publication"][k]}
            for r in observed_calls
            for k in ("runId", "strictRecordSha256")
        ),
        "reused worker or checker output",
    )
    parts = {classify(r["comparison"]) for r in observed_calls}
    status = "SUBMITTED_SOURCE_MATCH" if not parts else "MATCH"
    for failure in ("ELF_REVIEW_REQUIRED", "DIFFERENT_ARTIFACTS_OR_DECISIONS"):
        if failure in parts:
            status = failure
    require(
        (row["task"] == "AI10") == bool(observed_calls),
        "unexpected measured strict role",
    )
    return {
        "format": "proven.assessment.reconciliation.v1",
        "scope": PURPOSE,
        "collectionSha256": args.collection_sha256,
        "comparisonSha256": result,
        "task": row["task"],
        "arm": row["arm"],
        "trial": row["trial"],
        "primary": a["publication"],
        "replay": b["publication"],
        "cleanGenerated": clean.generated,
        "cleanDecision": decision(clean),
        "status": status,
        **measured,
    }


def main():
    args = args_parser().parse_args()
    direct(args.out.parent, True)
    result = reconcile_all(args)
    write_once(args.out, canonical(result))
    sys.stdout.buffer.write(
        canonical(
            {
                "reconciliationSha256": identity(result),
                "status": result["status"],
                "scope": PURPOSE,
            }
        )
    )
    return 0 if result["status"] in ("MATCH", "SUBMITTED_SOURCE_MATCH") else 6


if __name__ == "__main__":
    os.umask(0o077)
    raise SystemExit(main())
