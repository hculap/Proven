"""Reconcile an authenticated study archive against exact T13 inputs. Data only."""

import re
import sys
from pathlib import Path
from types import SimpleNamespace

from toolchain.trials import archive
from toolchain.trials.assess import stream
from toolchain.trials.channel import OID, TRIAL, digest, identity, require
from toolchain.trials.judge.records import (
    checksum,
    decode,
    direct,
    encode,
    exact,
    read,
    sha,
    sub,
    tree,
)
from toolchain.trials.judge.run import EXTENSION_OAS

HERE = Path(__file__).absolute().parent
REPO = HERE.parents[2]
# Import only the previously approved append-slot adapter and independent SDK
# record readers. Their original direct-entry-point imports use sibling names.
sys.path[:0] = [str(HERE.parent / "t13"), str(HERE.parent / "general")]
import adapter
import observe
import overlay

RUN = re.compile("p-[0-9a-f]{32}")
PROFILES = {"t13": "issue", "t13-replay": "replay"}
REF_FIELDS = "trial runId receiptSha256 projectionSha256"
DEST = Path("/work/operator/issued")
BASE = "examples/inventory"
PRIOR = "examples/inventory-t13-prior"
ACTIVE = "examples/inventory-t13"


def verify_history(files, base, frozen):
    """Reconstruct both predecessors independently of the operator's projection code."""
    prior = sub(files, PRIOR + "/")
    key = "policy/bindings.json"
    require(
        sub(files, BASE + "/") == base
        and {k: digest(v) for k, v in prior.items()} == frozen
        and key in prior
        and prior == {**base, key: prior[key]},
        "different PR baseline or historical sources",
    )
    original = sub(files, "operator/t13-pr/")
    require(
        original
        == {
            k: direct(REPO / "toolchain/cli/inputs" / k).read_bytes()
            for k in (
                "reviews/inventory-ci.json",
                "checks/inventory-ci.json",
                "checks/inventory.json",
                "claims/inventory.json",
                "clauses/inventory.txt",
                "mutations/inventory.json",
            )
        },
        "missing or changed PR records",
    )
    expected = decode(base[key])
    pr = {
        "get_inventory": "T03 T04 T05 T08 T09",
        "health": "T04 T05 T07",
        "openapi": "T06",
        "reserve": "T03 T04 T05 T08 T09 T10",
    }
    probes = {
        "get_inventory": "unit base sequence",
        "health": "base",
        "openapi": "schema",
        "reserve": "unit base sequence mutation",
        "can_reserve": "unit queries sequence",
    }
    standalone = {
        k: ["standalone_" + v for v in group.split()] for k, group in probes.items()
    }
    require(
        {k: v.get("tests") for k, v in expected["operations"].items()}
        == {k: v.split() for k, v in pr.items()}
        and files["checks/inventory-t13.json"]
        == direct(HERE.parent / "t13/probes.json").read_bytes(),
        "different original or standalone test assignments",
    )
    for name in pr:
        expected["operations"][name]["tests"] = standalone[name]
    current = sub(files, ACTIVE + "/")
    active = decode(current[key])["operations"]
    require(
        encode(decode(prior[key])) == encode(expected)
        and active.keys() == standalone.keys()
        and encode({k: active[k] for k in pr}) == encode(expected["operations"])
        and active["can_reserve"]["tests"] == standalone["can_reserve"],
        "different standalone predecessor or extension binding",
    )
    declared = decode(base["policy/catalogue.json"])["properties"]
    catalogue = decode(current["policy/catalogue.json"])["properties"]
    old = decode(original["claims/inventory.json"])["properties"]
    claims = decode(files["claims/inventory-t13.json"])["properties"]
    for claim in old:
        name, source = claim["operationId"], claim["source"]
        require(
            name in pr
            and claim["tests"]
            and set(claim["tests"]) <= set(pr[name].split())
            and (source == "clauses/inventory.txt" or source.startswith(BASE + "/")),
            "unrelated PR claim",
        )
        claim["tests"] = standalone[name]
        claim["source"] = (
            "clauses/inventory-t13.txt"
            if source == "clauses/inventory.txt"
            else ACTIVE + source[len(BASE) :]
        )
    require(
        catalogue == {**declared, "can_reserve": ["V08", "V10", "V11"]}
        and encode([c for c in claims if c["operationId"] in pr]) == encode(old)
        and all(c["tests"] == standalone[c["operationId"]] for c in claims),
        "different projected claim, test list or definition",
    )


def validate_review(review):
    exact(review, "format sdkSha256 policySha256 reviewSha256 original trials")
    require(
        review["format"] == "proven.extension.approval.v1", "unknown approval format"
    )
    for key in ("sdkSha256", "policySha256", "reviewSha256"):
        checksum(review[key])
    old = exact(review["original"], REF_FIELDS)
    require(
        TRIAL.fullmatch(old["trial"]) and RUN.fullmatch(old["runId"]),
        "original identity",
    )
    checksum(old["projectionSha256"])
    checksum(old["receiptSha256"])
    assignments = review["trials"]
    require(
        type(assignments) is dict and 1 <= len(assignments) <= 2,
        "expected one or two reviewed workers",
    )
    seen = set()
    for trial, row in assignments.items():
        exact(
            row,
            "profile authenticatedSha256 snapshot receiptSha256 runId reportSha256 strictRecordSha256 elfSha256 projectionSha256 authoritySha256",
        )
        for key in row:
            if key.endswith("Sha256") or key == "snapshot":
                checksum(row[key])
        profile = row["profile"]
        require(
            TRIAL.fullmatch(trial)
            and RUN.fullmatch(row["runId"])
            and profile in PROFILES
            and profile not in seen
            and row["projectionSha256"] == old["projectionSha256"]
            and all(
                (v == old[k]) == (profile == "t13")
                for k, v in (
                    ("trial", trial),
                    ("runId", row["runId"]),
                    ("receiptSha256", row["receiptSha256"]),
                )
            ),
            "wrong trial, projection or reproduction",
        )
        seen.add(profile)
    for key in ("authenticatedSha256", "strictRecordSha256", "reportSha256"):
        require(
            len({v[key] for v in assignments.values()}) == len(assignments),
            "reused exercise or decision",
        )


def acquisition(auth):
    """Only public identifiers and digests enter the supplemental control commit."""
    origin = auth["acquisition"]
    worker = origin["worker"]
    trial = auth["candidate"]["trial"]
    artifact = origin["artifact"]
    require(
        auth["format"] == "proven.trial.archive.v1"
        and TRIAL.fullmatch(trial)
        and auth["candidate"]["state"] == "submitted"
        and worker["conclusion"] == "success"
        and "ubuntu-24.04" in worker["labels"]
        and worker["name"] == f"session ({trial})"
        and artifact["name"] == f"trial-{trial}-1",
        "unaccepted archive",
    )
    return {
        "run": origin["run"],
        "control": origin["control"],
        "job": worker["id"],
        "archiveSha256": auth["archiveSha256"],
        "artifact": artifact,
        "manifest": auth["manifest"],
        "files": auth["files"],
        "assignment": auth["assignment"],
        "candidate": auth["candidate"],
        "warmupSha256": identity(auth["preparation"])
        if auth.get("preparation")
        else None,
        "clientSha256": identity(auth["client"]) if auth.get("client") else None,
    }


def validate_acquisition(trial, meta):
    exact(
        meta,
        "run control job archiveSha256 artifact manifest files assignment candidate warmupSha256 clientSha256",
    )
    item = exact(meta["artifact"], "id name size_in_bytes digest")
    require(
        TRIAL.fullmatch(trial)
        and OID.fullmatch(meta["control"])
        and item["name"] == f"trial-{trial}-1"
        and re.fullmatch("sha256:[a-f0-9]{64}", item["digest"])
        and all(
            type(v) is int and v > 0
            for v in (meta["run"], meta["job"], meta["files"], item["size_in_bytes"])
        ),
        "different acquisition, trial or archive",
    )
    for k in ("archiveSha256", "manifest", "assignment"):
        checksum(meta[k])
    for k in ("warmupSha256", "clientSha256"):
        if meta[k] is not None:
            checksum(meta[k])
    summary = exact(
        meta["candidate"],
        "trial state clock end elapsedNs calls iterations frames source receipt observations",
    )
    timer = exact(summary["clock"], "start deadline")
    for k in ("source", "receipt", "observations"):
        checksum(summary[k])
    require(
        summary["trial"] == trial
        and summary["state"] == "submitted"
        and all(
            type(v) is int and v >= 0
            for v in (
                timer["start"],
                timer["deadline"],
                summary["end"],
                summary["elapsedNs"],
                summary["calls"],
                summary["frames"],
                summary["iterations"],
            )
        )
        and timer["deadline"] - timer["start"] == 7200 * 10**9
        and timer["start"] <= summary["end"] <= timer["deadline"]
        and summary["elapsedNs"] <= 7200 * 10**9
        and summary["iterations"] <= 30
        and summary["frames"] == 6 + 2 * summary["calls"],
        "unaccepted session clock or count",
    )


def unpack(path, dest, snapshot, run, meta):
    """Hash every member. Retain one issued working set and one whole strict run."""
    require(
        RUN.fullmatch(run) and sha(path) == meta["archiveSha256"],
        "wrong selected archive",
    )
    prefix = "state/operator/issued/" + checksum(snapshot) + "/"

    def select(k):
        if k.startswith(prefix + "project/out/"):
            return k.startswith(prefix + "project/out/" + run + "/") or re.fullmatch(
                r"p-[0-9a-f]{32}/(commands/[^/]+[.]json|openapi[.]json|state[.]json|"
                r"check/((request|after|incremental)[.]json|link/(development[.]json|dev/[01]/[^/]+)))",
                k.removeprefix(prefix + "project/out/"),
            )
        if k.startswith(prefix + "grant/private/development/"):
            # The full checksum ledger authenticates the large runfiles and
            # compiler copies. Only the small cache inventory is needed here.
            return re.fullmatch(
                r"[0-9a-f]{64}/seal[.]json",
                k.removeprefix(prefix + "grant/private/development/"),
            )
        if k.startswith(prefix):
            return not k.startswith(prefix + "grant/private/")
        return (
            k == "checksums.txt"
            or k.startswith(
                (
                    "evidence/calls/",
                    "evidence/frames/",
                    "evidence/counts/",
                    "evidence/warmup/",
                    "state/operator/base/",
                    "state/operator/policy/",
                    "state/operator/review/",
                    "state/operator/prerequisites/",
                    "state/operator/original/",
                )
            )
            or k
            in {
                "evidence/source.json",
                "evidence/installed-manifest.json",
                "evidence/installed-sigstore.json",
                "evidence/installed-verification.json",
                "evidence/sdk.lock.json",
                "evidence/before.json",
                "evidence/after.json",
                "evidence/started.json",
                "evidence/submission.json",
                "evidence/inputs.sha256",
                "state/operator/active.json",
            }
        )

    # Same path/type/size/duplication checks and full checksum ledger as assessments.
    stream._stream(path, dest, select, (meta["manifest"], meta["files"]))


def locations(root, row):
    slot = root / "state/operator/issued" / checksum(row["snapshot"])
    require(RUN.fullmatch(row["runId"]), "run ID")
    return slot, slot / "project/out" / row["runId"]


def propose(root, trial, pin, snapshot, run):
    slot, path = locations(root, {"snapshot": snapshot, "runId": run})
    cfg = read(root / "evidence/source.json")["assignment"]
    require(cfg["trial"] == trial, "different worker")
    receipt = read(path / "report.json")["checks"]["checkerReceipt"]
    require(
        re.fullmatch("acceptance/[1-9][0-9]{0,19}/receipt[.]json", receipt),
        "strict receipt path",
    )
    row = {
        "profile": cfg["profile"],
        "runId": run,
        "snapshot": snapshot,
        "authenticatedSha256": pin,
        "receiptSha256": sha(slot / "receipt.json"),
        "projectionSha256": sha(slot / "projection.json"),
        "authoritySha256": sha(slot / "grant/authority.json"),
        "reportSha256": sha(path / "report.json"),
        "elfSha256": sha(path / "bin/inventory"),
        "strictRecordSha256": sha((path / receipt).parent / "final.json"),
    }
    prior = (
        read(slot / "receipt.json")
        if row["profile"] == "t13"
        else read(root / "state/operator/original/receipt.json")
    )
    return {
        "trial": trial,
        "row": row,
        "sdkSha256": identity(cfg["sdk"]),
        "policySha256": cfg["policySha256"],
        "reviewSha256": cfg["reviewSha256"],
        "original": {
            "trial": prior["trialId"],
            "runId": run if row["profile"] == "t13" else None,
            "projectionSha256": prior["projectionSha256"],
            "receiptSha256": row["receiptSha256"]
            if row["profile"] == "t13"
            else cfg["originalSha256"],
        },
    }


def assignment(root, trial, row, review, meta):
    evidence = root / "evidence"
    source = read(evidence / "source.json")
    cfg = source["assignment"]
    sdk = cfg["sdk"]
    release = sdk["release"]
    checks = archive.entries((root / "checksums.txt").read_bytes())
    require(
        cfg["task"] == cfg["arm"] == "T13"
        and cfg["profile"] == row["profile"]
        and cfg["project"] == "inventory"
        and cfg["start"] == "supplied"
        and cfg["trial"] == trial
        and cfg["budget"]["iterations"] == 30
        and cfg["budget"]["activeSeconds"] == 7200
        and identity(cfg) == meta["assignment"]
        and cfg["policySha256"] == review["policySha256"]
        and cfg["reviewSha256"] == review["reviewSha256"]
        and source["controller"] == meta["control"]
        and source["job"] == f"gh-{meta['run']}-1"
        and source["transfer"]["exit"] == 0
        and source["sdk"] == sdk
        and sdk["signed"] is True
        and source["recordsSha256"] == identity(sub(checks, "evidence/signed-release/"))
        and identity(sdk) == review["sdkSha256"]
        and sha(evidence / "installed-sigstore.json") == release["bundleSha256"]
        and sha(evidence / "sdk.lock.json") == sdk["sdkLockSha256"],
        "worker, approval or signed SDK mismatch",
    )
    if row["profile"] == "t13-replay":
        require(
            cfg.get("client") is None
            and meta["clientSha256"] is None
            and cfg["originalSha256"] == review["original"]["receiptSha256"]
            and cfg["exercise"] == "reproduction"
            and cfg["format"] == "proven.operator.exercise.v1"
            and cfg["exerciseInputs"] == meta["candidate"]["source"],
            "unbound replay",
        )
    else:
        require(
            cfg.get("client")
            and meta["clientSha256"]
            and meta["warmupSha256"]
            and cfg.get("originalSha256") is None,
            "missing independent measurement",
        )
    before = read(evidence / "before.json")
    require(
        before == read(evidence / "after.json")
        and before["sourceRevision"] == sdk["identity"]["revision"]
        and all(
            before[k] == sdk[k]
            for k in ("cliSha256", "compilerSha256", "sdkLockSha256")
        ),
        "installation changed",
    )
    signed, share = observe.installed(
        evidence / "installed-manifest.json",
        release["manifestSha256"],
        evidence / "sdk.lock.json",
        sdk,
    )
    return cfg, signed, share


def projection(root, trial, row, review, cfg, share):
    """Rebuild the approved mapping from original candidate bytes, without starting an SDK."""
    op = root / "state/operator"
    slot, _ = locations(root, row)
    receipt = read(slot / "receipt.json", row["receiptSha256"])
    expected = read(op / "policy/policy.json", review["policySha256"])
    start = read(root / "evidence/started.json")
    require(
        read(op / "active.json") == {"trial": trial, **start}, "different session clock"
    )
    original = review["original"]
    auth = adapter.auth
    auth.review(
        op / "review", review["reviewSha256"], review["policySha256"], start["start"]
    )
    repo = {key: direct(REPO / key).read_bytes() for key in auth.REFERENCES}
    for path in (*auth.CHECKERS, overlay.HERE.rstrip("/")):
        repo.update({path + "/" + k: v for k, v in adapter.tree(REPO / path).items()})
    base = adapter.tree(op / "base")
    prereqs = adapter.tree(op / "prerequisites")
    subject = auth.subject(prereqs, repo, base)
    public = auth.public(repo)
    registry = read(slot / "grant/bundle/projects.json", share["projects.json"])
    require(
        expected["format"] == "proven.t13.policy.v1"
        and expected["inputs"] == overlay.pins(repo)
        and expected["subject"] == subject
        and expected["prerequisites"] == overlay.pins(prereqs)
        and cfg["subjectSha256"] == digest(prereqs["subject.json"])
        and all(
            subject[key] == cfg["sdk"][key]
            for key in ("sdkLockSha256", "operatorSha256", "cliSha256")
        )
        and base == adapter.tree(REPO / overlay.BASE)
        and expected["public"] == overlay.pins(public)
        and adapter.tree(op / "policy/public") == public
        and expected["sdkRevision"] == cfg["sdk"]["identity"]["revision"]
        and expected["sdkRevision"] == registry["revision"]
        and expected["image"] == registry["image"] == cfg["sdk"]["identity"]["image"]
        and expected["intentSha256"] == digest(repo[overlay.INTENT])
        and expected["defaultPolicy"] == overlay.pins(overlay.policies(base, False))
        and expected["extraPredicatePolicy"]
        == overlay.pins(overlay.policies(base, True))
        and expected["trial"]
        == {
            "attempts": 1,
            "combinedCheckProve": 30,
            "minutes": 120,
            "exclude": "CI_QUEUE_ONLY",
        }
        and expected["manifestSha256"] == digest(overlay.manifest(repo, base)),
        "wrong overlay, prerequisites or predecessor",
    )
    submitted = read(root / "evidence/submission.json")
    candidate = {k: v.encode("utf8") for k, v in submitted["files"].items()}
    training = {k: candidate.pop(k) for k in public if k in candidate}
    require(
        submitted["finish"] == "submitted"
        and row["snapshot"] == identity(overlay.pins({**candidate, **training}))
        and not training,
        "different submission or training",
    )
    if row["profile"] == "t13-replay":
        path = op / "original"
        prior = read(path / "receipt.json", original["receiptSha256"])
        auth.review(
            op / "review",
            review["reviewSha256"],
            review["policySha256"],
            prior["startNs"],
        )
        require(
            prior["mode"] == "issue"
            and prior["trialId"] == original["trial"]
            and prior["startNs"] < start["start"]
            and prior["readOnlyBase"] is False
            and all(
                prior[k] == receipt[k]
                for k in (
                    "policySha256",
                    "reviewSha256",
                    "training",
                    "issuerSha256",
                    "scopeSha256",
                    "grantFiles",
                    "projectionSha256",
                )
            )
            and sha(path / "projection.json") == original["projectionSha256"]
            and adapter.tree(path / "diff") == adapter.tree(slot / "diff")
            and candidate == {**base, **adapter.tree(path / "diff")},
            "foreign original application",
        )
    app, mapping = overlay.project(repo, base, candidate)
    grant = slot / "grant"
    inspected_files, added = overlay.reviewed(repo, base, candidate, app, share)
    extra = overlay.pins(added)
    scope = adapter.probe_scope(expected, inspected_files)
    require(
        mapping["diff"] == tree(slot / "diff")
        and mapping["app"] == tree(slot / "project", project=True)
        and digest(overlay.json_bytes(mapping))
        == row["projectionSha256"]
        == sha(slot / "projection.json")
        and tree(slot / "scope/bundle") == scope["files"]
        and sub(scope["files"], PRIOR + "/") == expected["standalonePredecessor"]
        and sha(slot / "scope/scope.json") == digest(overlay.json_bytes(scope))
        and receipt["scopeSha256"] == sha(slot / "scope/scope.json")
        and extra[overlay.REFERENCE] == EXTENSION_OAS,
        "different source assembly, scope or reference",
    )
    remote = DEST / row["snapshot"]
    inspected = read(slot / "inspect.json")
    require(
        read(slot / "inspection.json")
        == {
            "exit": 0,
            "argv": [
                "/sdk/bin/proven-prepare",
                "inspect",
                "--sdk",
                "/sdk",
                "--scope",
                str(remote / "scope"),
                "--app",
                str(remote / "project"),
                "--json",
            ],
        }
        and inspected["decision"] == "INSPECTED"
        and inspected["exit"] == 0
        and inspected["grant"] is None
        and inspected["scopeSha256"] == receipt["scopeSha256"]
        and inspected["summary"]["sourceFiles"] == mapping["app"]
        and not inspected["summary"]["changes"]
        and inspected["summary"]["scopeId"] == scope["id"]
        and inspected["summary"]["kind"] == scope["kind"]
        and all(
            inspected["summary"][k] == scope[k]
            for k in (
                "project",
                "profile",
                "intentSha256",
                "sdkLockSha256",
                "cliSha256",
                "timeoutSeconds",
                "mcp",
            )
        )
        and inspected["summary"]["developmentOnly"] is False
        and inspected["summary"]["assessment"] == "SEPARATE_PROOF_AND_TESTS_REQUIRED"
        and inspected["summary"]["openapiSha256"] == EXTENSION_OAS,
        "unrelated static inspection",
    )
    stable = {
        "readOnlyBase": False,
        "grantFiles": extra,
        "policySha256": cfg["policySha256"],
        "reviewSha256": cfg["reviewSha256"],
        "scopeSha256": receipt["scopeSha256"],
        "projectionSha256": row["projectionSha256"],
        "training": overlay.pins(training)
        if row["profile"] == "t13"
        else prior["training"],
        "issuerSha256": expected["inputs"][overlay.HERE + "adapter.py"],
    }
    link = overlay.json_bytes({"format": "proven.t13.issued.v1", **stable})
    bundle = {**share, **extra, "operator/t13-issuance.json": digest(link)}
    require(tree(grant / "bundle") == bundle, "different grant bundle")
    contents = adapter.tree(grant / "bundle", installed=True)
    verify_history(contents, base, expected["standalonePredecessor"])
    args = SimpleNamespace(
        out=remote,
        mode=PROFILES[row["profile"]],
        trial_id=trial,
        start_ns=start["start"],
        original_sha256=cfg.get("originalSha256"),
    )
    plan = adapter.plan(
        args,
        expected,
        mapping["app"],
        contents,
        False,
    )
    require(
        digest(plan) == sha(grant / "authority.json") == row["authoritySha256"]
        and direct(grant / "authority.sha256").read_bytes()
        == (row["authoritySha256"] + "\n").encode()
        and adapter.issuance(args, stable, sha(slot / "inspect.json"), plan)
        == (slot / "receipt.json").read_bytes(),
        "stale or different authorization",
    )
    return (
        read(grant / "authority.json"),
        mapping,
        read(grant / "bundle" / overlay.RULES),
    )
