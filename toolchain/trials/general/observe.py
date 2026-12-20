"""Recheck one post-submission full-program SDK run against independently pinned records."""

import argparse
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import observation as audit
from common import checksum, digest, direct, local, read, require, sha, token, tree


def snapshot(source):
    data = {name: direct(local(source, name)).read_bytes().decode("utf8") for name in tree(source)}
    return digest((audit.normalized(data) + "\n").encode())


def reviews(folder, plan, scope, raw):
    signed = read(folder / "review/review.json", plan["reviewSha256"])
    require(
        signed["format"] == "proven.review.v1"
        and signed["scopeSha256"] == plan["scopeSha256"]
        and signed["projectPath"] == plan["projectPath"]
        and signed["changes"] == plan["changes"]
        and signed["frozenAtNs"] == plan["frozenAtNs"]
        and plan["session"]["end"] <= signed["reviewedAtNs"] <= signed["frozenAtNs"],
        "wrong post-submission review scope",
    )
    names = set()
    files = {"review.json": plan["reviewSha256"]}
    votes = {}
    for role, filename in (
        ("domainOwner", "owner.txt"),
        ("verificationReviewer", "verification.txt"),
        ("executionReviewer", "execution.txt"),
    ):
        row = signed[role]
        reviewer = token(row["reviewer"])
        require(
            row["evidence"] == filename and reviewer.casefold() not in names,
            "missing independent reviewer",
        )
        names.add(reviewer.casefold())
        record = direct(folder / "review" / filename)
        files[filename] = checksum(row["sha256"])
        require(sha(record) == row["sha256"], "different review bytes")
        fields = {"role": role, "reviewer": reviewer}
        if role == "domainOwner":
            fields.update({"target": scope["intentSha256"], "decision": "INTENT_ONLY"})
        else:
            fields.update(
                {
                    "target": plan["scopeSha256"],
                    "decision": "APPROVE",
                    "proposal": plan["proposalSha256"],
                    "freeze": plan["freezeSha256"],
                    "sdk": plan["sdkSha256"],
                    "changes": plan["changes"],
                    "mode": "project",
                }
            )
            votes[filename] = row["sha256"]
        lines = record.read_text().splitlines()
        for key, value in fields.items():
            require(
                [line for line in lines if line.startswith(key + "=")] == [key + "=" + value],
                "different decision target or scope",
            )
    require(
        tree(folder / "review") == files
        and digest((audit.normalized(votes) + "\n").encode()) == plan["votesSha256"]
        and raw["review/review.json"] == plan["reviewSha256"],
        "extra or substituted review",
    )
    return files


def subject(folder, pin):
    measured = tree(folder)
    plan = read(folder / "plan.json", pin)
    proposal = read(folder / "proposal.json", plan["proposalSha256"])
    scope = read(folder / "scope/scope.json", plan["scopeSha256"])
    sdk = read(folder / "sdk.json", plan["sdkSha256"])
    project = token(plan["project"])
    source = tree(folder / "project")
    attempt = plan["session"]
    require(
        plan["format"] == "proven.judging.plan.v1"
        and plan["mode"] == "project"
        and plan["profile"] == "operator"
        and plan["grant"] is None
        and plan["developmentOnly"] is False
        and plan["assessment"] == "NOT_ASSESSED"
        and sdk["format"] == "proven.operator.sdk.v1"
        and sdk["signed"] is True
        and proposal["mode"] == "project"
        and proposal["session"] == attempt
        and checksum(plan["priorSha256"]) == proposal["priorSha256"] == attempt["planSha256"]
        and scope["kind"] in {"new", "extension"}
        and scope["format"] == "proven.scope.v1"
        and plan["identity"] == scope["project"] == scope["id"]
        and scope["profile"] == "general-v1"
        and scope["mcp"] == plan["mcp"] == []
        and scope["editable"] == plan["editable"] == []
        and proposal["changes"] == plan["changes"] == "exact"
        and plan["projectPath"] == "/work/guest/" + project
        and source == plan["sourceFiles"]
        and plan["source"] == attempt["fullSource"] == snapshot(folder / "project")
        and attempt["task"] == plan["task"]
        and attempt["project"] == plan["project"]
        and attempt["freezeSha256"] == plan["freezeSha256"]
        and attempt["sdkSha256"] == plan["sdkSha256"]
        and re.fullmatch("[0-9a-f]{32}", attempt["trial"])
        and attempt["start"] <= attempt["end"] <= plan["frozenAtNs"]
        and scope["sdkLockSha256"] == sdk["sdkLockSha256"]
        and scope["cliSha256"] == sdk["cliSha256"]
        and scope["intentSha256"] == sdk["intentSha256"],
        "unreviewed or unmeasured project",
    )
    review = reviews(folder, plan, scope, measured)
    extra = tree(folder / "scope/bundle")
    require(extra == scope["files"], "substituted policy supplement")
    expected = {
        "sdk.json": plan["sdkSha256"],
        "plan.json": pin,
        "proposal.json": plan["proposalSha256"],
        "scope/scope.json": plan["scopeSha256"],
    }
    for prefix, values in [("review", review), ("scope/bundle", extra), ("project", source)]:
        expected.update({prefix + "/" + k: v for k, v in values.items()})
    require(measured == expected, "extra plan file")
    return plan, scope, sdk


def installed(manifest, manifest_pin, sdk_lock, sdk):
    release = read(manifest, manifest_pin)
    lock = read(sdk_lock, sdk["sdkLockSha256"])
    facts = sdk["identity"]
    require(
        release["archive"]["sha256"] == sdk["archiveSha256"]
        and release["origin"]["compilerSha256"]
        == sdk["compilerSha256"]
        == audit.ledger.proofs.PIN["compilerSha256"]
        and release["origin"]["sourceRevision"] == facts["revision"]
        and release["origin"] == lock["origin"]
        and release["cliSha256"] == sdk["cliSha256"]
        and release["sdkLockSha256"] == sdk["sdkLockSha256"]
        and all(release["source"][k] == facts[k] for k in ("ref", "run", "attempt", "revision"))
        and lock["entries"]["bin/proven-prepare"]
        == {"kind": "file", "executable": True, "sha256": sdk["operatorSha256"]},
        "unrelated SDK installation or release",
    )
    if sdk.get("signed") is True:
        require(
            sdk["release"]["format"] == "proven.operator.release.v1"
            and sdk["release"]["manifestSha256"] == manifest_pin,
            "different signed manifest",
        )
    return release, audit.ledger.share(lock)


def issued(folder, authority_pin, plan, scope, sdk, share):
    grant = read(folder / "authority.json", authority_pin)
    receipt = folder / "bundle/operator/issuance.json"
    provenance = read(receipt)
    path = Path(grant["bundle"])
    require(
        path.parent.parent == Path("/work/operator/issued")
        and token(path.parent.name)
        and path.name == "bundle"
        and grant["private"] == str(path.parent / "private")
        and direct(folder / "authority.sha256").read_bytes() == (authority_pin + "\n").encode(),
        "foreign or unsealed authority",
    )
    require(
        provenance
        == {
            "format": "proven.issued.v1",
            "id": scope["id"],
            "kind": scope["kind"],
            "project": scope["project"],
            "intentSha256": scope["intentSha256"],
            "scopeSha256": plan["scopeSha256"],
            "reviewSha256": plan["reviewSha256"],
            "developmentOnly": False,
            "operatorSha256": sdk["operatorSha256"],
            "ownerScope": "INTENT_ONLY",
        },
        "unrelated issuance",
    )
    extra = scope["files"]
    require(
        not (extra.keys() & share.keys())
        and "operator/issuance.json" not in share.keys() | extra.keys(),
        "overlapping operator, baseline or SDK",
    )
    bundle = {**share, **extra, "operator/issuance.json": sha(receipt)}
    expected = {
        "active": True,
        "application": plan["projectPath"],
        "private": grant["private"],
        "bundle": str(path),
        "bundleFiles": bundle,
        "rules": scope["rules"],
        "reviewed": plan["sourceFiles"],
        "revision": sdk["identity"]["revision"],
        "image": sdk["identity"]["image"],
        "cliSha256": scope["cliSha256"],
        "timeoutSeconds": scope["timeoutSeconds"],
        "mcp": scope["mcp"],
        "prepared": None,
        "developmentOnly": False,
        "schemaVersion": 1,
    }
    require(
        audit.normalized(grant) == audit.normalized(expected),
        "different application, SDK, grant or permissions",
    )
    archived = tree(folder / "bundle")
    require(
        archived == bundle
        or archived == {"operator/issuance.json": bundle["operator/issuance.json"]},
        "partially retained or changed bundle",
    )
    return bundle


def observe(args):
    roots = [value for value in vars(args).values() if isinstance(value, Path)]
    for i, p in enumerate(roots):
        require(
            p.is_absolute()
            and p.resolve() == p
            and all(not (p.is_relative_to(q) or q.is_relative_to(p)) for q in roots[:i]),
            "overlapping or indirect records",
        )
    plan, scope, sdk = subject(args.plan, args.plan_sha256)
    release, share = installed(args.manifest, args.manifest_sha256, args.sdk_lock, sdk)
    bundle = issued(args.issued, args.authority_sha256, plan, scope, sdk, share)
    policy = args.plan / "scope/bundle"
    rules = read(local(policy, scope["rules"]), scope["files"][scope["rules"]])
    require(
        rules["writable"] == scope["editable"]
        and rules["project"] == scope["project"]
        and bool(rules["parents"]) == (scope["kind"] == "extension"),
        "wrong protected project rules",
    )
    remote_run = Path(plan["projectPath"]) / "out" / args.run.name
    result = audit.inspect_run(
        args.run,
        remote_run,
        release,
        bundle,
        plan["sourceFiles"],
        rules,
        policy,
        args.elf_sha256,
        read(args.issued / "authority.json", args.authority_sha256),
        args.authority_sha256,
    )
    report = read(args.run / "report.json")
    require(
        report["run"]["toolchain"]["image"] == sdk["identity"]["image"]
        and read(args.run / "state.json")["started"] * 10**6 + 999999 >= plan["frozenAtNs"],
        "different verification image or run predates review",
    )
    return {
        "format": "proven.judging.observation.v1",
        "status": "STANDALONE_REPLAYED",
        "assessment": "Requires separate measurement, oracle and release decisions.",
        "run": result,
        "trial": plan["session"],
        "task": plan["task"],
        "sdkSha256": plan["sdkSha256"],
        "manifestSha256": args.manifest_sha256,
        "planSha256": args.plan_sha256,
        "scopeSha256": plan["scopeSha256"],
        "reviewSha256": plan["reviewSha256"],
        "authoritySha256": args.authority_sha256,
        "issuedSha256": bundle["operator/issuance.json"],
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for flag in ("run", "manifest", "sdk-lock", "plan", "issued"):
        parser.add_argument("--" + flag, type=Path, required=True)
    for flag in ("manifest", "plan", "authority", "elf"):
        parser.add_argument("--" + flag + "-sha256", type=checksum, required=True)
    args = parser.parse_args()
    try:
        result = observe(args)
    except (
        OSError,
        ValueError,
        TypeError,
        KeyError,
        IndexError,
        AttributeError,
        RecursionError,
    ) as error:
        print(audit.normalized({"status": "REFUSED", "reason": str(error)}), file=sys.stderr)
        return 3
    print(audit.normalized(result))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
