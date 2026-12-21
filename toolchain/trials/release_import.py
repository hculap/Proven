"""Pin a public signed SDK to a trial, then install it outside the participant's view.

In the authenticated operator checkout, after the publication job completes:

    python3 -IB toolchain/trials/release_import.py create-config \
        --run NUMBER --attempt N --trust ABS_APPROVAL_DIR --out ABS_SDK_JSON

The approval directory contains the original plan.json, expected.json policy,
review-source.txt and trusted_root.jsonl, all authenticated outside the SDK.
Keep the adjacent .records directory outside the submitted trial workspace.
Only the resulting public descriptor goes in the sealed controller ticket.
The participant cannot select the product, grants, reference files or tools.

fetch(config, base, evidence) is the connected operator step. The only SDK
download uses the public credential-free downloader. install(...) is an offline
operator step. It returns (installation path, manifest, measured inventory).
The caller separately mounts only the read-only installation in the guest,
prepares its own controls and remeasures the unchanged SDK after the trial.
"""

from __future__ import annotations

import argparse
import os
import subprocess
import sys
import tempfile
from pathlib import Path
from types import SimpleNamespace

HERE = Path(__file__).absolute().parent
REPO = HERE.parents[1]
sys.path[:0] = [
    str(REPO),
    str(REPO / "toolchain/release"),
    str(REPO / "toolchain/install-checks"),
]
import collect
import observe
import package
import products
import review
import trust
from common import (
    capture,
    checksum,
    digest,
    direct,
    fresh,
    hosted,
    local,
    parse,
    read,
    sha,
    tree,
    write,
)

from toolchain.operator import policy as operator
from toolchain.trials.channel import canonical, identity, public, require, write_once

ROLES = ("authorize", "build", "repeat", "compare", "sign", "authenticate", "publish")
SUPPORT = ("anchor", "review", "signature-check", "publication")
CLI = REPO / "release/download.sh"
PINNED_SCRIPTS = ("install.sh", "download.sh")


def authority(folder):
    """The intended verification policy and key come from the operator, never from a download."""
    direct(folder, True)
    plan = read(folder / "plan.json")
    policy = read(folder / "expected.json")
    tag = trust.tag(plan["version"], plan["sequence"])
    require(
        plan["format"] == "proven.release.plan.v1"
        and plan["intent"] == "candidate"
        and plan["reviewer"].strip()
        and plan["reviewSha256"] == sha(folder / "review-source.txt")
        and plan["workflowSha256"] == sha(REPO / trust.WORKFLOW)
        and policy["sourceRef"] == trust.REF + tag
        and policy["sourceRevision"] == plan["revision"]
        and trust.policy_fields(policy) == plan["version"]
        and policy["trustedRootSha256"]
        == plan["trustedRootSha256"]
        == sha(folder / "trusted_root.jsonl"),
        "mismatched operator approval",
    )
    return {
        "policy": policy,
        "planSha256": sha(folder / "plan.json"),
        "workflowSha256": plan["workflowSha256"],
        "reviewSha256": plan["reviewSha256"],
        "reviewer": plan["reviewer"],
    }


def context(approval, number, attempt):
    policy = approval["policy"]
    trust.policy_fields(policy)
    require(
        trust.number(number)
        and trust.number(attempt)
        and approval["workflowSha256"] == sha(REPO / trust.WORKFLOW)
        and approval["reviewer"].strip(),
        "wrong workflow or trial candidate",
    )
    return {
        "runId": f"gh-{number}-{attempt}",
        "ref": policy["sourceRef"],
        "revision": policy["sourceRevision"],
        "workflowSha256": approval["workflowSha256"],
    }


def api(path):
    """Only operator-owned GitHub metadata requests reach this helper."""
    return parse(subprocess.check_output(["gh", "api", f"repos/{trust.NAME}/" + path]))


def github(info, number, attempt, run, jobs, commit, published):
    """Siblings can still be collecting evidence. Every publication dependency must have succeeded."""
    revision = info["revision"]
    tag = info["ref"].removeprefix(trust.REF)
    require(
        run["id"] == number
        and run["run_attempt"] == attempt
        and run["head_sha"] == commit["sha"] == revision
        and run["head_branch"] == tag
        and run["event"] == "push"
        and run["actor"]["login"] == run["triggering_actor"]["login"] == "hculap"
        and run["path"] == trust.WORKFLOW
        and run["repository"]["full_name"]
        == run["head_repository"]["full_name"]
        == trust.NAME
        and run["repository"]["id"] == run["head_repository"]["id"] == 1503483368
        and run["repository"]["owner"]["id"] == 2321124
        and run["status"] in ("in_progress", "completed")
        and jobs["total_count"] == len(jobs["jobs"]),
        "wrong release repository, signer, tag, workflow or run",
    )
    rows = review.reproduce.rows(jobs["jobs"], "name")
    require(set(ROLES) <= rows.keys(), "release has not been published completely")
    ids = {}
    for name in ROLES:
        job = rows[name]
        require(
            job["run_id"] == number
            and job["run_attempt"] == attempt
            and job["head_sha"] == revision
            and job["status"] == "completed"
            and job["conclusion"] == "success"
            and trust.number(job["id"])
            and job["id"] not in ids.values(),
            "missing or failed release job " + name,
        )
        ids[name] = job["id"]
    require(
        trust.number(published["id"])
        and published["tag_name"] == tag
        and published["draft"] is False
        and published["prerelease"] is True
        and published["published_at"]
        and published["html_url"]
        == f"https://github.com/{trust.NAME}/releases/tag/{tag}",
        "expected the pinned public candidate",
    )
    assets = review.reproduce.rows(published["assets"], "name")
    require(
        len(assets) == 5 and len({x["id"] for x in assets.values()}) == 5,
        "missing, repeated or unexpected public assets",
    )
    for key, item in assets.items():
        link = f"https://github.com/{trust.NAME}/releases/download/{tag}/{key}"
        require(
            item["state"] == "uploaded"
            and item["browser_download_url"] == link
            and item["digest"].startswith("sha256:")
            and checksum(item["digest"][7:])
            and trust.number(item["id"])
            and 0 < item["size"] < 2**31,
            "unsupported release asset",
        )
    return {
        "jobs": ids,
        "published": {
            **{
                k: published[k]
                for k in (
                    "id",
                    "tag_name",
                    "draft",
                    "prerelease",
                    "published_at",
                    "html_url",
                )
            },
            "assets": [
                {k: row[k] for k in ("id", "name", "size", "state", "digest")}
                for row in assets.values()
            ],
        },
    }


def artifact_set(info, number, attempt, listing):
    require(
        len(listing["artifacts"]) == listing["total_count"],
        "unbounded release metadata",
    )
    index = review.reproduce.rows(listing["artifacts"], "name")
    result = {}
    for prefix in SUPPORT:
        name = f"{prefix}-{attempt}"
        item = index[name]
        ref = item["workflow_run"]
        require(
            ref["id"] == number
            and ref["head_sha"] == info["revision"]
            and ref["repository_id"] == ref["head_repository_id"] == 1503483368
            and item["expired"] is False
            and trust.number(item["id"])
            and trust.number(item["size_in_bytes"])
            and item["digest"].startswith("sha256:")
            and checksum(item["digest"][7:]),
            "missing authenticated qualification record",
        )
        result[prefix] = {k: item[k] for k in ("name", "id", "digest", "size_in_bytes")}
    require(
        len({x["id"] for x in result.values()}) == len(SUPPORT),
        "reused workflow artifacts",
    )
    return result


def metadata(approval, number, attempt):
    info = context(approval, number, attempt)
    tag = info["ref"].removeprefix(trust.REF)
    root = f"actions/runs/{number}"
    roles = github(
        info,
        number,
        attempt,
        api(root),
        api(f"{root}/attempts/{attempt}/jobs?per_page=100"),
        api("commits/" + tag),
        api("releases/tags/" + tag),
    )
    records = artifact_set(info, number, attempt, api(root + "/artifacts?per_page=100"))
    return {**roles, "records": records}


def records(descriptors, folder):
    for key, row in descriptors.items():
        with tempfile.TemporaryDirectory(dir=folder) as temp:
            path = Path(temp) / "download.zip"
            with path.open("xb") as out:
                subprocess.run(
                    [
                        "gh",
                        "api",
                        f"repos/{trust.NAME}/actions/artifacts/{row['id']}/zip",
                    ],
                    stdout=out,
                    check=True,
                )
            require(
                path.stat().st_size == row["size_in_bytes"]
                and "sha256:" + sha(path) == row["digest"],
                "different qualification artifact",
            )
            collect.files(folder / key, path)


def refresh(folder, expected):
    """Unauthenticated public roots are useful only after independent pin comparison."""
    path = folder / "trusted_root.jsonl"
    with tempfile.TemporaryDirectory(dir=folder) as home, path.open("xb") as handle:
        subprocess.run(
            ["gh", "attestation", "trusted-root"],
            env={
                "PATH": "/usr/local/bin:/usr/bin:/bin",
                "HOME": home,
                "GH_NO_UPDATE_NOTIFIER": "1",
                "GH_PROMPT_DISABLED": "1",
                "GH_TELEMETRY": "0",
            },
            stdin=subprocess.DEVNULL,
            stdout=handle,
            check=True,
        )
    require(
        sha(path) == checksum(expected),
        "public trust material changed, require new independent review",
    )


def blob(revision, path):
    require(trust.REV.fullmatch(revision), "unapproved revision")
    return subprocess.check_output(["git", "-C", REPO, "show", revision + ":" + path])


def starter(revision):
    """Reconstruct only the installed standalone starter. Check both aliases against the source procedures."""
    paths = {
        p: "examples/hello/" + p
        for p in (
            "api.toml",
            "policy/bindings.json",
            "policy/catalogue.json",
            "policy/documentation.json",
            "policy/unit.json",
            "proofs/Lib.antt",
            "specs/Contract.antt",
            "specs/Witnesses.antt",
            "state/EmptyState.rt",
            "tests/caller.rt",
        )
    }
    paths.update({"AGENTS.md": "APPLICATION.md", "CLAUDE.md": "APPLICATION.md"})
    for suffix in (
        "SKILL.md",
        "references/application.md",
        "references/languages.md",
        "references/diagnostics.md",
    ):
        path = "skills/proven-endpoint/" + suffix
        paths[path] = path
    for name in ("create-app", "add-endpoint", "write-contract", "fix-proof", "debug"):
        path = "skills/proven-" + name + "/SKILL.md"
        for prefix in ("", ".agents/", ".claude/"):
            paths[prefix + path] = path
    sources = {src: digest(blob(revision, src)) for src in set(paths.values())}
    return {path: sources[src] for path, src in paths.items()}


def authenticated(approval, number, attempt, meta, folder):
    info = context(approval, number, attempt)
    anchor = folder / "anchor"
    checked = folder / "signature-check"
    native = folder / "review"
    trusted = approval["policy"]
    info_hash = sha(anchor / "anchor.json")
    source = read(anchor / "anchor.json", info_hash)
    accepted = trust.verify(anchor, info_hash, context=info)
    require(
        canonical(accepted) == canonical(trusted)
        and source["reviewSha256"] == checksum(approval["reviewSha256"])
        and source["reviewer"] == approval["reviewer"]
        and source["planSha256"] == checksum(approval["planSha256"])
        and sha(folder / "trusted_root.jsonl") == trusted["trustedRootSha256"]
        and all(
            sha(REPO / "release" / name)
            == digest(blob(info["revision"], "release/" + name))
            for name in PINNED_SCRIPTS
        )
        and sha(REPO / trust.WORKFLOW)
        == digest(blob(info["revision"], trust.WORKFLOW)),
        "different authenticated plan, signer, reviewer or installer",
    )
    approved = read(checked / "verified.json")
    comparison = products.reviewed(
        native, approved["comparisonSha256"], info, info_hash
    )
    matched = comparison["matched"]
    item = matched["assets"]["manifest"]
    signed = read(local(native, item["file"]), item["sha256"])
    products.same_release(accepted, signed)
    tag = info["ref"].removeprefix(trust.REF)
    label = signed["package"] + ".sigstore.json"
    stem = f"proven-{trust.policy_fields(accepted)}-r{accepted['sequence']}-{trust.PLATFORM}"
    require(
        approved["format"] == "proven.release.verified.v1"
        and approved["intent"] == "candidate"
        and approved["source"] == info
        and approved["anchorSha256"] == info_hash
        and approved["subject"] == item
        and approved["bundle"] == label
        and approved["tag"] == tag
        and signed["package"] == stem
        and item["file"] == stem + ".manifest.json"
        and signed["format"] == "proven.release.v1"
        and approved["payload"]
        == {**matched["payload"], label: checksum(approved["payload"][label])}
        and signed["source"]
        == {
            "repository": trust.NAME,
            "workflow": trust.NAME + "/" + trust.WORKFLOW,
            "ref": info["ref"],
            "revision": info["revision"],
            "run": number,
            "attempt": attempt,
        },
        "unrelated authenticated package",
    )
    review.signature(
        read(checked / "verification.json", approved["verificationSha256"]),
        item,
        accepted,
    )
    official = review.published(folder / "publication", approved)
    recorded = read(folder / "publication/published.json")
    require(
        canonical(meta["published"]) == canonical(recorded),
        "published candidate changed",
    )
    receipt = read(native / "build.json")
    pub = receipt["identity"]
    require(
        pub["run"] == number
        and pub["attempt"] == attempt
        and pub["runId"] == info["runId"]
        and pub["revision"] == info["revision"]
        and pub["ref"] == info["ref"]
        and pub == matched["inputs"]
        and receipt["mode"] == "release"
        and receipt["signed"] is False
        and receipt["status"] == "ASSEMBLED"
        and receipt["sequence"] == accepted["sequence"]
        and receipt["assets"] == matched["assets"]
        and all(receipt[name] == matched[name] for name in operator.SDK_KEYS)
        and signed["sdkLockSha256"] == matched["sdkLockSha256"]
        and signed["cliSha256"] == matched["cliSha256"]
        and signed["archive"] == matched["assets"]["archive"]
        and signed["sbom"] == matched["assets"]["sbom"]
        and signed["origin"]["compilerSha256"] == matched["compilerSha256"]
        and signed["origin"]["sourceRevision"] == pub["revision"]
        and comparison["fixtureSha256"] == operator.CONTROL,
        "package, checkout and recorded builds disagree",
    )
    package.operator_binding(receipt)
    operator.records()
    sdk = {
        "format": "proven.operator.sdk.v1",
        "signed": True,
        "artifact": meta["records"]["review"],
        "identity": pub,
        "receiptSha256": sha(native / "build.json"),
        "archiveSha256": signed["archive"]["sha256"],
        "fixtureSha256": operator.CONTROL,
        "intentSha256": operator.INTENT,
        "straceSha256": operator.STRACE,
        **{k: checksum(receipt[k]) for k in operator.SDK_KEYS},
        "release": {
            "format": "proven.operator.release.v1",
            "tag": tag,
            "authority": approval,
            "jobs": meta["jobs"],
            "records": meta["records"],
            "publication": official,
            "anchorSha256": info_hash,
            "comparisonSha256": approved["comparisonSha256"],
            "verifiedSha256": sha(checked / "verified.json"),
            "manifestSha256": item["sha256"],
            "bundleSha256": approved["payload"][label],
            "starterSha256": identity(starter(pub["revision"])),
        },
    }
    return sdk, comparison, approved


def acquire(folder, approval, number, attempt, expected=None):
    info = metadata(approval, number, attempt)
    if expected is not None:
        require(
            canonical(expected["records"]) == canonical(info["records"])
            and canonical(expected["jobs"]) == canonical(info["jobs"]),
            "release jobs or artifacts changed",
        )
    fresh(folder)
    write(folder / "identity.json", info)
    records(info["records"], folder)
    refresh(folder, approval["policy"]["trustedRootSha256"])
    require(
        canonical(metadata(approval, number, attempt)) == canonical(info),
        "release metadata changed during import",
    )
    return authenticated(approval, number, attempt, info, folder)


def create_config(number, attempt, folder, out):
    direct(out.parent, True)
    require(not out.exists() and not out.is_symlink(), "existing SDK config")
    sdk, _, _ = acquire(
        out.with_name(out.name + ".records"), authority(folder), number, attempt
    )
    write_once(out, public(sdk))
    return sdk


def signed_descriptor(config):
    sdk = config["sdk"]
    require(
        sdk["format"] == "proven.operator.sdk.v1"
        and sdk.get("signed") is True
        and sdk["release"]["format"] == "proven.operator.release.v1",
        "trial requires its authenticated signed release",
    )
    return sdk


def fetch(config, base, evidence):
    """Read-only GitHub provenance and anonymous HTTPS. No downloaded program executes here."""
    direct(base, True)
    direct(evidence, True)
    job = hosted()
    sdk = signed_descriptor(config)
    expected = sdk["release"]
    info = sdk["identity"]
    number, attempt = info["run"], info["attempt"]
    records_folder = evidence / "signed-release"
    observed, comparison, verified = acquire(
        records_folder, expected["authority"], number, attempt, expected
    )
    require(
        canonical(observed) == canonical(sdk),
        "different independently reviewed candidate",
    )
    out = fresh(base / "download")
    assets = out / "assets"
    policy = expected["authority"]["policy"]
    transfer = capture(
        evidence,
        "public-download",
        [
            CLI,
            expected["tag"],
            trust.policy_fields(policy),
            str(policy["sequence"]),
            assets,
        ],
    )
    observe.public_files(assets, comparison, verified)
    who = evidence / "source.json"
    write_once(
        who,
        canonical(
            {
                "artifact": sdk["artifact"],
                "run": number,
                "builder": expected["jobs"]["build"],
                "sdk": sdk,
                "assignment": config,
                "controller": job["controller"],
                "job": job["runId"],
                "transfer": transfer,
                "recordsSha256": identity(tree(records_folder)),
            }
        ),
    )
    print(
        "Pinned authenticated",
        expected["tag"],
        "job",
        expected["jobs"]["publish"],
        flush=True,
    )


def installed_reviews(root, revision):
    """Derive the permitted fixture inventory from the authenticated Git revision.

    Earlier SDKs had only the two Hello policies. Adding a fixture must not
    change either starter tree or introduce a trial project into the SDK.
    """
    require(trust.REV.fullmatch(revision), "unapproved revision")
    policies = ["reviews/hello.json", "reviews/hello-edited.json"]
    prefix = "tests/iteration-domain/"
    paths = subprocess.check_output(
        ["git", "-C", REPO, "ls-tree", "-r", "--name-only", revision, "--", prefix]
    ).decode("ascii").splitlines()
    fixtures = root / "share/validation"
    if not paths:
        require(not fixtures.exists() and not fixtures.is_symlink(), "unapproved SDK projects")
        return policies
    required = (
        "api.toml", "bodies/admit.rt", "policy/bindings.json", "policy/catalogue.json",
        "policy/documentation.json", "policy/unit.json", "proofs/Lib.antt",
        "specs/Contract.antt", "specs/Imports.antt", "specs/Models.antt",
        "specs/Witnesses.antt", "state/EmptyState.rt", "tests/caller.rt",
    )
    views = ("baseline", "edited", "repair")
    require(set(paths) == {prefix + v + "/" + p for v in views for p in required},
            "unexpected validation project layout")
    expected = {"iteration/" + p[len(prefix):]: digest(blob(revision, p)) for p in paths}
    require(tree(fixtures) == expected, "different installed validation projects")
    for view in views:
        name = f"iteration-{view}.json"
        policies.append("reviews/" + name)
        for folder in ("reviews", "references", "checks", "claims", "mutations"):
            path = folder + "/" + name
            require(sha(root / "share" / path) == digest(blob(revision, "toolchain/cli/inputs/" + path)),
                    "different reviewed validation policy")
    return policies


def inspect_starter(root, revision, pin):
    expected = starter(revision)
    registry = read(root / "share/projects.json")
    require(
        identity(expected) == pin
        and tree(root / "share/templates/hello")
        == tree(root / "share/examples/hello")
        == expected
        and {p.name for p in (root / "share/examples").iterdir()}
        == {"hello", "hello-edited"}
        and {p.name for p in (root / "share/templates").iterdir()} == {"hello"}
        and registry["revision"] == revision
        and registry["starter"] == "examples/hello"
        and registry["policies"] == installed_reviews(root, revision),
        "unexpected project or agent materials in signed release",
    )


def install(config, base, evidence):
    """Validate metadata anew, verify the signature and inventory then return the absolute SDK root."""
    job = hosted()
    sdk = signed_descriptor(config)
    scope = sdk["release"]
    source = read(evidence / "source.json")
    num = sdk["identity"]["run"]
    records_folder = evidence / "signed-release"
    require(
        canonical(source["assignment"]) == canonical(config)
        and canonical(source["sdk"]) == canonical(sdk)
        and source["job"] == job["runId"]
        and source["controller"] == job["controller"]
        and source["run"] == num
        and source["builder"] == scope["jobs"]["build"]
        and source["recordsSha256"] == identity(tree(records_folder))
        and source["transfer"] == review.audit.sample(evidence / "public-download")
        and source["transfer"]["exit"] == 0,
        "changed assignment, metadata or transfer",
    )
    observed, comparison, verified = authenticated(
        scope["authority"],
        num,
        sdk["identity"]["attempt"],
        read(records_folder / "identity.json"),
        records_folder,
    )
    require(canonical(observed) == canonical(sdk), "changed trial SDK policy or tag")
    assets = base / "download/assets"
    observe.public_files(assets, comparison, verified)
    args = SimpleNamespace(
        policy=records_folder / "anchor/policy.json",
        roots=records_folder / "trusted_root.jsonl",
        receipt=records_folder / "review/build.json",
        receipt_sha256=sdk["receiptSha256"],
        assets=assets,
        work=base,
        out=evidence,
    )
    root, release = package.install(args)
    before = package.inspect(root, release, evidence / "sdk.lock.json")
    require(
        all(
            before[k] == sdk[k]
            for k in ("cliSha256", "compilerSha256", "sdkLockSha256")
        )
        and before["sourceRevision"] == sdk["identity"]["revision"]
        and sha(root / "bin/proven-prepare") == sdk["operatorSha256"]
        and sha(evidence / "installed-sigstore.json") == scope["bundleSha256"]
        and sha(evidence / "installed-manifest.json") == scope["manifestSha256"],
        "wrong installed SDK or operator",
    )
    review.signature(
        read(evidence / "installed-verification.json"),
        verified["subject"],
        scope["authority"]["policy"],
    )
    inspect_starter(root, before["sourceRevision"], scope["starterSha256"])
    write_once(evidence / "before.json", canonical(before))
    return root, release, before


if __name__ == "__main__":
    os.umask(0o077)
    cli = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    sub = cli.add_subparsers(dest="action", required=True)
    create = sub.add_parser("create-config", allow_abbrev=False)
    create.add_argument("--run", type=int, required=True)
    create.add_argument("--attempt", type=int, required=True)
    create.add_argument("--trust", type=Path, required=True)
    create.add_argument("--out", type=Path, required=True)
    args = cli.parse_args()
    record = create_config(args.run, args.attempt, args.trust, args.out)
    print(
        record["identity"]["runId"],
        record["release"]["tag"],
        "SDK config",
        sha(args.out),
    )
