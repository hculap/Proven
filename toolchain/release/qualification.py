"""Issue an operator-only candidate replay ticket. Neither subcommand pushes or approves anything."""

from __future__ import annotations

import argparse
import os
import re
import sys
from pathlib import Path

REPO = Path(__file__).absolute().parents[2]
sys.path[:0] = [str(REPO), str(REPO / "toolchain/install-checks")]
from common import checksum, digest, direct, parse, read, require, sha, tree

from toolchain.ci.admission import git, inventory, object_id
from toolchain.ci.ticket import overlay
from toolchain.trials import release_import as release
from toolchain.trials.channel import canonical, identity, public, write_once

POLICY = "policy/qualification.json"
REF = "refs/heads/ci/proven-qualification"
FLOW = ".github/workflows/sdk-qualification.yml"
FORMAT = "proven.release.replay.v1"
SCRIPT = "toolchain/release/qualification.py"
PURPOSE = {
    "installed": "first",
    "standalone": "first",
    "second": "second",
    "replay": "second",
}


def completed(records, sdk):
    """Retain the complete API records. Compare stable identities even when pull metadata changes."""
    source = sdk["identity"]
    expected = sdk["release"]
    num, attempt = source["run"], source["attempt"]
    run, jobs, artifacts = (records[k] for k in ("run", "jobs", "artifacts"))
    info = release.context(expected["authority"], num, attempt)
    require(
        run["id"] == num
        and run["run_attempt"] == attempt
        and run["status"] == "completed"
        and run["conclusion"] in ("success", "failure")
        and run["event"] == "push"
        and run["actor"]["login"] == run["triggering_actor"]["login"] == "hculap"
        and run["path"] == release.trust.WORKFLOW
        and run["repository"]["id"] == run["head_repository"]["id"] == 1503483368
        and run["repository"]["full_name"] == run["head_repository"]["full_name"] == release.trust.NAME
        and run["repository"]["owner"]["id"] == 2321124
        and run["head_sha"] == source["revision"] == info["revision"]
        and run["head_branch"] == expected["tag"]
        and source["ref"] == info["ref"] == release.trust.REF + expected["tag"]
        and source["runId"] == info["runId"]
        and jobs["total_count"] == len(jobs["jobs"]),
        "incomplete or unrelated candidate run",
    )
    index = release.review.reproduce.rows(jobs["jobs"], "name")
    require(
        index.keys() == set(release.ROLES) | set(PURPOSE) | {"timing", "update"}
        and all(
            row["status"] == "completed"
            and row["run_id"] == num
            and row["run_attempt"] == attempt
            and row["head_sha"] == info["revision"]
            and release.trust.number(row["id"])
            for row in index.values()
        )
        and len({row["id"] for row in index.values()}) == len(index)
        and all(index[k]["conclusion"] == "success" for k in release.ROLES)
        and expected["jobs"] == {k: index[k]["id"] for k in release.ROLES}
        and release.artifact_set(info, num, attempt, artifacts) == expected["records"],
        "incomplete job census, changed signature or publication",
    )
    names = {name for name, _ in release.review.families(index["update"]["conclusion"] != "skipped")}
    all_items = release.review.reproduce.rows(artifacts["artifacts"], "name")
    selected = {}
    for name in sorted(names):
        role = ("compiler-" if name in release.products.LANES else "observation-") + name
        item = all_items[f"{role}-{attempt}"]
        ref = item["workflow_run"]
        require(
            ref["id"] == num
            and ref["head_sha"] == info["revision"]
            and ref["head_repository_id"] == ref["repository_id"] == 1503483368
            and item["expired"] is False
            and release.trust.number(item["id"])
            and release.trust.number(item["size_in_bytes"])
            and item["digest"].startswith("sha256:")
            and checksum(item["digest"][7:]),
            "foreign, expired or unpinned observation",
        )
        selected[role] = {k: item[k] for k in ("name", "id", "size_in_bytes", "digest")}
    all_needed = {**expected["records"], **selected}
    require(
        len({x["id"] for x in all_needed.values()}) == len(all_needed),
        "repeated release archive",
    )
    return all_needed


def live(sdk):
    src = sdk["identity"]
    root = f"actions/runs/{src['run']}"
    attempt = f"{root}/attempts/{src['attempt']}"
    records = {
        "run": release.api(attempt),
        "jobs": release.api(attempt + "/jobs?per_page=100"),
        "artifacts": release.api(root + "/artifacts?per_page=100"),
    }
    completed(records, sdk)
    fresh = release.metadata(sdk["release"]["authority"], src["run"], src["attempt"])
    expected = sdk["release"]
    require(
        fresh["jobs"] == expected["jobs"]
        and fresh["records"] == expected["records"]
        and fresh["published"]["id"] == expected["publication"]["id"]
        and fresh["published"]["published_at"] == expected["publication"]["publishedAt"]
        and fresh["published"]["html_url"] == expected["publication"]["url"],
        "published source changed",
    )
    return records, fresh["published"]


def prepare(args):
    sdk = release.signed_descriptor({"sdk": read(args.sdk, args.sdk_sha256)})
    require(sha(args.sdk) == identity(sdk), "noncanonical signed SDK input")
    approval = release.authority(args.trust)
    records, published = live(sdk)
    src = sdk["identity"]
    pinned = args.sdk.with_name(args.sdk.name + ".records")
    meta = read(pinned / "identity.json")
    require(
        published == meta["published"]
        and meta["records"] == sdk["release"]["records"]
        and meta["jobs"] == sdk["release"]["jobs"],
        "different authenticated publication",
    )
    result, _, _ = release.authenticated(approval, src["run"], src["attempt"], meta, pinned)
    require(
        canonical(result) == canonical(sdk),
        "different independently reviewed candidate",
    )
    ticket = {
        "format": FORMAT,
        "source": object_id(args.source),
        "sdk": sdk,
        "github": records,
        "published": published,
        "plan": direct(args.trust / "plan.json").read_bytes().decode(),
        "reviewSource": direct(args.trust / "review-source.txt").read_bytes().decode(),
        "phase": "inventory",
    }
    if args.timing_control is not None or args.timing_run is not None:
        import recovery

        require(args.timing_control and args.timing_run, "require timing control and run together")
        ticket["format"] = recovery.FORMAT
        ticket["timing"] = {
            "control": object_id(args.timing_control),
            "github": recovery.live(args.timing_run),
        }
        recovery.authorize(ticket)
    return ticket


def checked_reviews(files, pin):
    """Include just the assessed text files, never a caller's arbitrary workspace."""

    pins = {k: digest(v.encode()) for k, v in files.items()}

    def bound(path, expected):
        require(pins[path] == checksum(expected), "changed review " + path)
        return files[path].encode()

    needed = {"review.json", "review.txt"}
    approval = parse(bound("review.json", pin))
    require(
        approval["format"] == "proven.release.review.v1"
        and approval["decision"] == "APPROVE"
        and approval["reviewer"].strip()
        and checksum(approval["inventorySha256"])
        and bound("review.txt", approval["evidenceSha256"]).strip()
        and approval["purpose"].keys() <= PURPOSE.keys(),
        "missing evidence review",
    )
    if approval.get("applicationDifference"):
        needed.update({"applicationDifference.json", "application-evidence.txt"})
        detail = parse(bound("applicationDifference.json", approval["applicationDifference"]))
        require(
            detail["evidence"]["file"] == "application-evidence.txt",
            "expected application-evidence.txt",
        )
        bound("application-evidence.txt", detail["evidence"]["sha256"])
    for name, value in approval["purpose"].items():
        folder = PURPOSE[name] + "/reviews/"
        key = folder + name + ".json"
        needed.add(key)
        review = parse(bound(key, value))
        require(
            checksum(review["observationId"]) and review["reviewer"].strip() and review["decisions"],
            "empty or unbound launch decisions",
        )
        for decision in review["decisions"].values():
            filename = decision["file"]
            require(
                re.fullmatch(r"[a-z0-9][a-z0-9_-]*\.(?:txt|md|json)", filename)
                and filename.removesuffix(".json") not in PURPOSE
                and decision["role"]
                in (
                    "host-utility",
                    "native-tool",
                    "test-oracle",
                    "bootstrap-utility",
                    "delegated-cli",
                )
                and decision["reason"].strip(),
                "unexpected purpose record",
            )
            needed.add(folder + filename)
            bound(folder + filename, decision["sha256"])
    require(files.keys() == needed, "only referenced replay review files may be submitted")
    return approval


def decide(args):
    record = read(args.inspection, args.inspection_sha256)
    control = object_id(record["control"])
    base = record["assignment"]
    require(
        base["phase"] == "inventory" and verified(control) == base and record["sha256"] == identity(base),
        "unrelated inventory ticket",
    )
    files = {name: (args.reviews / name).read_bytes().decode() for name in tree(args.reviews)}
    checked_reviews(files, args.review_sha256)
    return {
        **base,
        "phase": "qualification",
        "inspection": control,
        "reviews": files,
        "reviewSha256": args.review_sha256,
    }


def spec(ticket):
    keys = {
        "format",
        "source",
        "sdk",
        "github",
        "published",
        "plan",
        "reviewSource",
        "phase",
    }
    if ticket["phase"] == "qualification":
        keys.update({"inspection", "reviews", "reviewSha256"})
        object_id(ticket["inspection"])
        checked_reviews(ticket["reviews"], ticket["reviewSha256"])
    if "timing" in ticket:
        import recovery

        keys.add("timing")
    require(
        ticket.keys() == keys
        and ticket["format"] == (recovery.FORMAT if "timing" in ticket else FORMAT)
        and ticket["phase"] in ("inventory", "qualification"),
        "unsupported replay ticket",
    )
    sdk = release.signed_descriptor(ticket)
    authority = sdk["release"]["authority"]
    plan = ticket["plan"].encode()
    review = ticket["reviewSource"].encode()
    parsed = parse(plan)
    tasks = release.review.reproduce.rows(ticket["github"]["jobs"]["jobs"], "name")
    require(
        digest(plan) == checksum(authority["planSha256"])
        and digest(review) == checksum(authority["reviewSha256"])
        and parsed["reviewSha256"] == digest(review)
        and parsed["revision"] == sdk["identity"]["revision"]
        and (parsed["previousPolicy"] is None) == (tasks["update"]["conclusion"] == "skipped")
        and ticket["published"]["id"] == sdk["release"]["publication"]["id"],
        "submission requires the reviewed plan, source and public record",
    )
    receipts = completed(ticket["github"], sdk)
    if "timing" in ticket:
        receipts[recovery.KEY] = recovery.authorize(ticket)
    return receipts


def verified(control):
    object_id(control)
    raw = git("show", control + ":" + POLICY)
    ticket = parse(raw)
    require(public(ticket) == raw, "noncanonical or private replay input")
    spec(ticket)
    source = object_id(ticket["source"])
    require(
        source in git("show", "-s", "--format=%P", control).decode().split()
        and inventory(control)[POLICY][0] == "100644"
        and git("diff", "--name-status", source, control) == ("A\t" + POLICY + "\n").encode(),
        "submission changed controller source",
    )
    if ticket["phase"] == "qualification":
        first = object_id(ticket["inspection"])
        old = parse(git("show", first + ":" + POLICY))
        require(
            old["phase"] == "inventory"
            and old == verified(first)
            and {**old, "phase": "qualification"}
            == {k: v for k, v in ticket.items() if k not in ("inspection", "reviews", "reviewSha256")},
            "different inventory and qualification inputs",
        )
    return ticket


def submit(ticket, previous, out):
    direct(out.parent, True)
    source = object_id(ticket["source"])
    extra = ()
    if "timing" in ticket:
        extra = (
            "toolchain/release/review.py",
            "toolchain/release/recovery.py",
            "toolchain/release/collect.py",
            "toolchain/release/supplement.py",
            ".github/workflows/sdk-timing.yml",
        )
    require(
        not out.exists()
        and not out.is_symlink()
        and POLICY not in inventory(source)
        and all(
            git("show", source + ":" + name) == direct(REPO / name).read_bytes()
            for name in (
                FLOW,
                SCRIPT,
                "toolchain/release/hosted.py",
                "toolchain/trials/release_import.py",
                *extra,
            )
        ),
        "review and submit from the exact controller revision",
    )
    spec(ticket)
    raw = public(ticket)
    parent = object_id(previous) if previous else source
    control = overlay(source, POLICY, raw, "ci: replay signed release " + ticket["phase"], parent)
    require(verified(control) == ticket, "changed control record")
    result = {"control": control, "assignment": ticket, "sha256": digest(raw)}
    write_once(out, canonical(result))
    print(control, "ticket record", sha(out), "sealed payload", digest(raw))
    return result


def main():
    os.umask(0o077)
    cli = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    sub = cli.add_subparsers(dest="action", required=True)
    for action in ("prepare", "decide"):
        child = sub.add_parser(action, allow_abbrev=False)
        child.add_argument("--out", required=True, type=Path)
        child.add_argument("--previous", required=action == "decide")
        if action == "prepare":
            child.add_argument("--source", required=True)
            child.add_argument("--sdk", required=True, type=Path)
            child.add_argument("--sdk-sha256", required=True, type=checksum)
            child.add_argument("--trust", required=True, type=Path)
            child.add_argument("--timing-control")
            child.add_argument("--timing-run", type=int)
        else:
            child.add_argument("--inspection", required=True, type=Path)
            child.add_argument("--inspection-sha256", required=True, type=checksum)
            child.add_argument("--reviews", required=True, type=Path)
            child.add_argument("--review-sha256", required=True, type=checksum)
    args = cli.parse_args()
    submit(
        prepare(args) if args.action == "prepare" else decide(args),
        args.previous,
        args.out,
    )


if __name__ == "__main__":
    main()
