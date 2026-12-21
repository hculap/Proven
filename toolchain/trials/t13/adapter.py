"""Offline external T13 admission. A grant authorizes a snapshot, never a result."""

import argparse
import json
import os
import re
import stat
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import authority as auth
from admission import Rejection, require
from overlay import (
    HERE,
    ID,
    PRIOR,
    PROJECT,
    RULES,
    base_package,
    json_bytes,
    load,
    pins,
    project,
    reviewed,
    sha,
)
from storage import absolute, directory, disjoint, file, fresh, put, tree, write_tree


def freeze(args):
    _, _, _, raw, public = auth.read_inputs(args)
    fresh(args.out)
    write_tree(args.out / "public", public)
    policy = put(args.out, "policy.json", raw)
    return {"decision": "UNREVIEWED", "policySha256": policy, "grant": None}


def probe_scope(policy, bundle, *, base=False):
    doc = policy["subject"]
    key = "inventory-base" if base else ID
    return {
        "format": "proven.scope.v1",
        "kind": "new" if base else "extension",
        "id": key,
        "project": PROJECT,
        "profile": "base" if base else "extension",
        "rules": f"reviews/{key}.json",
        "files": pins(bundle),
        "sdkLockSha256": doc["sdkLockSha256"],
        "cliSha256": doc["cliSha256"],
        "intentSha256": policy["intentSha256"],
        "editable": [],
        "mcp": [],
        "timeoutSeconds": 1800,
    }


def sdk_inspect(args, scope, source, operator_pin, reuse):
    """The authenticated SDK validates the complete projection without starting it."""
    invocation = [
        str(args.sdk / "bin/proven-prepare"),
        "inspect",
        "--sdk",
        str(args.sdk),
        "--scope",
        str(args.out / "scope"),
        "--app",
        str(args.out / "project"),
        "--json",
    ]
    doc = load(scope)
    require(sha(file(Path(invocation[0]), 256 << 20, True)) == operator_pin, "operator pin changed")
    result = subprocess.run(
        invocation,
        cwd=args.out,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        timeout=300,
        env={"LC_ALL": "C.UTF-8"},
        check=False,
    )
    if not reuse:
        put(args.out, "inspect.json", result.stdout)
        put(args.out, "inspect.stderr", result.stderr)
        put(args.out, "inspection.json", json_bytes({"argv": invocation, "exit": result.returncode}))
    else:
        require(
            file(args.out / "inspect.json") == result.stdout
            and file(args.out / "inspect.stderr") == result.stderr
            and file(args.out / "inspection.json")
            == json_bytes({"argv": invocation, "exit": result.returncode}),
            "reinspection mismatch",
        )
    require(result.returncode == 0, "static SDK inspection failed, retain the exact operator diagnostic")
    report = load(result.stdout)
    require(
        report["exit"] == 0
        and report["decision"] == "INSPECTED"
        and report["scopeSha256"] == sha(scope)
        and report["grant"] is None,
        "unexpected SDK inspection result",
    )
    summary = report["summary"]
    require(
        summary["sourceFiles"] == source
        and not summary["changes"]
        and summary["scopeId"] == doc["id"]
        and summary["kind"] == doc["kind"]
        and summary["openapiSha256"] == doc["files"]["references/" + doc["id"] + ".json"]
        and all(
            summary[k] == doc[k]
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
        and summary["developmentOnly"] is False
        and summary["assessment"] == "SEPARATE_PROOF_AND_TESTS_REQUIRED",
        "wrong projected identity or assessment",
    )
    return sha(result.stdout)


def candidate_input(guest, public):
    """Training views may be mounted outside W or supplied in full and unchanged."""
    candidate = tree(guest)
    seen = {k: candidate.pop(k) for k in public if k in candidate}
    materials = {k: v for k, v in public.items() if k != "TASK.md"}
    require(not seen or seen == materials or seen == public, "partial or changed training views")
    return candidate, pins(seen)


def replay_input(args, base, policy_pin):
    original = args.original
    raw = file(original / "receipt.json")
    require(auth.pin(args.original_sha256) and sha(raw) == args.original_sha256, "untrusted original receipt")
    record = load(raw)
    require(
        record["format"] == "proven.t13.receipt.v1"
        and record["mode"] == "issue"
        and record["readOnlyBase"] is False
        and record["trialId"] != args.trial_id
        and record["policySha256"] == policy_pin
        and record["reviewSha256"] == args.review_sha256
        and record["startNs"] < args.start_ns,
        "replay identity or original authorization mismatch",
    )
    diff = tree(original / "diff")
    projection = file(original / "projection.json")
    require(
        sha(projection) == record["projectionSha256"] and pins(diff) == load(projection)["diff"],
        "retained projections differ",
    )
    return {**base, **diff}, record, projection


def plan(args, policy, source, merged, base):
    root = args.out / "grant"
    return json_bytes(
        {
            "schemaVersion": 1,
            "application": str(args.out / "project"),
            "private": str(root / "private"),
            "bundle": str(root / "bundle"),
            "bundleFiles": pins(merged),
            "rules": "reviews/inventory-base.json" if base else RULES,
            "reviewed": source,
            "revision": policy["sdkRevision"],
            "image": policy["image"],
            "cliSha256": policy["subject"]["cliSha256"],
            "mcp": [],
            "timeoutSeconds": 1800,
            "active": True,
            "prepared": None,
            "developmentOnly": False,
        }
    )


def checked_outputs(out, expected, installed=False, allow_output=False):
    require(tree(out, installed=installed, allow_output=allow_output) == expected, "different sealed input")
    for key in expected:
        mode = 0o500 if installed and key == "checker/program" else 0o400
        require(stat.S_IMODE((out / key).lstat().st_mode) == mode, "bad control permissions")


def issuance(args, stable, inspection, control):
    """Keep the per-execution record outside the content-addressed program inputs."""
    return json_bytes({
        "format": "proven.t13.receipt.v1",
        **stable,
        "mode": args.mode,
        "trialId": args.trial_id,
        "startNs": args.start_ns,
        "inspectionSha256": inspection,
        "originalSha256": args.original_sha256 if args.mode == "replay" else None,
        "authoritySha256": sha(control),
    })


def authorize(args):
    require(re.fullmatch(r"[a-f0-9]{32}", args.trial_id), "invalid external trial ID")
    repo, base, share, raw, public = auth.read_inputs(args)
    policy = load(raw)
    require(
        file(args.policy / "policy.json") == raw and tree(args.policy / "public") == public,
        "changed preapproved envelope",
    )
    auth.review(args.review, args.review_sha256, sha(raw), args.start_ns)
    original = None
    if args.mode == "replay":
        candidate, original, old_map = replay_input(args, base, sha(raw))
        training = original["training"]
        auth.review(args.review, args.review_sha256, sha(raw), original["startNs"])
    else:
        candidate, training = candidate_input(args.guest, public)
    unchanged = candidate == base
    if unchanged:
        require(not original, "cannot replay an unchanged base as an extension")
        app = base
        mapping = {
            "format": "proven.t13.base.v1",
            "base": pins(base),
            "candidate": pins(candidate),
            "app": pins(app),
            "diff": {},
        }
        bundle = base_package(repo, base, inspect_only=False)
        inspection_bundle = base_package(repo, base, inspect_only=True)
    else:
        app, mapping = project(repo, base, candidate)
        inspection_bundle, bundle = reviewed(repo, base, candidate, app, pins(share))
        for package in (inspection_bundle, bundle):
            previous = {k[len(PRIOR) + 1 :]: v for k, v in package.items() if k.startswith(PRIOR + "/")}
            require(pins(previous) == policy["standalonePredecessor"], "different frozen predecessor")
    require(not (bundle.keys() & share.keys()), "project overlaps SDK")
    projection = json_bytes(mapping)
    diff = {k: candidate[k] for k in mapping["diff"]}
    scope = json_bytes(probe_scope(policy, inspection_bundle, base=unchanged))
    scope_inputs = {"scope.json": scope, **{"bundle/" + k: v for k, v in inspection_bundle.items()}}
    if original:
        require(
            projection == old_map and original["scopeSha256"] == sha(scope),
            "clean replay failed to reproduce the original scope or projection",
        )
    out = args.out
    root = out / "grant"
    reuse = out.exists()
    if not reuse:
        fresh(out)
        write_tree(out / "project", app)
        if diff:
            write_tree(out / "diff", diff)
        write_tree(out / "scope", scope_inputs)
        put(out, "projection.json", projection)
    else:
        directory(out)
        require(
            stat.S_IMODE(out.stat().st_mode) == 0o700 and out.stat().st_uid == os.geteuid(),
            "invalid prior issuance directory",
        )
    checked_outputs(out / "scope", scope_inputs)
    if diff:
        checked_outputs(out / "diff", diff)
    else:
        require(not os.path.lexists(out / "diff"), "unexpected base diff")
    checked_outputs(out / "project", app, allow_output=reuse)
    require(file(out / "projection.json") == projection, "projection drift")
    inspection = sdk_inspect(args, scope, mapping["app"], policy["subject"]["operatorSha256"], reuse)
    identity = {
        "readOnlyBase": unchanged,
        "grantFiles": pins(bundle),
        "policySha256": sha(raw),
        "reviewSha256": args.review_sha256,
        "scopeSha256": sha(scope),
        "projectionSha256": sha(projection),
        "training": training,
        "issuerSha256": policy["inputs"][HERE + "adapter.py"],
    }
    if original:
        require(all(original[k] == v for k, v in identity.items()), "replay changed issued inputs")
    link = "operator/t13-issuance.json"
    require(link not in share and link not in bundle, "reserved operator file")
    merged = {**share, **bundle, link: json_bytes({"format": "proven.t13.issued.v1", **identity})}
    control = plan(args, policy, mapping["app"], merged, unchanged)
    receipt = issuance(args, identity, inspection, control)
    if not reuse:
        fresh(root)
        fresh(root / "private")
        write_tree(root / "bundle", merged, installed=True)
    checked_outputs(root / "bundle", merged, installed=True)
    checked_outputs(out / "project", app, allow_output=reuse)
    directory(root / "private")
    require(
        stat.S_IMODE((root / "private").stat().st_mode) == 0o700
        and (root / "private").stat().st_uid == os.geteuid(),
        "non-private worker state",
    )
    require(auth.read_inputs(args)[3] == raw, "preauthorization changed during issuance")
    auth.review(args.review, args.review_sha256, sha(raw), args.start_ns)
    if not original:
        require(
            candidate_input(args.guest, public) == (candidate, training), "guest changed during admission"
        )
    marker = (sha(control) + "\n").encode()
    if not reuse:
        put(root, "authority.json", control)
        put(out, "receipt.json", receipt)
        put(root, "authority.sha256", marker)
    require(
        file(root / "authority.json") == control
        and file(root / "authority.sha256") == marker
        and file(out / "receipt.json") == receipt,
        "partial or different previous grant",
    )
    require(
        {p.name for p in root.iterdir()} == {"authority.json", "authority.sha256", "private", "bundle"}
        and all(
            stat.S_IMODE(path.stat().st_mode) == 0o400
            for path in (root / "authority.json", root / "authority.sha256", out / "receipt.json")
        ),
        "changed authority files or permissions",
    )
    return {
        "decision": "ISSUED",
        "scopeSha256": sha(scope),
        "receiptSha256": sha(receipt),
        "readOnlyBase": unchanged,
        "grant": {
            "application": str(out / "project"),
            "authority": str(root / "authority.json"),
            "authoritySha256": sha(control),
            "reused": reuse,
        },
    }


def parse():
    cli = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    options = cli.add_subparsers(dest="mode", required=True)
    for mode in ("freeze", "issue", "replay"):
        sub = options.add_parser(mode, allow_abbrev=False)
        paths = ["repo", "sdk", "base", "evidence", "out"]
        if mode != "freeze":
            paths += ["policy", "review", "guest" if mode == "issue" else "original"]
            sub.add_argument("--review-sha256", required=True)
            sub.add_argument("--trial-id", required=True)
            sub.add_argument("--start-ns", type=int, required=True)
        if mode == "replay":
            sub.add_argument("--original-sha256", required=True)
        for key in paths:
            sub.add_argument("--" + key, type=absolute, required=True)
    args = cli.parse_args()
    require(
        args.repo / HERE / "adapter.py" == Path(__file__).resolve(), "launch from the pinned trusted tree"
    )
    disjoint(*(path for path in vars(args).values() if isinstance(path, Path)))
    return args


def main():
    os.umask(0o077)
    try:
        args = parse()
        result = freeze(args) if args.mode == "freeze" else authorize(args)
        result.update(exit=0, diagnostics=[])
    except (Rejection, UnicodeError) as e:
        result = {
            "exit": 3,
            "decision": "DENIED",
            "grant": None,
            "diagnostics": [{"code": "T13_ADMISSION", "message": str(e)}],
        }
    except (OSError, KeyError, TypeError, ValueError, RecursionError, subprocess.SubprocessError) as e:
        result = {
            "exit": 6,
            "decision": "ERROR",
            "grant": None,
            "diagnostics": [{"code": "T13_OPERATOR", "message": str(e)}],
        }
    print(json.dumps(result, sort_keys=True, ensure_ascii=False))
    return result["exit"]


if __name__ == "__main__":
    sys.exit(main())
