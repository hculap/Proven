"""Freeze a proposed package inventory. Does not issue permissions or write approvals."""

import argparse
import os
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import compact, direct, distinct, path, pin, read, require, save, sha, tree


def proposed(args):
    distinct(args.scope, args.sdk)
    direct(args.scope, True)
    sdk = direct(args.sdk, True)
    lock = read(sdk / "sdk.lock.json", args.sdk_lock_sha256)
    require(sha(sdk / "bin/proven") == args.cli_sha256, "wrong CLI")
    supplied = args.kind in ("new", "extension")
    require(
        {p.name for p in args.scope.iterdir()} == ({"bundle"} if supplied else set()),
        "expected a fresh external scope with only the independent bundle for a new or extended project",
    )
    files = tree(args.scope / "bundle") if supplied else {}
    require(
        (not supplied or (files and args.rules in files))
        and (args.kind == "installed" or args.rules == f"reviews/{args.id}.json"),
        "wrong profile path",
    )
    keys = {k.removeprefix("share/") for k in lock["entries"] if k.startswith("share/")}
    require(not (keys & files.keys()), "scope would replace a shared SDK file")
    if args.kind == "installed":
        registry = read(sdk / "share/projects.json", lock["entries"]["share/projects.json"]["sha256"])
        require(args.rules in registry["policies"], "not an installed profile")
        rule = read(sdk / "share" / args.rules, lock["entries"]["share/" + args.rules]["sha256"])
        require(
            rule["project"] == args.project and rule["profile"] == args.profile,
            "different installed project",
        )
    if args.kind == "development":
        require(
            args.profile == "general-v1" and set(args.mcp) <= {"check"},
            "development grants are diagnostic only",
        )
    for value in (args.id, args.project, args.profile):
        require(re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9._-]*", value), "unsafe operator identifier")
    require(
        args.timeout_seconds > 0
        and len(args.editable) == len(set(args.editable))
        and len(args.mcp) == len(set(args.mcp)),
        "missing timeout or repeated scope",
    )
    return {
        "format": "proven.scope.v1",
        "id": args.id,
        "kind": args.kind,
        "project": args.project,
        "profile": args.profile,
        "rules": args.rules,
        "files": files,
        "sdkLockSha256": args.sdk_lock_sha256,
        "cliSha256": args.cli_sha256,
        "intentSha256": args.intent_sha256,
        "timeoutSeconds": args.timeout_seconds,
        "editable": sorted(args.editable),
        "mcp": sorted(args.mcp),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for k in ("sdk", "scope"):
        parser.add_argument("--" + k, required=True, type=path)
    for k in ("sdk-lock-sha256", "cli-sha256", "intent-sha256"):
        parser.add_argument("--" + k, required=True, type=pin)
    for k in ("id", "project", "profile", "rules"):
        parser.add_argument("--" + k, required=True)
    parser.add_argument("--kind", required=True, choices=["installed", "new", "extension", "development"])
    parser.add_argument("--timeout-seconds", required=True, type=int)
    parser.add_argument("--editable", action="append", default=[])
    parser.add_argument("--mcp", action="append", choices=["check", "prove", "test", "mutate"], default=[])
    args = parser.parse_args()
    os.umask(0o077)
    policy = proposed(args)
    output = args.scope / "scope.json"
    save(output, policy)
    print(compact({"scopeSha256": sha(output), "decision": "UNREVIEWED", "path": str(output)}).decode())


if __name__ == "__main__":
    main()
