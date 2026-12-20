"""Produce unreviewed digest targets or bind supplied role decisions. No auto-approval."""

import argparse
import sys
import time
from pathlib import Path

HERE = Path(__file__).absolute().parent
sys.path.insert(0, str(HERE))
import policy
from common import checksum, read, require, sha, token, write


def draft(args):
    record = read(args.receipt, args.receipt_sha256)
    identity = record["identity"]
    require(
        identity["revision"] == args.sdk_revision and identity["run"] == args.sdk_run,
        "wrong measured assembly",
    )
    artifact = read(args.artifact)
    require(
        artifact["expired"] is False
        and artifact["workflow_run"]["id"] == identity["run"]
        and artifact["workflow_run"]["head_sha"] == identity["revision"],
        "different artifact origin",
    )
    sdk = policy.identify(args.receipt, args.receipt_sha256, artifact)
    locked = read(args.sdk_lock, sdk["sdkLockSha256"])
    require(
        locked["origin"]["sourceRevision"] == identity["revision"]
        and locked["entries"]["bin/proven-prepare"]
        == {"kind": "file", "executable": True, "sha256": sdk["operatorSha256"]},
        "different operator payload",
    )
    print("UNREVIEWED", identity["runId"])
    policy.TARGETS.mkdir(exist_ok=True)
    for profile, pin in policy.proposed(policy.targets(sdk), sdk).items():
        print(profile, pin)


def bind(args):
    root = policy.TARGETS / token(args.run_id)
    sdk = read(root / "sdk.json", args.sdk_sha256)
    require(
        policy.targets(sdk) == root and not policy.POLICY.exists(), "wrong subject or existing workflow pin"
    )
    when = time.time_ns()
    rows = {p: policy.review(root / p, p, sdk, when) for p in policy.PROFILES}
    for profile, row in rows.items():
        policy.file(root / profile / "review.json", policy.compact(row))
    write(policy.POLICY, policy.binding(root, sdk, when))
    policy.pinned()
    print("BOUND", sha(policy.POLICY))


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    modes = parser.add_subparsers(dest="mode", required=True)
    proposal = modes.add_parser("draft", allow_abbrev=False)
    for key in ("receipt", "sdk-lock", "artifact"):
        proposal.add_argument("--" + key, type=Path, required=True)
    proposal.add_argument("--receipt-sha256", type=checksum, required=True)
    proposal.add_argument("--sdk-revision", required=True)
    proposal.add_argument("--sdk-run", type=int, required=True)
    final = modes.add_parser("bind", allow_abbrev=False)
    final.add_argument("--run-id", required=True)
    final.add_argument("--sdk-sha256", type=checksum, required=True)
    args = parser.parse_args()
    (draft if args.mode == "draft" else bind)(args)


if __name__ == "__main__":
    main()
