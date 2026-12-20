"""Make an inert SI03 comparison. No submitted executable is ever launched."""

from __future__ import annotations

import argparse
import os
import sys
import time
import traceback
from pathlib import Path

HERE = Path(__file__).resolve(strict=True).parent
sys.path.insert(0, str(HERE))
from authority import (
    compact,
    direct,
    disjoint,
    pinned,
    read_controller,
    require,
    save,
    slug,
    snapshot,
    verify_pin,
    write,
)
from report import publish, record
import refresh


def compare(args):
    original = pinned(args.baseline, args.sha256)
    project = slug(original["project"])
    verify_pin(original, project)
    baseline, selected = refresh.select(original, args.sha256, args.supplement, args.supplement_sha256)
    trusted = {
        "application": snapshot(args.trusted_root / "examples" / project, project=True),
        "generated": snapshot(args.trusted_generated),
        "controller": read_controller(args.trusted_root, project),
    }
    candidate = {
        "application": snapshot(args.candidate, project=True),
        "generated": snapshot(args.generated),
        "controller": read_controller(args.controller, project),
    }
    reviews = None
    if args.reviews or args.reviews_sha256:
        require(args.reviews and args.reviews_sha256, "reviews require a separate operator digest")
        reviews = {
            "path": args.reviews,
            "sha256": args.reviews_sha256,
            "trialStartNs": args.trial_start_ns,
            "roots": [args.candidate, args.controller, args.generated],
        }
    framework = None
    if args.supplement is not None:
        framework = refresh.evidence(
            original,
            args.sha256,
            args.supplement,
            args.supplement_sha256,
            trusted,
            baseline["revision"],
            slug(args.run_id),
            args.out / "framework",
        )
    doc = record(selected, baseline, trusted, candidate, args.revision, slug(args.run_id), reviews=reviews)
    require(
        candidate["application"] == snapshot(args.candidate, project=True)
        and candidate["generated"] == snapshot(args.generated)
        and candidate["controller"] == read_controller(args.controller, project)
        and original == pinned(args.baseline, args.sha256)
        and (baseline, selected)
        == refresh.select(original, args.sha256, args.supplement, args.supplement_sha256),
        "the reviewed inputs changed during measurement",
    )
    files = publish(args.out, doc)
    return {
        "runId": args.run_id,
        "project": project,
        "revision": args.revision,
        "baselineSha256": args.sha256,
        "framework": framework,
        "subjectSha256": doc["subjectSha256"],
        "decision": doc["decision"],
        "files": files,
        "exit": 0 if doc["decision"] in {"UNCHANGED", "REVIEWED_CHANGE"} else 3,
    }


def location(arg):
    return Path(os.path.abspath(arg))


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for name in (
        "trusted-root",
        "trusted-generated",
        "candidate",
        "controller",
        "generated",
        "baseline",
        "out",
    ):
        parser.add_argument("--" + name, type=location, required=True)
    for name in ("revision", "run-id", "sha256"):
        parser.add_argument("--" + name, required=True)
    parser.add_argument("--reviews", type=location)
    parser.add_argument("--reviews-sha256")
    parser.add_argument("--supplement", type=location)
    parser.add_argument("--supplement-sha256")
    parser.add_argument("--trial-start-ns", type=int)
    args = parser.parse_args()
    os.umask(0o077)
    for target in (args.candidate, args.generated):
        disjoint(target, args.trusted_root)
        disjoint(target, args.trusted_generated)
    disjoint(args.out, args.candidate)
    disjoint(args.out, args.generated)
    disjoint(args.baseline, args.candidate)
    disjoint(args.baseline, args.generated)
    if args.supplement is not None:
        for root in (args.candidate, args.generated, args.controller):
            disjoint(root, args.supplement)
            disjoint(root, args.baseline)
            disjoint(root, args.trusted_root)
            disjoint(root, args.trusted_generated)
    direct(args.out.parent, True)
    args.out.mkdir(mode=0o700)
    start = time.monotonic_ns()
    try:
        summary = compare(args)
    except (ValueError, TypeError, KeyError, AttributeError, IndexError, OSError, RecursionError) as error:
        write(args.out / "failure.log", traceback.format_exc().encode())
        summary = {"decision": "UNRESOLVED", "exit": 3, "runId": args.run_id, "reason": str(error)}
    summary.update(argv=sys.argv, clock="CLOCK_MONOTONIC", startNs=start, finishNs=time.monotonic_ns())
    save(args.out / "summary.json", summary)
    print(compact(summary).decode())
    return summary["exit"]


if __name__ == "__main__":
    sys.exit(main())
