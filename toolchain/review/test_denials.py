"""Local engineering rehearsal for the SI03 refusal path.

Run this only in a fresh, isolated operator checkout under a non-root
account. There is deliberately no primary run, authorization to execute
submitted code, checker execution or acceptance credit here. The real
Rust CLI must refuse the edited copies before it even looks up a run.
"""

from __future__ import annotations

import argparse
import os
import re
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve(strict=True).parent))
from authority import (
    HERE,
    INPUTS,
    REPO,
    digest,
    direct,
    hashes,
    parse,
    pinned,
    read,
    read_controller,
    require,
    save,
    snapshot,
    stamp,
    write,
)
from changes import REQUIRED
from qualify import WORK, capture, negative
from report import record
import refresh

# The old job failed at a later test stage. Only its archived configuration
# is read for this denial fixture. Neither its results nor its checker
# decisions or run IDs are imported. The UI displays the local image name.
TEMPLATE = "d28c9dfec62ed5f9f39ed728fcf22e6dc25215d29e28f1e613f63f3207e7b166"
INVENTORY = "3232932f732b2789eb948478d8e5e20a6e4cfb8383c40dba9c25fa499c1176cf"


def rehearsal(args):
    machine = os.uname().machine
    require(
        os.geteuid() != 0
        and machine == "aarch64"
        and [row.split(":")[0].strip() for row in Path("/proc/net/dev").read_text().splitlines()[2:]]
        == ["lo"],
        "requires an offline non-root ARM64 host sandbox",
    )
    require(re.fullmatch(r"[a-f0-9]{40}", args.revision), "expected checkout revision")
    direct(capture.BIN)
    direct(capture.STRACE)
    require(
        capture.VALIDATOR.resolve(strict=True) == Path("/usr/bin/python3").resolve(strict=True),
        "expected the isolated system validator",
    )
    original = pinned(HERE / "baselines/inventory.json", INVENTORY)
    base, selected = refresh.select(original, INVENTORY, args.supplement, args.supplement_sha256)
    sources = snapshot(REPO / "examples/inventory")
    trusted = {
        "application": sources,
        "generated": snapshot(args.generated),
        "controller": read_controller(REPO, "inventory"),
    }
    source = pinned(args.template, TEMPLATE)
    require(
        source["rules"] == "reviews/inventory.json"
        and source["reviewed"] == hashes(sources)
        and all(
            not Path(source["prepared"][k]).exists()
            for k in ("bazel", "upstream", "cache", "repositoryCache")
        ),
        "the earlier reviewed source does not match or build tools are reachable",
    )
    control = record(selected, base, trusted, trusted, args.revision, "local-unchanged")
    require(control["decision"] == "UNCHANGED", "stale baseline")
    lock = parse(read(REPO / "toolchain/cycle/acceptance.lock.json"))
    checks = {"program": lock["programSha256"], "binding.json": lock["bindingSha256"]}
    bundle = WORK / "denial-only"
    bundle.mkdir(mode=0o700)
    for name, pin in checks.items():
        raw = read(args.checker / name)
        require(digest(raw) == pin == source["bundleFiles"]["checker/" + name], "changed checker input")
        write(bundle / "checker" / name, raw)
    (bundle / "checker/program").chmod(0o500)
    for path, raw in sources.items():
        write(bundle / "examples/inventory" / path, raw)
    for path in (
        "reviews/inventory.json",
        "claims/inventory.json",
        "checks/inventory.json",
        "mutations/inventory.json",
        "clauses/inventory.txt",
    ):
        raw = trusted["controller"][INPUTS + path]
        require(source["bundleFiles"][path] == digest(raw), "changed reviewed operator input")
        write(bundle / path, raw)
    policy = "tests/contract/reference/base.openapi.json"
    write(bundle / policy, trusted["controller"][policy])
    plan = source | {
        "revision": args.revision,
        "bundle": str(bundle),
        "bundleFiles": capture.snapshot(bundle),
        "cliSha256": capture.sha(capture.BIN),
        "timeoutSeconds": 15,
        "image": "local-arm64-refusals-only",
        "mcp": [],
    }
    subject = {
        "scope": "LOCAL_REFUSAL_TEST_ONLY",
        "runId": "absent-local-subject",
        "cliSha256": plan["cliSha256"],
        "controllerSha256": stamp(plan["bundleFiles"]),
        "straceSha256": capture.sha(capture.STRACE),
        "revision": args.revision,
        "templateSha256": TEMPLATE,
        "applicationSha256": stamp(source["reviewed"]),
        "trustedBaselineSha256": INVENTORY,
        "positiveStaticReview": control["subjectSha256"],
        "primaryRun": None,
        "publication": None,
    }
    out = args.out
    out.mkdir(mode=0o700)
    if args.supplement is not None:
        subject["framework"] = refresh.evidence(
            original,
            INVENTORY,
            args.supplement,
            args.supplement_sha256,
            trusted,
            args.revision,
            subject["runId"],
            out / "framework",
        )
    save(out / "scope.json", subject)
    cases = {}
    for name in REQUIRED:
        case = negative(name, out / name, plan, trusted, base, selected, subject)
        save(out / name / "result.json", case)
        cases[name] = digest(read(out / name / "result.json"))
        print(name, case["status"], case["exit"], "children", case["childExecutions"], flush=True)
    require(
        capture.sha(capture.BIN) == plan["cliSha256"]
        and capture.snapshot(bundle) == plan["bundleFiles"]
        and snapshot(REPO / "examples/inventory") == sources,
        "local input changed",
    )
    return {
        "scope": subject,
        "cases": cases,
        "notice": "No hosted check, checker launch, primary run, proof or acceptance decision.",
    }


if __name__ == "__main__":
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for name in ("checker", "template", "generated", "out"):
        parser.add_argument("--" + name, type=lambda s: Path(os.path.abspath(s)), required=True)
    parser.add_argument("--revision", required=True)
    parser.add_argument("--supplement", type=lambda s: Path(os.path.abspath(s)))
    parser.add_argument("--supplement-sha256")
    args = parser.parse_args()
    start = time.monotonic_ns()
    report = rehearsal(args)
    report.update(argv=sys.argv, clock="CLOCK_MONOTONIC", startNs=start, finishNs=time.monotonic_ns())
    save(args.out / "summary.json", report)
