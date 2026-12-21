"""Operator-only, fail-closed admission controls. No SDK, development command or app grant."""

import os
import shutil
import sys
import tempfile
import traceback
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
sys.path[:0] = [str(REPO / "tests/iteration-rejection"), str(REPO)]

from claims import LIMITS, MAIN, cases
from observe import (
    authority,
    complete,
    identity,
    isolated_change,
    negative,
    positive,
    refused,
)
from records import GUEST, WORK

from toolchain.actions import require
from toolchain.cli.prepare import direct, read, sha, snapshot, verified_cache
from toolchain.history.probe import checked_test
from toolchain.invoke import write
from toolchain.sensitivity.cases import prepare
from toolchain.sensitivity.probe import COMPARISON, LOCK, linked

EVIDENCE = WORK / "evidence"
REFERENCE = EVIDENCE / "domain/reference"
COLD = WORK / "sensitivity-cache"


def guest(view):
    require(
        REPO == GUEST
        and Path.cwd() == WORK
        and os.geteuid() != 0
        and os.uname().sysname == "Linux"
        and os.uname().machine == "x86_64"
        and os.statvfs(REPO).f_flag & os.ST_RDONLY
        and os.environ.get("HOME") == str(WORK / "home")
        and os.environ.get("CARGO_NET_OFFLINE") == "true",
        "requires the isolated operator guest",
    )
    direct(EVIDENCE, True)
    direct(WORK / "engine-tests")
    return identity(EVIDENCE, view)


def guard(view):
    guest(view)
    require(
        not any(
            p.exists() or p.is_symlink()
            for p in (EVIDENCE / "domain", EVIDENCE / "rejection", WORK / "admission/module", COLD)
        ),
        "requires a fresh workspace",
    )
    # The outer workflow makes this cold copy *before* warming the library.
    original = WORK / "admission/upstream-cache"
    cache = verified_cache(REPO / "out/stdlib/library.tar.zst", read(LOCK)["cacheSha256"], original)
    shutil.copytree(original, COLD)
    require(snapshot(COLD) == cache, "different cold input copy")


def trial(subject, case, cache, folder):
    view = subject["view"]
    _, data = authority(view)
    require(
        snapshot(REFERENCE) == data["generated"] and snapshot(COLD) == cache,
        "changed authority or cold input",
    )
    candidate, sites = prepare(REFERENCE, folder, case)
    require(sites == {MAIN: case.line}, "different control site")
    write(folder / "candidate.json", snapshot(candidate))
    write(folder / "expectation.json", case.expectation(subject["limit"]))
    isolated_change(folder, REFERENCE, data, case)
    request = folder / "before.json"
    write(
        request,
        {
            "trusted": str(REPO / "tests/iteration-domain" / view),
            "reference": str(REFERENCE),
            "candidate": str(candidate),
            "files": str(EVIDENCE / "domain/files.json"),
            "output": str(folder / "before.report.json"),
        },
    )
    checked_test(WORK, folder, "before", COMPARISON, {"PROVEN_COMPARISON_REQUEST": str(request)})
    refused(EVIDENCE, view, case)
    # This operator-only test calls Request::Program and requires an
    # authenticated rejection. It does not run an edited binary or tests.
    with tempfile.TemporaryDirectory(prefix=f"rejection-{case.name}-", dir=WORK) as area:
        linked(WORK, folder, Path(area), "admission", candidate, False, cache)
        result = negative(EVIDENCE, subject, case)
    write(folder / "result.json", result)
    print(case.name, result["invocation"], result["goal"], flush=True)


def collect(view):
    subject = guest(view)
    control = positive(EVIDENCE, subject)
    require(sha(EVIDENCE / "domain/summary.json") == control["summary"], "unsealed positive")
    cache = verified_cache(REPO / "out/stdlib/library.tar.zst", read(LOCK)["cacheSha256"], COLD)
    require(cache == read(EVIDENCE / "domain/cache.json"), "different positive and negative cold inputs")
    root = EVIDENCE / "rejection"
    root.mkdir()
    failed = []
    for case in cases(view):
        folder = root / case.name
        folder.mkdir()
        try:
            trial(subject, case, cache, folder)
        except Exception:  # noqa: BLE001 - retain every independent failure and fail the run
            failed.append(case.name)
            (folder / "failure.log").write_text(traceback.format_exc())
            traceback.print_exc()
    if failed:
        write(root / "open.json", {**subject, "status": "OPEN", "releaseCredit": False, "failed": failed})
        raise ValueError(f"incomplete controls {failed}")
    result = complete(EVIDENCE, subject)
    require(
        guest(view) == subject and snapshot(COLD) == cache and result["positive"] == control,
        "changed inputs across controls",
    )
    write(root / "summary.json", result)
    print(result, flush=True)


if __name__ == "__main__":
    require(
        len(sys.argv) == 3 and sys.argv[1] in ("guard", "collect") and sys.argv[2] in LIMITS,
        "unknown phase or domain view",
    )
    {"guard": guard, "collect": collect}[sys.argv[1]](sys.argv[2])
