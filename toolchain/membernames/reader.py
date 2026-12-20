"""Exactly one historical reader control. The product checkout is always read-only."""

import shutil
from pathlib import Path

from toolchain.actions import require, sha

REPO = Path(__file__).resolve().parents[2]
SELECTOR = "toolchain/membernames/reader.txt"
READER = "runtime/src/json/reader.rt"
FIXTURE = "tests/membernames/reader-0463da4.rt.txt"
ORIGIN = "0463da418defa3c56dfe783b14590f1f40a24428"
HISTORICAL = "ed2a8d4ff7a4cf3cbb40bdcd1a0e37b51e08adfe7b470df8cfbb29d77821828d"
PRODUCT = "6ce9c18f29ef7d738803f703289211a65f198c19738df071a4471ebe6271cc8f"


def selection(repo=REPO):
    """Only immutable operator inputs can select the diagnostic's staged reader."""
    for name in (SELECTOR, READER, FIXTURE):
        source = repo / name
        require(source.is_file() and source.resolve() == source, "missing or redirected reader input")
    role = (repo / SELECTOR).read_bytes()
    require(role in (b"historical-control\n", b"production\n"), "unknown member-name reader role")
    require(sha(repo / READER) == PRODUCT and sha(repo / FIXTURE) == HISTORICAL,
            "unexpected product or historical reader")
    control = role == b"historical-control\n"
    return dict(role=role.decode().strip(), stagedPath=READER, productSha256=PRODUCT,
                sourcePath=FIXTURE if control else READER,
                controlRevision=ORIGIN if control else None,
                stagedSha256=HISTORICAL if control else PRODUCT)


def stage(module, repo=REPO):
    """The control differs from production only in a freshly copied runtime source."""
    case = selection(repo)
    target = module / READER
    require(target.is_file() and target.resolve() == target and target.stat().st_nlink == 1
            and not target.is_relative_to(repo / "runtime") and sha(target) == PRODUCT,
            "unexpected or aliased staging input")
    if case["role"] == "historical-control":
        shutil.copyfile(repo / FIXTURE, target)
    require(sha(target) == case["stagedSha256"] and sha(repo / READER) == PRODUCT,
            "reader staging drift")
    return case
