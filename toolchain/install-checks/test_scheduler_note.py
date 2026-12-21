"""Data-only controls for the AnTT scheduler line in a failed application theorem.

Pass --link PATH to replay the actual run 50874850794 endpoint failure. PATH is
the build/link directory of p-cdcfed9dec6f6465236883d8d0ba7f1b. This checks
the raw proof records only. The original CLI failure remains an observer failure.
"""

import argparse
import sys
import unittest
from pathlib import Path

HERE = Path(__file__).absolute().parent
sys.path.insert(0, str(HERE))

import proofs
from common import read, require, sha

GOAL = "initial-returns-clause-examples"
NOTE = (
    "antt: memory is short, so some of the 12 jobs wait at times: 2100 MiB are left to take. "
    "Under `ulimit -v` or `ulimit -d` each job's stack counts as 1 GiB\n"
)


def controls(body, args):
    def accepts(text, argv=args):
        return proofs.proof_hole(text, GOAL, argv)

    require(accepts(body) and accepts(NOTE + body), "standard or annotated goal refused")
    for value in ("0", str((1 << 44) - 1)):
        require(accepts(NOTE.replace("2100", value) + body), "valid MiB refused")
    for value in ("02100", "-1", "+1", "1.5", "٢١٠٠", "1_000", str(1 << 44), "9" * 50):
        require(not accepts(NOTE.replace("2100", value) + body), "accepted malformed MiB")
    for value in ("0", "012", "11", "13", "１２", "+12"):
        require(not accepts(NOTE.replace("12 jobs", value + " jobs") + body), "accepted wrong job count")
    for altered in (
        NOTE.rstrip(),
        NOTE.rstrip() + "\r\n",
        " " + NOTE,
        NOTE + "\n",
        NOTE + NOTE,
        NOTE.replace("stack counts", "stack counted"),
        NOTE.replace("MiB", "MB"),
        NOTE.replace("1 GiB", "2 GiB"),
        "antt: unrelated\n",
        "error: other\n" + NOTE,
        NOTE + "warning: unexpected\n",
    ):
        require(not accepts(altered + body), "accepted foreign or repeated preamble")
    for altered in (
        "",
        body.replace(GOAL, "other"),
        body.replace("app/proofs/Lib.antt", "app/proofs/Other.antt"),
        body.replace("error: this hole needs ", "warning: this hole needs "),
        body + "\nerror: other",
        body + "\nERROR: other",
        body + "\n" + NOTE,
    ):
        require(not accepts(altered) and not accepts(NOTE + altered), "accepted other failure")
    index = args.index("--threads")
    for altered in (
        args[:index] + args[index + 2 :],
        args[: index + 1] + ["11"] + args[index + 2 :],
        args + ["--threads"],
        args + ["--threads", "12"],
        args + ["--threads=11"],
    ):
        require(not accepts(NOTE + body, altered), "accepted ambiguous or different command")


class SchedulerNote(unittest.TestCase):
    def test_exact_note(self):
        body = "error: this hole needs A\n --> app/proofs/Lib.antt:9:41\n9 | " + GOAL + " known = ?"
        controls(body, ["rattle", "theorem", "--threads", "12"])


def captured(link):
    log = link / "program/launch.log"
    pin = "025fe701c537e7c297703c52e7bee3321afb05f5f1aea1490111c5ed50339df9"
    require(sha(log) == pin, "different recorded failure")
    for record, digest in {
        "program/events.jsonl": "bc6e0f9bb9608949f7bd9aa2d976f992a0f8325807b19f893e25150d5a79f46d",
        "program/spawns.json": "9ef8a3f06e8a1cbffe548563946c4344b1e0d6b559fc93bced82292b69a7d565",
        "program.json": "12d07c926f8603070533cd3331cf0ac107fe9604a767fc20d27760b468d81661",
        "inputs.json": "3fc2c71e0dc3796a3c02bac24f8112ea873542b8eca19ee1a5597156b6fd0c3c",
    }.items():
        require(sha(link / record) == digest, f"different recorded {record}")
    req = read(link.parent / "request.json")
    report = proofs.join(
        link, "hello", Path(req["root"]), Path(req["link"]), read(link / "inputs.json"), GOAL
    )
    launch = report["invocation"]
    primary = proofs.BIN + "app/hello.theorem"
    require(
        launch["id"] == "46647438-ac5d-4165-bf6a-e0c92786253f"
        and launch["elfSha256"] is None
        and set(launch["failed"]) == {primary, proofs.BIN + "app/hello.tests.theorem"},
        "expected the two recorded failing theorems",
    )
    message = launch["failed"][primary]["detail"]["message"]
    raw = log.read_bytes().decode("utf-8")
    _, marker, tail = raw.partition(message + "\n")
    block, stop, _ = tail.partition("\n\nfound 1 error\n")
    require(marker and stop and block.startswith(NOTE), "different failure context")
    args = proofs.graph(read(link / "program.json"), "hello")[primary]["args"]
    controls(block.removeprefix(NOTE), args)
    require(sha(log) == pin, "changed launch log")
    print("Validated the captured failed theorem pair and rejected altered diagnostic contexts.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument("--link", type=Path)
    options, rest = parser.parse_known_args()
    tests = unittest.main(argv=[sys.argv[0], *rest], exit=False)
    if not tests.result.wasSuccessful():
        sys.exit(1)
    if options.link:
        captured(options.link.resolve(strict=True))
