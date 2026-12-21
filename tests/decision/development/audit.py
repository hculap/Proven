"""Read-only replay of one authenticated, unpacked supplemental developer cell."""

import re
import sys
from pathlib import Path

HERE = Path(__file__).absolute().parent
TESTS = HERE.parents[1]
SDK_TESTS = TESTS / "sdk"
sys.path[:0] = [
    str(p) for p in (HERE, HERE.parent, SDK_TESTS, SDK_TESTS / "developer", TESTS)
]

from authorizations import Review, published
from cases import Exercise
from control import CPU, SUITES, Control, Signed
from decision.audit import decode, successful_frame
from probes import require, sha
from subjects import DOCUMENTS, direct, encode, files, identity, local, read


def modules():
    paths = [
        *(HERE / (name + ".py") for name in ("control", "records", "run", "cases")),
        HERE.parent / "loss.py",
        SDK_TESTS / "probes.py",
        SDK_TESTS / "developer/subjects.py",
        SDK_TESTS / "developer/capture.py",
    ]
    return {p.name: sha(p) for p in paths}


def inspect(subjects, docs):
    """Also check the full wire preimage and original proof/publish action chain."""
    policy = {
        view: Review(subjects, docs, view, False) for view in ("starter", "restored")
    }
    for view, item in policy.items():
        require(item.before == subjects.inputs(view), "different independent input map")

    def verify(path, run, view, scope, session, inv, lost):
        auth = inv["authority"]
        review = policy[view]
        review.world(auth["baseline"])
        require(auth["rights"] == review.rights(session["stage"]), "unexpected grant")
        ids = decode(direct(path, "identities.json").read_bytes())
        raw, response = successful_frame(inv, ids, session["challenge"])
        require(
            direct(path, "stdin").read_bytes() == raw
            and direct(path, "lost-stdout" if lost else "stdout").read_bytes()
            == response,
            "request or response differs from the independent encoding",
        )
        if session["stage"] == "prove":
            published(run, review, scope, inv)

    return verify


def audit(lock, controls, state, result, suite, pin):
    for root in (lock, controls, state, result):
        require(root.resolve(strict=True) == root.absolute(), "indirect evidence path")
    require(suite in SUITES, "unknown suite")
    docs = local(result, "documents")
    subjects = Signed(controls, pin, lock, docs)
    require(
        set(files(docs)) == {*DOCUMENTS, "reviews/hello.json"},
        "unexpected authority files",
    )
    obs = read(direct(result, "observation.json"))
    facts = obs["host"]
    require(
        obs["format"] == "proven.decision.development.capture.v1"
        and obs["status"] == "OBSERVED"
        and obs["suite"] == suite
        and obs["planSha256"] == pin
        and obs["session"] == subjects.plan["session"]
        and obs["release"] == subjects.release
        and obs["grants"] == subjects.grants
        and obs["cacheSha256"] == subjects.plan["cacheSha256"]
        and obs["upstreamCacheFilesSha256"] == identity(subjects.plan["cacheContents"])
        and obs["compilerSha256"] == subjects.compiler
        and obs["operatorFiles"] == modules()
        and obs["initial"] == {"guest": {}, "private": {}}
        and facts["machine"][0] == "Linux"
        and facts["machine"][-1] == "x86_64"
        and CPU <= set(facts["flags"].split())
        and facts["interfaces"] == [[1, "lo"]]
        and facts["clock"] == "CLOCK_MONOTONIC"
        and facts["tracerPid"] == 0
        and re.fullmatch(r"net:\[\d+\]", facts["networkNamespace"])
        and 0 < obs["startedUtcNs"] < obs["finishedUtcNs"],
        "different session, release, module, host or isolation",
    )
    tape = Control(result, subjects)
    measured = Exercise(
        tape, local(state, "guest/my-api"), inspect(subjects, docs)
    ).run(suite)
    require(
        encode(read(direct(result, "measured.json"), obs["measuredSha256"]))
        == encode(measured)
        and measured["eventsSha256"] == obs["eventsSha256"],
        "different replay",
    )
    names = {
        "documents",
        "observation.json",
        "measured.json",
        "events.jsonl",
        "journal",
        *({"history"} if measured["versions"] else set()),
        *(row["file"].split("/")[0] for row in measured["frames"]),
    }
    require({p.name for p in result.iterdir()} == names, "unexpected result files")
    requests = measured["requests"]
    return {
        "format": "proven.decision.development.replay.v1",
        "status": "OBSERVED",
        "releaseCredit": False,
        "suite": suite,
        "planSha256": pin,
        "release": subjects.release,
        "cases": len(measured["cases"]),
        "mountRefusals": sum(
            row["fault"] in ("missing", "swapped") for row in measured["cases"]
        ),
        "stages": {
            s: sum(r["stage"] == s for r in requests)
            for s in ("authorize", "display", "prove")
        },
        "consumed": sum(r["status"] == "consumed" for r in requests),
        "lost": [r["name"] for r in requests if r["status"] == "refused"],
        "opaqueCallers": [r["name"] for r in requests if r["actor"] is None],
        "observationSha256": sha(result / "observation.json"),
        "measuredSha256": obs["measuredSha256"],
        "eventsSha256": obs["eventsSha256"],
        "journalSha256": measured["journalSha256"],
    }


if __name__ == "__main__":
    if len(sys.argv) != 7:
        sys.exit("audit.py SDK_LOCK CONTROLSDIR STATE RESULT SUITE PLAN_SHA256")
    try:
        summary = audit(*map(Path, sys.argv[1:5]), *sys.argv[5:])
    except (
        OSError,
        ValueError,
        TypeError,
        IndexError,
        KeyError,
        RuntimeError,
        AttributeError,
        AssertionError,
    ) as error:
        print(f"Rejected developer capture. {error}", file=sys.stderr)
        sys.exit(6)
    print(encode(summary).decode())
