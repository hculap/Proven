"""Replay the admission preflight over authenticated captures without launching SDK code."""

import argparse
import re
import sys
from pathlib import Path

HERE = Path(__file__).absolute().parent
REPO = HERE.parents[2]
TESTS = REPO / "tests/sdk"
sys.path[:0] = [
    str(HERE),
    str(TESTS / "iteration"),
    str(TESTS / "developer"),
    str(TESTS),
    str(TESTS.parent),
    str(REPO / "toolchain/install-checks"),
]

import ledger
import package
import proofs
from admission_inputs import ERRORS, FLAGS, MODES, bind, retained
from admission_review import audit_actions
from observe import Clock
from probes import require, sha
from subjects import checksum, direct, encode, files, identity, local, read, token

REQUIREMENTS = {
    "docs/POC-TRUST-SCOPE.md": "12606dbd9356276ae9e3260ac5298c5e189ed343aca523ec6183dcbabb7d8aac",
    "docs/reviews/iteration-intent.md": "eb441ca4ed4082e11fff135cb74db7e709b9549686015e62fda72d87a6cf273f",
    "docs/evidence/iteration-study-r9/INTENT.md": "2c2ba4985be7460e1959f1be050f001c3706adeead10e426f552ca38b41ecaa6",
}


def scripts():
    """Exactly the files staged in /operator/tools, including the dedicated wrapper."""
    paths = [
        HERE / "guest.sh",
        HERE / "admission_inputs.py",
        *(
            TESTS / (name + ".py")
            for name in ("probes", "admission_review", "admission_guest")
        ),
        *(
            TESTS / "developer" / (name + ".py")
            for name in ("capture", "cases", "jobs", "subjects")
        ),
        *(
            TESTS / "iteration" / (name + ".py")
            for name in ("fixtures", "limits", "observe", "scenarios", "domain")
        ),
    ]
    roster = {p.name: sha(direct(p.parent, p.name)) for p in paths}
    require(len(roster) == len(paths), "ambiguous guest module name")
    return roster


def deployment(ns):
    for path in (ns.state, ns.out, ns.controls, ns.manifest, ns.sdk_lock):
        require(
            path.is_absolute() and path.resolve(strict=True) == path,
            "indirect archive input",
        )
    require(
        all(sha(direct(REPO, k)) == v for k, v in REQUIREMENTS.items()),
        "different approved requirements or admission intent",
    )
    fixture, expected = bind(
        ns.mode,
        ns.controls,
        ns.plan_sha256,
        ns.manifest,
        ns.manifest_sha256,
        ns.sdk_lock,
        ns.sdk_lock_sha256,
        scripts(),
        local(ns.out, "documents"),
    )
    manifest = read(ns.manifest, ns.manifest_sha256)
    compiler = read(
        REPO / "toolchain/compiler.lock.json", manifest["origin"]["bootstrapLockSha256"]
    )
    require(
        fixture.compiler == compiler["compilerSha256"] == proofs.PIN["compilerSha256"]
        and manifest["origin"]["rattleRevision"] == compiler["upstream"]
        and fixture.bundle == ledger.share(read(ns.sdk_lock, fixture.lock))
        and identity(package.locks(manifest, ns.sdk_lock))
        == expected["inventorySha256"],
        "different upstream, protected checker, lock, notices or deployment",
    )
    return fixture, expected


def context(raw, session, expected):
    machine = session["host"]
    require(
        session["format"] == "proven.admission.observation.v1"
        and session["releaseCredit"] is False
        and session["status"] == "CAPTURED"
        and all(
            session[k] == expected[k]
            for k in (
                "session",
                "mode",
                "planSha256",
                "manifestSha256",
                "sdkLockSha256",
            )
        )
        and session["initial"] == {"controller": {}, "guest": {}}
        and session["startedNs"] < session["finishedNs"]
        and session["startedUtcNs"] < session["finishedUtcNs"]
        and machine["machine"][0] == "Linux"
        and machine["machine"][4] == "x86_64"
        and machine["clock"] == "CLOCK_MONOTONIC"
        and machine["interfaces"] == [[1, "lo"]]
        and re.fullmatch(r"net:\[\d+\]", machine["networkNamespace"])
        and type(machine["tracerPid"]) is int
        and machine["tracerPid"] == 0
        and FLAGS <= set(machine["flags"].split()),
        "wrong guest, capture status or operator assignment",
    )
    require(
        session["beforeSha256"] == session["afterSha256"]
        and direct(raw, "before.json").read_bytes()
        == direct(raw, "after.json").read_bytes()
        == encode(expected) + b"\n"
        and sha(direct(raw, "before.json")) == session["beforeSha256"]
        and files(local(raw, "documents")) == expected["documents"]
        and sha(direct(raw, "events.jsonl")) == session["eventsSha256"],
        "different controls, installed SDK, operator or event log",
    )


def roster(clock, session, report):
    raw = clock.root
    names = {row["view"] for row in report["runs"].values()}
    expected = {
        "before.json",
        "after.json",
        "session.json",
        "events.jsonl",
        "preflight.json",
        "retained.json",
        "documents",
    }
    require(
        len(names) == len(report["runs"]) == 12
        and {p.name for p in raw.iterdir()} == expected | names
        and all(
            {p.name for p in local(raw, k).iterdir()} == {"stderr", "reply.output"}
            for k in names
        ),
        "extra or missing controls, commands or raw records",
    )
    for index, row in enumerate(clock.records):
        obs = row["observation"]
        require(
            set(row) == {"index", "action", "observation"}
            and type(row["index"]) is int
            and row["index"] == index
            and session["startedNs"] <= obs["atNs"] <= session["finishedNs"]
            and all(
                type(obs[k]) is int
                and session["startedUtcNs"] <= obs[k] <= session["finishedUtcNs"]
                for k in ("utcNs", "utcEndNs")
                if k in obs
            ),
            "foreign or unbounded event",
        )


def results(report, links):
    """Distinguish policy refusals from actual proof rejection and publication."""
    verification = links["verification"]
    require(
        len(verification) == 4
        and len(report["policyControls"]) == 8
        and links["checkerRecords"]["count"] == 11,
        "incomplete proof attempts or checker coverage",
    )
    rows = {}
    for key, row in report["runs"].items():
        name = row["view"]
        item = rows[name] = {
            "runId": token(key),
            "invocation": token(row["invocation"]),
            "snapshot": row["snapshot"],
            "stateSha256": row["stateSha256"],
            "inputsSha256": row["inputsSha256"],
            "replySha256": row["frame"]["sha256"],
            "exit": row["exit"],
            "elfSha256": row["elfSha256"],
        }
        if name in report["policyControls"]:
            case = report["policyControls"][name]
            require(
                key not in verification and row["exit"] == 3,
                "policy control reached verifier",
            )
            item.update(
                outcome="REVIEW_DRIFT",
                fallback="hello",
                control={k: v for k, v in case.items() if k != "files"},
                sourceMapSha256=identity(case["files"]),
            )
        else:
            link = verification[key]
            proof = link["verification"]
            item.update(
                outcome="OPEN_GOAL" if name == "broken" else "PROVED",
                actionReviewSha256=identity(link),
                verifierInvocation=proof["actions"]["invocation"]["id"],
                proofArtifacts=proof["artifacts"],
            )
    return rows


def audit(ns):
    fixture, expected = deployment(ns)
    raw = ns.out
    session_file = direct(raw, "session.json")
    session = read(session_file)
    context(raw, session, expected)
    snapshots = retained(ns.state, fixture)
    require(
        encode(snapshots)
        == encode(read(direct(raw, "retained.json"), session["retainedSha256"])),
        "changed application, previous input, checker or operator evidence",
    )
    report = read(direct(raw, "preflight.json"), session["preflightSha256"])
    clock = Clock(raw, fixture)
    roster(clock, session, report)
    links = audit_actions(clock, local(ns.state, "guest/my-api"), report)
    require(
        links["preflightSha256"] == session["preflightSha256"]
        and report["eventsSha256"] == session["eventsSha256"],
        "different preflight or observations",
    )
    return {
        "format": "proven.admission.audit.v1",
        "status": "OBSERVED",
        "releaseCredit": False,
        "mode": ns.mode,
        "session": fixture.session,
        **fixture.release,
        "compilerSha256": fixture.compiler,
        "manifestSha256": ns.manifest_sha256,
        "manifestFormat": expected["manifestFormat"],
        "package": expected["package"],
        "source": expected["source"],
        "inventorySha256": expected["inventorySha256"],
        "oracleSha256": fixture.oracle,
        "sessionSha256": sha(session_file),
        "requirements": REQUIREMENTS,
        **{
            k: session[k]
            for k in (
                "planSha256",
                "beforeSha256",
                "afterSha256",
                "preflightSha256",
                "retainedSha256",
                "eventsSha256",
            )
        },
        "retained": {k: identity(v) for k, v in snapshots.items()},
        "checkerRecords": links["checkerRecords"],
        "clause": report["clause"],
        "runs": results(report, links),
        "limitations": [
            "The operator authenticates provenance and any signatures outside this reader.",
            "REVIEW_DRIFT supplies policy evidence only. Verifier sensitivity to changed premises and branches remains open.",
            "No HTTP, latency or release decision is included.",
        ],
    }


def main():
    if sys.argv[1:] == ["--oracle-sha256"]:
        print(identity(scripts()))
        return 0
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ("state", "out", "controls", "manifest", "sdk-lock"):
        parser.add_argument("--" + key, type=Path, required=True)
    for key in ("plan", "manifest", "sdk-lock"):
        parser.add_argument("--" + key + "-sha256", type=checksum, required=True)
    parser.add_argument("--mode", choices=MODES, required=True)
    ns = parser.parse_args()
    try:
        print(encode(audit(ns)).decode())
    except ERRORS as exc:
        print(f"Admission replay refused ({type(exc).__name__}) {exc}", file=sys.stderr)
        return 6
    return 0


if __name__ == "__main__":
    sys.exit(main())
