"""Reconcile the pinned independent LAT review and all public replay records.

The collector authenticates each acquisition and replays its sealed guest data.
This operator reads the resulting public bytes, never commands from that data.
An external approval binds the review, observations and every input in the
packet. This additional study prerequisite cannot issue a release.
"""

import argparse
import re
import sys
from pathlib import Path

REPO = Path(__file__).absolute().parents[2]
if not __package__:
    sys.path.insert(0, str(REPO))

from toolchain.trials.channel import (
    canonical,
    decode,
    digest,
    identity,
    public,
    require,
)
from toolchain.trials.judge.records import checksum, direct, exact, sha

REQUIREMENT = "21e8e02827ae24c2cceb629e982bbc6915b77b4ea568df4b34a890c349403fc9"
R9 = "eb28db19e760a4a5729c2cd87b154959b521aa1c"
LIMITS = {
    "endpoint": ("LAT01", 3_000_000_000),
    "domain": ("LAT02", 10_000_000_000),
    "prove": ("LAT03", 10_000_000_000),
    "build": ("LAT04", 10_000_000_000),
    "background": ("LAT04", 10_000_000_000),
}
VIEWS = ("baseline", "edited", "broken", "repair")
PROOF = "proofs/Lib.antt"
ORDER = (
    "request.json",
    "plan.json",
    *(
        f"{suite}/{record}.json"
        for suite in LIMITS
        for record in ("authenticated", "replay")
    ),
)
PACKET = (*ORDER, "observations.json", "review.json")
OFFER = "iteration/eligibility.json"
FORMAT = "proven.iteration.eligibility.v1"
METADATA = {
    f"{when}/{key}.json"
    for when in ("metadata", "after")
    for key in ("run", "job", "jobs", "commit", "artifacts")
}


def trusted_tools():
    """Digest the fixed observer roster in the independently selected checkout."""
    sdk = REPO / "tests/sdk"
    oracle = [
        *(
            sdk / "iteration" / (f + ".py")
            for f in ("fixtures", "limits", "observe", "scenarios", "run", "domain")
        ),
        *(
            sdk / "developer" / (f + ".py")
            for f in ("capture", "cases", "jobs", "subjects")
        ),
        sdk / "probes.py",
    ]
    observer = [
        *(sdk / "iteration").glob("*.py"),
        *(sdk / "developer").glob("*.py"),
        sdk / "probes.py",
        REPO / "tests/decision/audit.py",
        REPO / "toolchain/developer/collect.py",
        REPO / "toolchain/actions.py",
        *(
            REPO / "toolchain/install-checks" / (f + ".py")
            for f in ("common", "ledger", "proofs")
        ),
        *(
            REPO / "toolchain/iteration" / (f + ".py")
            for f in ("assignment", "collect", "hosted", "controls", "qualification")
        ),
    ]
    # The guest uses compact JSON with no trailing LF for this inner digest.
    return {
        "oracleSha256": digest(canonical({p.name: sha(p) for p in oracle})[:-1]),
        "observerSha256": identity(
            {p.relative_to(REPO).as_posix(): sha(p) for p in observer}
        ),
        "guestSha256": sha(sdk / "iteration/guest.sh"),
        "workflowSha256": sha(REPO / ".github/workflows/iteration.yml"),
    }


def positive(number):
    return type(number) is int and number > 0


def oid(value):
    return type(value) is str and re.fullmatch("[0-9a-f]{40}", value)


def person(value):
    return type(value) is str and re.fullmatch("[a-z0-9][a-z0-9._-]{2,63}", value)


def record(data):
    doc = decode(data)
    require(
        type(doc) is dict and public(doc) == data, "noncanonical iteration document"
    )
    return doc


def attachments(evidence):
    """Read the fixed review roster. Add the separate decision only after verification."""
    return {
        "iteration/requirement.md": direct(
            REPO / "docs/POC-ITERATION-SCOPE.md"
        ).read_bytes(),
        **{
            "iteration/" + name: direct(evidence / name).read_bytes() for name in PACKET
        },
    }


def release(sdk, revision):
    signed = record(sdk)
    source, result = signed["identity"], signed["release"]
    tag = re.fullmatch(r"sdk-v[0-9]+\.[0-9]+\.[0-9]+-r([1-9][0-9]*)", result["tag"])
    require(
        oid(revision)
        and revision != R9
        and signed["format"] == "proven.operator.sdk.v1"
        and signed["signed"] is True
        and result["format"] == "proven.operator.release.v1"
        and result["authority"]["policy"]["sourceRevision"]
        == source["revision"]
        == revision
        and tag
        and int(tag[1]) >= 10
        and source["ref"] == "refs/tags/" + result["tag"]
        and positive(source["attempt"])
        and source["attempt"] == 1
        and positive(source["run"])
        and source["runId"] == f"gh-{source['run']}-1"
        and re.fullmatch(r"ubuntu24/[^@]+@sha256:[0-9a-f]{64}", source["image"])
        and checksum(source["sourcesSha256"])
        and checksum(result["manifestSha256"])
        and all(
            checksum(signed[k])
            for k in (
                "archiveSha256",
                "compilerSha256",
                "sdkLockSha256",
                "cliSha256",
                "receiptSha256",
            )
        ),
        "different or unsigned SDK, source or hosted identity",
    )
    return signed


def check_review(review, observed, revision, reviewer, approval, sdk):
    exact(
        review,
        "format decision reviewer author participantsExcluded independent observationsSha256 findings",
    )
    exact(
        review["findings"],
        "LAT01 LAT02 LAT03 LAT04 installation timing edits execution",
    )
    require(
        identity(review) == checksum(approval)
        and review["format"] == "proven.iteration.review.v1"
        and review["decision"] == "VERIFIED"
        and review["independent"] is True
        and review["participantsExcluded"] is True
        and review["reviewer"] == reviewer
        and person(reviewer)
        and person(review["author"])
        and review["author"] == observed["author"]
        and reviewer
        not in (review["author"], "root", "coordinator", "codex-coordinator")
        and review["observationsSha256"] == identity(observed)
        and all(
            type(text) is str and text.strip() for text in review["findings"].values()
        ),
        "expected the pinned independent review of every iteration condition",
    )
    exact(
        observed,
        "format decision releaseCredit revision sdkSha256 source control run author "
        "requirementsSha256 requestSha256 oracleSha256 files suites",
    )
    require(
        observed["format"] == "proven.iteration.observations.v1"
        and observed["decision"] == "NEEDS_INDEPENDENT_REVIEW"
        and observed["releaseCredit"] is False
        and observed["revision"] == observed["source"] == revision
        and oid(observed["control"])
        and observed["control"] != revision
        and positive(observed["run"])
        and observed["sdkSha256"] == digest(sdk)
        and observed["requirementsSha256"] == REQUIREMENT
        and observed["suites"].keys() == LIMITS.keys(),
        "different iteration assignment, subject or requirements",
    )
    return {
        "format": FORMAT,
        "revision": revision,
        "sdkSha256": digest(sdk),
        "reviewer": reviewer,
        "reviewSha256": approval,
        "observationsSha256": identity(observed),
        "iterationLatency": "VERIFIED",
        "releaseCredit": False,
    }


def safe_path(name):
    return all(
        re.fullmatch(r"[a-zA-Z0-9._-]+", part)
        and part not in (".", "..", ".git", "out")
        for part in name.split("/")
    )


def projects(plan):
    exact(plan["projects"], "endpoint domain")
    for name, project in plan["projects"].items():
        exact(project, "project publication snapshots")
        require(
            re.fullmatch("[a-z][a-z0-9_-]{0,62}", project["project"])
            and re.fullmatch("[a-z][a-z0-9_]{0,62}", project["publication"]),
            "invalid iteration project",
        )
        items = exact(project["snapshots"], "baseline edited broken repair")
        rules = (
            ("hello-edited", "hello", "hello-edited", "hello-edited")
            if name == "endpoint"
            else (
                "iteration-baseline",
                "iteration-edited",
                "iteration-repair",
                "iteration-repair",
            )
        )
        for view, rule in zip(VIEWS, rules, strict=True):
            item = items[view]
            exact(item, "rules files authoritySha256")
            require(
                item["authoritySha256"] is None
                and item["rules"] == "reviews/" + rule + ".json"
                and item["files"].keys() == items["baseline"]["files"].keys()
                and PROOF in item["files"]
                and all(safe_path(k) and checksum(v) for k, v in item["files"].items()),
                "unreviewed inputs, authority or installed review",
            )
        baseline, edited, broken, repair = (items[v]["files"] for v in VIEWS)
        require(
            broken[PROOF] != repair[PROOF]
            and broken == {**repair, PROOF: broken[PROOF]}
            and items["broken"]["rules"] == items["repair"]["rules"]
            and all(
                any(k != PROOF and edited[k] != other[k] for k in edited)
                for other in (baseline, repair)
            ),
            "wrong edit, broken proof or repair",
        )
        if name == "endpoint":
            require(
                project["project"] == project["publication"] == "hello"
                and items["baseline"] == items["repair"],
                "wrong endpoint exercise",
            )
        else:
            require(
                project["project"] == project["publication"] == "admission"
                and baseline != repair
                and all(
                    any(
                        k.startswith(folder)
                        and k.endswith(ext)
                        and edited[k] != other[k]
                        for k in edited
                    )
                    for other in (baseline, repair)
                    for folder, ext in (("bodies/", ".rt"), ("specs/", ".antt"))
                ),
                "missing separate domain change and affected proof",
            )


def assignment(request, plan, observed, signed, tools):
    exact(
        request,
        "format sdk sdkSha256 source workflowSha256 requirementsSha256 oracleSha256 author suites",
    )
    exact(plan, "format session revision cliSha256 sdkLockSha256 oracleSha256 projects")
    require(
        request["format"] == "proven.iteration.request.v1"
        and canonical(request["sdk"]) == canonical(signed)
        and request["sdkSha256"] == observed["sdkSha256"]
        and request["source"] == observed["source"] == plan["revision"]
        and request["author"] == observed["author"] == "codex-coordinator"
        and request["requirementsSha256"] == REQUIREMENT
        and request["workflowSha256"] == tools["workflowSha256"]
        and request["suites"] == list(LIMITS)
        and identity(request) == observed["requestSha256"]
        and request["oracleSha256"]
        == plan["oracleSha256"]
        == observed["oracleSha256"]
        == tools["oracleSha256"]
        and plan["format"] == "proven.iteration.v1"
        and plan["session"] == f"gh-{observed['run']}-1"
        and all(plan[k] == signed[k] for k in ("cliSha256", "sdkLockSha256")),
        "unrelated signed assignment, workflow, oracle, plan or session",
    )
    projects(plan)


def transport(auth, suite, observed, tools, plan_pin, replay_pin, count):
    exact(
        auth,
        "format scope suite lane requestSha256 sdkRevision sdkSha256 control source "
        "workflowSha256 run job attempt jobConclusion runConclusion failures releaseCredit "
        "artifact archiveSha256 manifestSha256 metadataSha256 workerSha256 observerSha256 files "
        "bytesWithManifest guestSha256 installedVerificationSha256 replaySha256 planSha256 "
        "tree parents sourcesSha256 closedBackgroundJobs closedCheckerRecords",
    )
    artifact = exact(auth["artifact"], "digest id name size_in_bytes")
    parents = auth["parents"]
    require(
        auth["format"] == "proven.iteration.transport.v1"
        and auth["scope"] == "signed-suite-transport"
        and auth["suite"] == auth["lane"] == suite
        and all(
            auth[k] == observed[k]
            for k in ("control", "run", "source", "sdkSha256", "requestSha256")
        )
        and auth["source"] == auth["sdkRevision"]
        and all(
            auth[k] == tools[k]
            for k in ("workflowSha256", "observerSha256", "guestSha256")
        )
        and auth["planSha256"] == plan_pin
        and auth["replaySha256"] == replay_pin
        and oid(auth["tree"])
        and type(parents) is list
        and len(parents) in (1, 2)
        and all(map(oid, parents))
        and len(set(parents)) == len(parents)
        and parents[-1] == observed["source"]
        and observed["control"] not in parents
        and auth["metadataSha256"].keys() == METADATA
        and all(map(checksum, auth["metadataSha256"].values()))
        and all(
            checksum(auth[k])
            for k in (
                "archiveSha256",
                "manifestSha256",
                "sourcesSha256",
                "workerSha256",
                "installedVerificationSha256",
            )
        )
        and all(
            positive(auth[k])
            for k in ("job", "run", "attempt", "files", "bytesWithManifest")
        )
        and auth["attempt"] == 1
        and auth["runConclusion"] == auth["jobConclusion"] == "success"
        and auth["failures"] == []
        and auth["releaseCredit"] is False
        and positive(artifact["id"])
        and positive(artifact["size_in_bytes"])
        and artifact["name"] == f"iteration-{suite}-1"
        and re.fullmatch("sha256:[0-9a-f]{64}", artifact["digest"])
        and positive(auth["closedCheckerRecords"])
        and auth["closedCheckerRecords"] == count
        and type(auth["closedBackgroundJobs"]) is int
        and auth["closedBackgroundJobs"] == (4 if suite == "background" else 0),
        "wrong acquisition, guest, artifact, checker roster or terminal jobs",
    )
    expected = {
        "job": auth["job"],
        "artifact": artifact,
        "archiveSha256": auth["archiveSha256"],
        "manifestSha256": auth["manifestSha256"],
        "acquisitionSha256": identity(auth),
        "replaySha256": replay_pin,
        "planSha256": plan_pin,
    }
    require(
        canonical(observed["suites"][suite]) == canonical(expected),
        "different authenticated acquisition or replay",
    )


def windows(suite, rows):
    criterion, ceiling = LIMITS[suite]
    require(type(rows) is list and len(rows) == len(VIEWS), "incomplete iteration")
    dev = suite in ("endpoint", "domain")
    previous, pid_set = None, set()
    stop = 0
    for view, row in zip(VIEWS, rows, strict=True):
        exact(
            row,
            "suite criterion view warm startNs stopNs elapsedNs upperNs ceilingExclusiveNs "
            "missed result runId snapshot inputsSha256 dependenciesSha256 stateSha256 actionsSha256 "
            "verdictSha256 publicationSha256 proofSha256 elfSha256 servicePid wireSha256",
        )
        warm = view != "baseline"
        start, end, elapsed, upper = (
            row[k] for k in ("startNs", "stopNs", "elapsedNs", "upperNs")
        )
        limit = row["ceilingExclusiveNs"]
        require(
            row["suite"] == suite
            and row["criterion"] == criterion
            and row["view"] == view
            and row["warm"] is warm
            and row["missed"] is False
            and all(map(positive, (start, end, elapsed, upper)))
            and stop <= end - upper <= start
            and elapsed == end - start
            and (
                (positive(limit) and limit == ceiling and upper < ceiling)
                if warm
                else (limit is None and upper == elapsed)
            )
            and re.fullmatch("p-[0-9a-f]{32}", row["runId"])
            and all(
                checksum(row[k])
                for k in (
                    "snapshot",
                    "inputsSha256",
                    "dependenciesSha256",
                    "stateSha256",
                    "actionsSha256",
                )
            ),
            f"{criterion} {suite}/{view} incomplete, overlapping or over budget",
        )
        stop = end
        pid = row["servicePid"]
        if view == "broken":
            expected = (
                "RELOAD_FAILED"
                if dev
                else "FAILED"
                if suite == "background"
                else "REJECTED"
            )
            require(
                row["result"] == expected
                and all(
                    row[k] is None
                    for k in (
                        "servicePid",
                        "verdictSha256",
                        "publicationSha256",
                        "elfSha256",
                        "proofSha256",
                        "wireSha256",
                    )
                ),
                "failed edit lacks actionable rejection or claims publication",
            )
            continue
        expected = ("RELOADED" if warm else "STARTING") if dev else "PROVED"
        require(
            row["result"] == expected
            and checksum(row["verdictSha256"])
            == row["publicationSha256"]
            == row["elfSha256"]
            and checksum(row["proofSha256"])
            and checksum(row["wireSha256"])
            and (
                (positive(pid) and pid > 1 and pid not in pid_set)
                if dev
                else pid is None
            )
            and (
                previous is None
                or all(
                    row[k] != previous[k]
                    for k in ("snapshot", "inputsSha256", "elfSha256", "wireSha256")
                )
            ),
            "unverified or stale success, listener, executable or response",
        )
        pid_set.add(pid)
        previous = row


def replay(doc, suite, signed, plan):
    exact(
        doc,
        "format requirementsSha256 session planSha256 revision sdkLockSha256 cliSha256 "
        "compilerSha256 manifestSha256 status suites",
    )
    project = plan["projects"]["endpoint" if suite == "endpoint" else "domain"]
    require(
        doc["format"] == "proven.iteration.audit.v1"
        and doc["requirementsSha256"] == REQUIREMENT
        and doc["planSha256"] == identity(plan)
        and doc["session"] == plan["session"]
        and doc["revision"] == plan["revision"]
        and all(
            doc[k] == signed[k]
            for k in ("sdkLockSha256", "cliSha256", "compilerSha256")
        )
        and doc["manifestSha256"] == signed["release"]["manifestSha256"]
        and doc["suites"].keys() == {suite},
        "unrelated replay, source, plan or installation",
    )
    item = exact(
        doc["suites"][suite],
        "criterion project publication status sessionSha256 "
        "eventsSha256 measuredSha256 checkerRecords setupNs windows",
    )
    coverage = exact(item["checkerRecords"], "count recordsSha256")
    # policies.expected_stages and worker_review.records cover three successful
    # runs plus one rejection. Background adds submit and check, with one
    # through 10,000 display requests per job in scenarios.Exercise.poll.
    count = coverage["count"]
    require(
        item["status"] == doc["status"] == "OBSERVED"
        and item["criterion"] == LIMITS[suite][0]
        and all(item[k] == project[k] for k in ("project", "publication"))
        and positive(item["setupNs"])
        and positive(count)
        and (22 <= count <= 40_018 if suite == "background" else count == 11)
        and checksum(coverage["recordsSha256"])
        and all(
            checksum(item[k])
            for k in ("sessionSha256", "eventsSha256", "measuredSha256")
        ),
        "unverified iteration, project or cold setup",
    )
    windows(suite, item["windows"])
    return item


def distinct(rows, *keys):
    for name in keys:
        require(
            len({row[name] for row in rows}) == len(rows), "repeated iteration " + name
        )


def cross_check(receipts, suites):
    for key in ("tree", "parents", "sourcesSha256", "installedVerificationSha256"):
        require(
            all(item[key] == receipts[0][key] for item in receipts),
            "unrelated source " + key,
        )
    distinct(receipts, "job", "workerSha256", "archiveSha256", "manifestSha256")
    distinct(
        [r["metadataSha256"] for r in receipts], "metadata/job.json", "after/job.json"
    )
    distinct([r["artifact"] for r in receipts], "id", "digest")
    distinct(list(suites.values()), "sessionSha256", "eventsSha256", "measuredSha256")
    distinct([s["checkerRecords"] for s in suites.values()], "recordsSha256")
    rows = [r for s in suites.values() for r in s["windows"]]
    distinct(rows, "runId", "stateSha256", "actionsSha256")
    distinct([r for r in rows if r["view"] != "broken"], "proofSha256")
    identity_keys = ("snapshot", "inputsSha256", "dependenciesSha256", "wireSha256")

    def same_inputs(left, right):
        require(
            all(left[k] == right[k] for k in identity_keys),
            "different approved fixture, dependencies or oracle",
        )

    simple = suites["endpoint"]["windows"]
    same_inputs(simple[0], simple[-1])
    business = suites["domain"]["windows"]
    # The dependency set includes generated sources and the selected policy.
    # Only the greeting's repair restores the cold inputs. Different builds
    # may have different bytes, but one image cannot give both answers.
    cases = simple[:3] + business
    distinct(cases, "snapshot", "inputsSha256", "dependenciesSha256")
    distinct([r for r in cases if r["view"] != "broken"], "wireSha256")
    answers = {}
    for row in rows:
        if row["view"] != "broken":
            wire = row["wireSha256"]
            require(
                answers.setdefault(row["elfSha256"], wire) == wire,
                "one serving image has conflicting reviewed responses",
            )
    for suite in ("prove", "build", "background"):
        for left, right in zip(business, suites[suite]["windows"], strict=True):
            same_inputs(left, right)


def verify(files, *, revision, sdk, reviewer, approval):
    """Check a public packet against independent external pins, never docket-selected pins."""
    required = {"iteration/" + k for k in (*PACKET, "requirement.md")}
    require(
        files.keys() in (required, required | {OFFER})
        and digest(files["iteration/requirement.md"]) == REQUIREMENT,
        "incomplete iteration packet or altered amendment",
    )
    data = {k: record(files["iteration/" + k]) for k in PACKET}
    observed = data["observations.json"]
    approved = check_review(
        data["review.json"], observed, revision, reviewer, approval, sdk
    )
    require(
        observed["files"] == {k: identity(data[k]) for k in ORDER}
        and files.get(OFFER, public(approved)) == public(approved),
        "different review packet, digest or eligibility",
    )
    signed = release(sdk, revision)
    tools = trusted_tools()
    plan = data["plan.json"]
    assignment(data["request.json"], plan, observed, signed, tools)
    suites, acquisitions = {}, []
    for name in LIMITS:
        auth, replay_doc = (
            data[name + "/authenticated.json"],
            data[name + "/replay.json"],
        )
        result = suites[name] = replay(replay_doc, name, signed, plan)
        transport(
            auth,
            name,
            observed,
            tools,
            identity(plan),
            identity(replay_doc),
            result["checkerRecords"]["count"],
        )
        acquisitions.append(auth)
    cross_check(acquisitions, suites)
    return approved


def held(evidence, sdk_folder, *, revision, reviewer, approval):
    return verify(
        attachments(evidence),
        revision=revision,
        reviewer=reviewer,
        approval=approval,
        sdk=direct(sdk_folder / "descriptor.json").read_bytes(),
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for name in ("evidence", "sdk"):
        parser.add_argument("--" + name, type=Path, required=True)
    for name in ("revision", "reviewer", "review-sha256"):
        parser.add_argument("--" + name, required=True)
    args = parser.parse_args()
    result = held(
        args.evidence,
        args.sdk,
        revision=args.revision,
        reviewer=args.reviewer,
        approval=args.review_sha256,
    )
    sys.stdout.buffer.write(public(result))


if __name__ == "__main__":
    main()
