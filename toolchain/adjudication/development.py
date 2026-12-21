"""Trusted outer review for iteration and developer prerequisites.

The isolated release executable and its original Rust criterion roster remain
pinned. This operator checks the submitted public attachments against its own
reviewed input tree, before authoring a proposal, packaging or allowing a push.
"""

import subprocess
from pathlib import Path

from toolchain.ci.admission import object_id
from toolchain.trials.channel import (
    canonical,
    decode,
    digest,
    identity,
    public,
    require,
)
from toolchain.trials.judge.records import direct

from . import iteration

ROOT = Path(__file__).absolute().parents[2]
OFFER = "developer/eligibility.json"
CHECKS = ("checks", "dev", "background", "strict")
SDK = (
    "descriptor.json",
    "timings.json",
    "qualification.json",
    "differences.json",
    "REVIEW.md",
)
APPROVAL = "proven.developer.eligibility.v1"


def reviewed():
    """Never use a trust root, descriptor or review selected by the docket."""
    result = subprocess.run(
        ["/usr/bin/python3", "-IBS", ROOT / "toolchain/developer/permit.py"],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        cwd=ROOT,
        env={"PATH": "/usr/bin:/bin", "LC_ALL": "C.UTF-8"},
        check=False,
    )
    require(
        result.returncode == 0,
        "iteration latency, developer workflow or reviewed baseline still on hold",
    )
    permit = decode(result.stdout)
    require(
        result.stdout == public(permit)
        and permit.keys()
        == {
            "format",
            "candidate",
            "baseline",
            "developer",
            "iterationReview",
            "transferSha256",
        }
        and permit["format"] == "proven.study.permit.v1"
        and permit["iterationReview"]["iterationLatency"] == "VERIFIED"
        and permit["iterationReview"]["releaseCredit"] is False,
        "different operator result",
    )
    return permit


def attachments(permit, scope="public"):
    require(scope in iteration.HOLDER, "unknown release scope")
    measured = iteration.attachments(permit)
    if scope == "native":
        return measured
    active = permit["candidate"]
    label = active["release"]
    path = ROOT / "docs/evidence"
    developer = path / ("developer-" + label)
    sdk = "sdk-" + label

    def load(p):
        return direct(p).read_bytes()

    bound = {OFFER: public(permit["developer"])}
    for name in (
        "review.json",
        "observations.json",
        "request.json",
        "warm_latency.log",
        *(s + "/" + f + ".json" for s in CHECKS for f in ("authenticated", "replay")),
    ):
        target = "warm_latency.txt" if name == "warm_latency.log" else name
        bound["developer/" + target] = load(developer / name)
    bound["developer/requirement.md"] = load(ROOT / "docs/POC-DEVELOPER-SCOPE.md")
    for name in SDK:
        bound[sdk + "/" + name] = load(path / sdk / name)
    require(
        digest(bound[sdk + "/descriptor.json"]) == active["sdkSha256"]
        and digest(bound["developer/review.json"])
        == permit["developer"]["reviewSha256"]
        and digest(bound["developer/observations.json"])
        == permit["developer"]["observationsSha256"],
        "changed approved attachments",
    )
    return {**bound, **measured}


def summary(offer):
    value = decode(offer)
    keys = {
        "format",
        "revision",
        "sdkSha256",
        "observationsSha256",
        "reviewSha256",
        "reviewer",
        "developerWorkflow",
        "releaseCredit",
    }
    require(
        public(value) == offer
        and value.keys() == keys
        and value["format"] == APPROVAL
        and value["developerWorkflow"] == "VERIFIED"
        and value["releaseCredit"] is False,
        "missing separate developer finding",
    )
    return value


def bind_roles(rows, permit):
    from toolchain.trials import enrollment, registration

    active = permit["candidate"]
    baseline = permit["baseline"]
    require(
        rows.keys() == {"base", "extension", "reproduction", "replay"}
        and all(row["commit"] == active["revision"] for row in rows.values())
        and baseline["controllerRun"] == "gh-" + str(rows["base"]["run"]) + "-1",
        "unrelated candidate or initial qualification",
    )
    # Include the replay ticket itself. A matching payload on a second
    # branch is not evidence that the measured participant was enrolled.
    chain = enrollment.sequence(object_id(rows["replay"]["control"]))
    originals = enrollment.audit(
        enrollment.assignments(chain), enrollment.retained(), permit
    )
    registration.ordered(chain, active)
    history = dict(chain)
    trials = {}
    for role, profile in (("extension", "t13"), ("replay", "t13-replay")):
        row = rows[role]
        control = object_id(row["control"])
        require(control in history, "trial outside the enrolled first-parent history")
        ticket = history[control]
        require(ticket["format"] == "proven.trials.v1", "expected a worker ticket")
        require(set(ticket["trials"]) == {row["trial"]}, "different trial")
        cfg = ticket["trials"][row["trial"]]
        require(
            cfg["task"] == "T13"
            and cfg["profile"] == profile
            and cfg["trial"] == row["trial"]
            and cfg["subjectSha256"] == baseline["subjectSha256"]
            and identity(cfg) == row["assignmentSha256"]
            and identity(cfg["sdk"]) == active["sdkSha256"]
            and cfg["sdk"]["identity"]["revision"] == active["revision"],
            "unrelated SDK or trial subject",
        )
        trials[role] = cfg
    require(
        len(originals) == 3
        and originals[1:] == [trials["extension"], trials["replay"]],
        "unrelated original attempt or replay",
    )


def reconstruct(ticket, audit, files, *, assembled, scope="public"):
    """Rebuild the catalogue and transport records from the prior audit."""
    from . import catalogue

    index = decode(files["support/catalogue.json"].encode())
    findings = {
        "format": "proven.external.findings.v1",
        "scope": scope,
        "auditSha256": identity(audit),
        "records": index["findings"],
    }
    _, grants = catalogue.queue.subjects(audit, ticket["roles"])
    views = {"support/catalogue.json", "support/catalogue.md"}
    support = {
        name.removeprefix("support/"): value.encode()
        for name, value in files.items()
        if name.startswith("support/") and name not in views and name not in grants
    }
    rebuilt = catalogue.prepare(findings, audit, ticket, support)
    if assembled:
        # Both packaging and queue validation separately authenticate docket.json
        # and its per-record digest map before checking these derived files.
        rebuilt.update(grants)
        rebuilt["docket.json"] = files["docket.json"]
    require(rebuilt == files, scope + " package differs from the audited findings")


def confirm(ticket, audit, files, *, assembled, scope="public"):
    """Check the external permit, direct links and both views before release."""
    from . import catalogue

    permit = reviewed()
    rows = ticket["roles"]
    bind_roles(rows, permit)
    reconstruct(ticket, audit, files, assembled=assembled, scope=scope)
    iteration.confirm(scope, rows, files, permit, catalogue)
    if scope == "public":
        verify(rows, files, permit, attachments(permit), catalogue)


def verify(rows, files, permit, expected, catalogue):
    dev = summary(expected[OFFER])
    require(
        dev == permit["developer"]
        and dev["revision"] == permit["candidate"]["revision"]
        and dev["sdkSha256"] == permit["candidate"]["sdkSha256"],
        "different approved release subject",
    )
    for name, data in expected.items():
        require(
            files["support/" + name].encode() == data,
            "different trusted developer evidence",
        )
    index = files["support/catalogue.json"].encode()
    doc = decode(index)
    require(
        index == public(doc)
        and doc["scope"] == "public"
        and doc["developer"] == dev
        and catalogue.render(doc) == files["support/catalogue.md"].encode(),
        "different public developer finding",
    )
    record = decode(files["records/G9.json"].encode())
    require(
        record == doc["findings"]["G9"]
        and record["id"] == "G9"
        and record["status"] == "VERIFIED"
        and record["revision"] == rows["base"]["commit"] == dev["revision"]
        and record["gaps"] == []
        and all(
            record["evidence"].get(k) == digest(b)
            for k, b in expected.items()
            if k.startswith("developer/")
        ),
        "G9 must carry the separate developer finding and reviewed evidence",
    )
    references = decode(files["records/G6.json"].encode())["evidence"]
    for view in catalogue.VIEWS:
        require(
            references.get(view) == digest(files["support/" + view].encode()),
            "catalogue link missing",
        )
    for key, names in (
        (
            "SI04",
            ("descriptor.json", "qualification.json", "differences.json", "REVIEW.md"),
        ),
        ("SI05", ("timings.json", "qualification.json", "REVIEW.md")),
    ):
        entry = decode(files["records/" + key + ".json"].encode())
        require(
            entry == doc["findings"][key] and entry["revision"] == dev["revision"],
            "different SDK review",
        )
        for name in names:
            ref = "sdk-" + permit["candidate"]["release"] + "/" + name
            require(
                entry["evidence"].get(ref) == digest(expected[ref]),
                "missing direct " + key + " evidence",
            )
    require(
        files["records/G9.json"].encode() == canonical(record),
        "noncanonical release link",
    )
