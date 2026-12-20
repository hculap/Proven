"""Freeze and check distinct external reviews without consulting the candidate."""

from __future__ import annotations

import time

from authority import digest as sha
from authority import direct, disjoint, key, pinned, read, require, slug


def decisions(path, sha256, target, roots, trial_start):
    for root in roots:
        disjoint(path.parent, root)
    data = pinned(path, sha256)
    require(
        set(data) == {"schemaVersion", "subjectSha256", "frozenAtNs", "reviews"}
        and type(data["schemaVersion"]) is int
        and data["schemaVersion"] == 1
        and data["subjectSha256"] == target,
        "different reviewed comparison",
    )
    cutoff = data["frozenAtNs"]
    require(
        type(cutoff) is int
        and 0 < cutoff <= time.time_ns()
        and (trial_start is None or cutoff < trial_start),
        "late or unknown review freeze",
    )
    require(set(data["reviews"]) == {"domainOwner", "verificationReviewer"}, "two separate reviews required")
    identities, evidence = set(), set()
    for role, record in data["reviews"].items():
        require(
            set(record) == {"reviewer", "decision", "evidence", "sha256", "reviewedAtNs"}
            and record["decision"] == "APPROVE"
            and type(record["reviewedAtNs"]) is int
            and 0 < record["reviewedAtNs"] <= cutoff,
            f"missing prior review from {role}",
        )
        identities.add(slug(record["reviewer"]).casefold())
        log = direct(path.parent / key(record["evidence"]))
        raw = read(log)
        require(
            sha(raw) == record["sha256"]
            and raw.strip()
            and target.encode() in raw
            and record["reviewer"].encode() in raw,
            f"missing exact reviewed subject or reviewer in {role} evidence",
        )
        evidence.add(sha(raw))
    require(len(identities) == len(evidence) == 2, "independent reviewers and evidence required")
    return {"recordSha256": sha256, **data}
