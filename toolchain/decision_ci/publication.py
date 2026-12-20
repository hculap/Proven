"""Observe the unmodified publisher offline. A callback has no GitHub client."""

from toolchain.ci import publish, qualification
from toolchain.ci.admission import CONTROL, REPOSITORY, Rejected, require

from .identity import ORIGINS, WORKFLOW, start


def environment(role, evidence, qualification_record):
    spec = ORIGINS[role]
    status = spec["expectedConclusion"]
    return {
        "GITHUB_EVENT_NAME": "push",
        "GITHUB_REPOSITORY": REPOSITORY,
        "GITHUB_ACTOR": "hculap",
        "GITHUB_REF": CONTROL,
        "GITHUB_WORKFLOW_REF": f"{REPOSITORY}/{WORKFLOW}@{CONTROL}",
        "SUBJECT": spec["subject"],
        "GITHUB_SHA": spec["control"],
        "DECISION": evidence["admission"],
        "GITHUB_RUN_ID": str(spec["run"]),
        "GITHUB_RUN_ATTEMPT": "1",
        "CHECK_ID": str(start(role)["id"]),
        "REVIEWED": "true",
        "ADMISSION": "success",
        "EVALUATION": status,
        "REPORT": qualification_record.get("reportSha256", ""),
        "ELF": qualification_record.get("elf", ""),
        "ARCHIVE": evidence["host"]["artifact"]["digest"].removeprefix("sha256:"),
    }


def replay(role, evidence, qualification_record):
    """Use only the original, observed in-progress and completed GitHub records."""
    initial = start(role)
    final = evidence["host"]["check"]
    env = environment(role, evidence, qualification_record)
    require(
        all(
            final[k] == v
            for k, v in initial.items()
            if k not in ("status", "conclusion")
        )
        and final["conclusion"] == ORIGINS[role]["expectedConclusion"]
        and initial == evidence["check"]
        and final["completed_at"] >= final["started_at"],
        "external status role or subject changed",
    )
    if role == "primary":
        qualification.validate_check(
            final,
            evidence["run"],
            env["GITHUB_SHA"],
            env["DECISION"],
            env["SUBJECT"],
            env["ARCHIVE"],
            env["REPORT"],
            env["ELF"],
        )
    else:
        require(
            not qualification_record and final["conclusion"] == "failure",
            "disposable must never have a qualifying result",
        )

    calls = []

    def observe(method, path, body=None):
        require(path == "/" + env["CHECK_ID"], "another publisher target")
        calls.append(method)
        if calls == ["GET"]:
            return initial
        require(
            calls == ["GET", "PATCH"]
            and body == {k: final[k] for k in ("output", "status", "conclusion")},
            "publisher differs from live record",
        )
        return final

    result = publish.execute("finish", env, observe)
    require(
        calls == ["GET", "PATCH"] and result == final["conclusion"],
        "publication replay did not reach original conclusion",
    )
    return {
        "role": role,
        "conclusion": result,
        "callsObservedOnly": calls,
        "externalId": final["external_id"],
        "checkId": final["id"],
    }


class RefusalRecorded(Exception):
    pass


def withheld(evidence, qualification_record, change):
    """Retain the real positive artifacts, break one prerequisite and intercept the call."""
    env = environment("primary", evidence, qualification_record)
    require(
        len(change) == 1 and all(env[k] != v for k, v in change.items()),
        "require one effective publisher fault",
    )
    calls = []

    def observe(method, path, body=None):
        calls.append(method)
        if calls == ["GET"]:
            require(path == "/" + env["CHECK_ID"], "unexpected status identity")
            return start("primary")
        # No fabricated response to this PATCH. Stop at the exact attempted payload.
        require(
            calls == ["GET", "PATCH"]
            and path == "/" + env["CHECK_ID"]
            and body["status"] == "completed"
            and body["conclusion"] == "failure"
            and body["output"]["title"] == "PR qualification refused"
            and "REPORT SHA-256" not in body["output"]["summary"],
            "publisher would not withhold success",
        )
        raise RefusalRecorded

    try:
        publish.execute("finish", {**env, **change}, observe)
    except RefusalRecorded:
        require(
            set(change) <= {"ADMISSION", "REVIEWED", "EVALUATION"},
            "unexpected reason for failure",
        )
        reason = "failure payload intercepted"
    except Rejected as exc:
        # Only a malformed identity is an expected pre-PATCH exception.
        require(
            calls == ["GET"]
            and set(change) <= {"REPORT", "ELF", "ARCHIVE", "DECISION"}
            and str(exc)
            == (
                "different check-run"
                if "DECISION" in change
                else "malformed " + next(iter(change))
            ),
            "unexpected publisher rejection " + str(exc),
        )
        reason = str(exc)
    else:
        raise AssertionError("publisher did not fail closed")
    return {"change": change, "callsObservedOnly": calls, "observed": reason}


def digest_controls(evidence, qualification_record):
    """What validates the *value* of a digest? The subsequent production join."""
    env = environment("primary", evidence, qualification_record)
    results = []
    for key in ("REPORT", "ELF", "ARCHIVE"):
        changed = dict(env)
        changed[key] = env["REPORT" if key != "REPORT" else "ELF"]
        require(changed[key] != env[key], "no digest difference")
        final = evidence["host"]["check"]
        args = (
            final,
            evidence["run"],
            env["GITHUB_SHA"],
            env["DECISION"],
            env["SUBJECT"],
        )

        def verify(view, args=args):
            qualification.validate_check(
                *args, view["ARCHIVE"], view["REPORT"], view["ELF"]
            )

        verify(env)
        try:
            verify(changed)
        except ValueError as exc:
            require(
                str(exc) == "published digest mismatch", "unexpected post-check failure"
            )
            results.append(
                {
                    "field": key,
                    "before": env[key],
                    "changed": changed[key],
                    "error": str(exc),
                }
            )
        else:
            raise AssertionError("exchanged authenticated publication")
        verify(env)
    return results


def controls(identities):
    entry = identities["primary"]
    expected = entry["qualification"]
    bad = identities["negative"]
    require(
        replay("negative", bad, {}) == bad["publication"], "failed check replay changed"
    )
    changes = (
        {"ADMISSION": "failure"},
        {"REVIEWED": "false"},
        {"EVALUATION": "skipped"},
        {"EVALUATION": "failure"},
        {"EVALUATION": "cancelled"},
        {"REPORT": ""},
        {"ELF": ""},
        {"ARCHIVE": ""},
        {"DECISION": bad["admission"]},
    )
    observations = []
    for change in changes:
        require(
            replay("primary", entry, expected) == entry["publication"], "wrong positive"
        )
        observations.append(withheld(entry, expected, change))
        require(
            replay("primary", entry, expected) == entry["publication"],
            "unrestored positive",
        )
    return {"refusals": observations, "postCheck": digest_controls(entry, expected)}
