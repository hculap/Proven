"""Authenticate consistency of the already acquired prerequisites and review.

Reviewer identity, the original decisions, and the trusted digest of the review
are independently authenticated by the external controller.
"""

import re
import time

from admission import HEADERS, require
from overlay import BASE, HERE, INPUTS, INTENT, PINS, json_bytes, load, manifest, pins, policies, sha
from storage import file, name, tree

ROLES = ("domainOwner", "verificationReviewer", "executionReviewer")
EVIDENCE = {"qualification.json", "check.json", "ticket.json", "decision.json"}
B16 = {
    "APPLICATION.md",
    "skills/proven-endpoint/SKILL.md",
    *(f"skills/proven-endpoint/references/{x}.md" for x in ("application", "diagnostics", "languages")),
    *(
        f"skills/proven-{x}/SKILL.md"
        for x in ("write-contract", "create-app", "add-endpoint", "fix-proof", "debug")
    ),
}
REFERENCES = {
    *PINS,
    *B16,
    "docs/POC-SDK-SCOPE.md",
    "docs/POC-AGENT-SCOPE.md",
    "docs/POC-TRUST-SCOPE.md",
    "docs/trials/t13-scope.md",
    "docs/trials/t13-assignment.md",
    "toolchain/cycle/acceptance.lock.json",
    INPUTS + "reviews/inventory-ci.json",
    INPUTS + "checks/inventory.json",
    "tests/contract/reference/base.openapi.json",
    INPUTS + "claims/inventory.json",
    INPUTS + "clauses/inventory.txt",
    INPUTS + "mutations/inventory.json",
}
CHECKERS = ("tests/wire", "tests/contract")
ASSIGNMENT = "docs/trials/t13-assignment.md"


def pin(value):
    return type(value) is str and bool(re.fullmatch(r"[0-9a-f]{64}", value))


def revision(value):
    return type(value) is str and bool(re.fullmatch(r"[0-9a-f]{40}", value))


def fields(obj, keys):
    require(type(obj) is dict and obj.keys() == set(keys), "unknown or missing metadata")


def public(repo):
    files = {
        "AGENTS.md": repo["APPLICATION.md"],
        "CLAUDE.md": repo["APPLICATION.md"],
        "TASK.md": repo[ASSIGNMENT],
    }
    for path in B16 - {"APPLICATION.md"}:
        files[path] = repo[path]
        if path.endswith("/SKILL.md") and "/proven-endpoint/" not in path:
            for prefix in (".agents/", ".claude/"):
                files[prefix + path] = repo[path]
    for signature in HEADERS.values():
        require(signature in files["TASK.md"].decode(), "public declaration drift")
    return files


def subject(evidence, repo, base):
    require(evidence.keys() == EVIDENCE | {"subject.json"}, "unexpected prerequisite inventory")
    doc = load(evidence["subject.json"])
    fields(
        doc, ("format", "revision", "base", "files", "b16", "sdkLockSha256", "cliSha256", "operatorSha256")
    )
    require(
        doc["format"] == "proven.t13.prerequisites.v1"
        and revision(doc["revision"])
        and doc["base"] == pins(base)
        and doc["files"] == pins({k: evidence[k] for k in EVIDENCE})
        and doc["b16"] == pins({k: repo[k] for k in B16})
        and all(pin(doc[k]) for k in ("sdkLockSha256", "cliSha256", "operatorSha256")),
        "wrong base, prerequisite evidence or B16 materials",
    )
    qual, check, ticket, admission = (
        load(evidence[k + ".json"]) for k in ("qualification", "check", "ticket", "decision")
    )
    require(
        admission["status"] == "ADMITTED"
        and type(admission["exit"]) is int
        and admission["exit"] == 0
        and admission["candidateExecuted"] is False
        and admission["subject"] == ticket["subject"] == qual["subject"] == doc["revision"]
        and admission["controller"] == qual["controller"] != qual["subject"]
        and admission["controller"] != admission["baseline"]
        and revision(admission["tree"])
        and revision(qual["controller"])
        and revision(admission["baseline"])
        and admission["ticketSha256"] == sha(evidence["ticket.json"])
        and admission["baseline"] == ticket["baseline"]
        and admission["tree"] == ticket["expectedTree"]
        and admission["ruleSha256"] == sha(repo[INPUTS + "reviews/inventory-ci.json"]),
        "B15 admission or trusted controller mismatch",
    )
    require(
        qual["status"] == "PASS"
        and qual["scope"] == "PR"
        and qual["tests"] == [f"T{i:02}" for i in range(1, 13)]
        and all(pin(qual[k]) for k in ("elf", "reportSha256", "source", "operator"))
        and type(qual["runId"]) is str
        and qual["runId"]
        and qual["receipt"]["stage"] == "strict"
        and qual["receipt"]["checker"] == load(repo["toolchain/cycle/acceptance.lock.json"])["bindingSha256"],
        "missing passing B15 strict qualification",
    )
    run = re.fullmatch(r"gh-([1-9][0-9]*)-([1-9][0-9]*)", qual["controllerRun"])
    require(
        run
        and check["status"] == "completed"
        and check["conclusion"] == "success"
        and check["app"]["id"] == 15368
        and check["head_sha"] == qual["subject"]
        and check["name"] == "Proven / reviewed-acceptance"
        and check["external_id"] == qual["controllerRun"] + ":" + sha(evidence["decision.json"])
        and type(check["id"]) is int
        and check["id"] > 0
        and check["details_url"]
        in {
            f"https://github.com/hculap/Proven/runs/{check['id']}",
            f"https://github.com/hculap/Proven/actions/runs/{run[1]}/attempts/{run[2]}",
        },
        "unmatched required external check",
    )
    return doc


def install(sdk, document):
    lock = file(sdk / "sdk.lock.json", 32 << 20)
    require(sha(lock) == document["sdkLockSha256"], "wrong SDK manifest")
    data = load(lock)
    # The CLI embeds the lock digest. Its external assembly pin is separate.
    operator = data["entries"]["bin/proven-prepare"]
    require(
        "bin/proven" not in data["entries"]
        and operator["kind"] == "file"
        and operator["sha256"] == document["operatorSha256"]
        and operator["executable"] is True,
        "unexpected SDK sealing order",
    )
    for key, path in (("cliSha256", "bin/proven"), ("operatorSha256", "bin/proven-prepare")):
        executable = sdk / path
        require(
            sha(file(executable, 256 << 20, True)) == document[key] and executable.stat().st_mode & 0o111,
            "SDK executable drift",
        )
    share = tree(sdk / "share", installed=True)
    expected = {}
    for key, item in data["entries"].items():
        if key.startswith("share/"):
            require(item["kind"] in ("file", "directory"), "indirect SDK supplement")
            if item["kind"] == "file":
                expected[key[6:]] = item["sha256"]
    registry = load(share["projects.json"])
    require(
        pins(share) == expected
        and registry["revision"] == data["origin"]["sourceRevision"]
        and revision(registry["revision"])
        and registry["image"],
        "SDK installation drift",
    )
    return share, registry


def read_inputs(args):
    repo = {k: file(args.repo / k) for k in REFERENCES}
    for path in (*CHECKERS, HERE.rstrip("/")):
        repo.update({path + "/" + k: v for k, v in tree(args.repo / path).items()})
    base = tree(args.base)
    require(tree(args.repo / BASE) == base, "different local base")
    evidence = tree(args.evidence)
    doc = subject(evidence, repo, base)
    share, registry = install(args.sdk, doc)
    brief = public(repo)
    combined = manifest(repo, base)
    require(combined[len(base["api.toml"]) :].strip() in brief["TASK.md"], "brief manifest mismatch")
    policy = {
        "format": "proven.t13.policy.v1",
        "subject": doc,
        "inputs": pins(repo),
        "prerequisites": pins(evidence),
        "intentSha256": sha(repo[INTENT]),
        "public": pins(brief),
        "manifestSha256": sha(combined),
        "sdkRevision": registry["revision"],
        "image": registry["image"],
        "defaultPolicy": pins(policies(base, False)),
        "extraPredicatePolicy": pins(policies(base, True)),
        "trial": {"attempts": 1, "combinedCheckProve": 30, "minutes": 120, "exclude": "CI_QUEUE_ONLY"},
    }
    require(
        not any("__pycache__" in k.split("/") or k.endswith(".pyc") for k in repo),
        "freeze requires a clean read-only source tree",
    )
    return repo, base, share, json_bytes(policy), brief


def review(directory, authority_pin, policy_pin, start_ns):
    docs = tree(directory)
    raw = docs["review.json"]
    require(pin(authority_pin) and sha(raw) == authority_pin, "unauthenticated preauthorization")
    doc = load(raw)
    fields(doc, ("format", "policySha256", "reviewedAtNs", "frozenAtNs", *ROLES))
    require(
        doc["format"] == "proven.t13.authorization.v1"
        and doc["policySha256"] == policy_pin
        and type(doc["reviewedAtNs"]) is type(doc["frozenAtNs"]) is type(start_ns) is int
        and 0 < doc["reviewedAtNs"] <= doc["frozenAtNs"] < start_ns <= time.time_ns(),
        "policy or review chronology mismatch",
    )
    names = {"review.json"}
    for key in ROLES:
        role = doc[key]
        fields(role, ("reviewer", "evidence", "sha256"))
        person = role["reviewer"]
        evidence = name(role["evidence"])
        require(
            type(person) is str
            and person.strip() == person
            and person.isprintable()
            and person
            and "/" not in evidence
            and evidence not in names
            and role["sha256"] == sha(docs[evidence]),
            "missing independent review record",
        )
        names.add(evidence)
        lines = docs[evidence].decode().splitlines()
        for field, value in (
            ("role", key),
            ("reviewer", person),
            ("target", policy_pin),
            ("decision", "APPROVE"),
        ):
            require(
                [line for line in lines if line.startswith(field + "=")] == [f"{field}={value}"],
                "incorrect or ambiguous review binding",
            )
        statements = [line[10:].strip() for line in lines if line.startswith("statement=")]
        require(len(statements) == 1 and statements[0], "missing original statement")
    require(
        names == set(docs)
        and doc["domainOwner"]["reviewer"].casefold() != doc["verificationReviewer"]["reviewer"].casefold(),
        "review identities or scope conflict",
    )
    return doc
