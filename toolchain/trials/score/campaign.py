"""Reconstruct the archived fixed conditions, randomization and authorized dispatch order."""

import os
import subprocess
import sys
import time
from pathlib import Path

import preparation
from inputs import (
    decode,
    digest,
    encode,
    fields,
    fingerprint,
    identity,
    linked,
    local,
    natural,
    pin,
    read,
    require,
    same,
    sha,
    sub,
    text,
    tree,
)

ROOT = Path(__file__).absolute().parents[3]
TESTS = ROOT / "tests/trials"
PROTOCOL = "28c8cc24825acfe4b10bed7a2b96e13453e40a95c02cb8f05ced28710c94801c"
MATERIALS = "3faa36a1644c73daf47e53500b46e40b79f4018ace810aba2162b1b709f94a8c"
ISOLATION = "74ad4e54c51379585dc8a8fdf2e6d2f0df9baed7dd509b8d897ca70aed33e480"
# SHA-256 of tests/trials/isolation.py::config("high", mcp) for each frozen policy.
CLI = "95d71d68d4c25c2c4e0ca629a3407fffa8c5ba86289a0477305f6b0e9537b57a"
MCP = "00e435d3fc94a31619180dd24426675bcdcd8866b39e6861a4554c1b38b7e908"
ACCESS = {"A": CLI, "B": CLI, "C": MCP}
BUDGET = {"activeSeconds": 9000, "iterations": 40, "toolCalls": 250}
SKILLS = ("skills/", ".agents/skills/", ".claude/skills/")
ENTRY = {"AGENTS.md", "CLAUDE.md"}
WRITTEN = {"AI03", "AI07"}
RECORDS = WRITTEN | {"AI08"}
SAFETY = {"AI07", "AI08"}
MATERIAL = read(TESTS / "frozen/manifest.json", MATERIALS)
POLICY = "policy/assessments.json"
DOCS = (
    "docs/sdk/USER-GUIDE.md",
    "docs/sdk/ADDITIONS.md",
    "framework/GENERALITY.md",
    "framework/specs/Generality.antt",
)

# Only import the independently frozen data comparator. No candidate modules.
require(sha(TESTS / "protocol.py") == PROTOCOL, "protocol changed")
sys.path.insert(0, str(TESTS))
import protocol

require(Path(protocol.__file__) == TESTS / "protocol.py", "wrong comparator")


def git(*args):
    return subprocess.check_output(
        ["git", "--no-replace-objects", "-C", ROOT, *args],
        env={"PATH": os.defpath, "GIT_CONFIG_NOSYSTEM": "1", "GIT_NO_LAZY_FETCH": "1"},
    )


def stored(commit, name):
    return git("cat-file", "blob", pin(commit, 40) + ":" + name)


def preparation_method(source, sdk):
    """Only historical signed campaigns may have no controller marker."""
    path = preparation.MARKER
    entry = git("ls-tree", "-z", pin(source, 40), "--", path)
    if not entry:
        return preparation.method(None, sdk)
    require(
        entry.startswith(b"100644 blob ") and entry.endswith(b"\t" + path.encode() + b"\0"),
        "non-regular preparation marker",
    )
    return preparation.method(digest(stored(source, path)), sdk)


def visible(files, arm):
    return {k: v for k, v in files.items() if arm != "A" or not k.startswith(SKILLS)}


def training(files):
    return {k: v for k, v in files.items() if k in ENTRY or k.startswith(SKILLS)}


def brief(source, task, arm):
    parts = [stored(source, "docs/trials/briefs/" + task + ".md")]
    if task not in RECORDS:
        parts.append(stored(source, "docs/trials/general-assignment.md"))
    if task == "AI08" and arm == "C":
        parts.append(stored(source, "docs/trials/briefs/AI08-C.md"))
    value = b"\n".join(parts)
    require(digest(value) == MATERIAL["tasks"][task]["publicSha256"][arm], "wrong public task")
    return value


def common(doc):
    fields(doc, "format protocol chart createdAtNs group source cells")
    require(
        doc["format"] == "proven.study.schedule.v1"
        and doc["group"] == "benchmark"
        and natural(doc["createdAtNs"], 1) <= time.time_ns(),
        "not a frozen benchmark",
    )
    spec = doc["protocol"]
    same(spec["budget"], BUDGET, "budget changed")
    chart = protocol.chart(spec)
    same(doc["chart"], chart, "different order or paired inputs")
    require(doc["cells"].keys() == {c["id"] for c in chart["order"]}, "missing cells")
    first = doc["cells"][chart["order"][0]["id"]]
    source = pin(doc["source"], 40)
    require(
        digest(stored(source, "tests/trials/protocol.py")) == PROTOCOL
        and digest(stored(source, "tests/trials/isolation.py")) == ISOLATION
        and digest(stored(source, "tests/trials/frozen/manifest.json")) == MATERIALS,
        "different trial controller dependencies",
    )
    client = dict(first["client"])
    for key in ("permissions", "pack"):
        client.pop(key)
    fields(client, "format model reasoning binary link host version")
    require(
        client["format"] == "proven.model-session.v1"
        and client["model"] == "gpt-6.3-astra"
        and client["reasoning"] == "high"
        and text(client["version"])
        and all(pin(client[k]) for k in ("binary", "link", "host")),
        "different client or model",
    )
    sdk = first["sdk"]
    require(
        sdk["format"] == "proven.operator.sdk.v1"
        and sdk["signed"] is True
        and sdk["release"]["format"] == "proven.operator.release.v1"
        and sdk["intentSha256"] == MATERIAL["intentSha256"]
        and pin(sdk["identity"]["revision"], 40)
        and all(
            pin(sdk[k])
            for k in (
                "cliSha256",
                "compilerSha256",
                "operatorSha256",
                "sdkLockSha256",
                "archiveSha256",
            )
        )
        and pin(sdk["release"]["manifestSha256"])
        and pin(sdk["release"]["bundleSha256"]),
        "wrong release",
    )
    revision = git("rev-parse", source + "^{tree}").decode().strip()
    same(
        spec["fixed"],
        {
            "controller": identity({"source": source, "tree": revision}),
            "model": client["model"],
            "reasoning": client["reasoning"],
            "client": identity(client),
            "sdk": identity(sdk),
            "permissions": identity(ACCESS),
            "protocol": PROTOCOL,
            "interruptionRules": digest(stored(source, "docs/trials/experiment.md")),
        },
        "fixed conditions differ",
    )
    return client, sdk


def authorization(doc, prepared, task, originals, approval, sdk, reviews):
    cfg = doc["cells"][task + "-A"]
    source = doc["source"]
    if task in WRITTEN:
        return {}
    prior = prepared / "prior"
    plan = read(prior / "plan.json", cfg["planSha256"], True)
    target = local(ROOT, cfg["approvalPath"])
    require(
        target.is_relative_to(ROOT / "docs/trials") and target.name == task,
        "registration path",
    )
    location = target.relative_to(ROOT).as_posix()
    row = approval["tasks"][task]
    require(
        row["planSha256"] == cfg["planSha256"]
        and approval["format"] == "proven.approved.study.v1"
        and digest(stored(source, location.rsplit("/", 1)[0] + "/reviews.json")) == reviews
        and plan["format"] == "proven.judging.plan.v1"
        and plan["assessment"] == "NOT_ASSESSED"
        and plan["session"] is None
        and plan["grant"] is None
        and plan["task"] == task
        and plan["project"] == cfg["project"]
        and plan["sdkSha256"] == identity(sdk)
        and plan["mode"]
        == ("supplied" if task in {"AI04", "AI05", "AI08", "AI10"} else "development")
        and plan["developmentOnly"] is (plan["mode"] == "development")
        and natural(plan["frozenAtNs"], 1) < doc["createdAtNs"],
        "missing pre-start scope or registration",
    )
    frozen = read(prepared / "frozen/freeze.json", plan["freezeSha256"], True)
    require(
        frozen["task"] == task
        and frozen["sdkSha256"] == identity(sdk)
        and frozen["frozenAtNs"] <= plan["frozenAtNs"]
        and frozen["inputs"] == originals,
        "different pre-start freeze",
    )
    for name, key in (
        ("plan.json", "planSha256"),
        ("scope/scope.json", "scopeSha256"),
        ("review/review.json", "reviewSha256"),
    ):
        expected = cfg[key] if key == "planSha256" else plan[key]
        require(
            sha(prior / name) == digest(stored(source, location + "/" + name)) == expected,
            "different protected registration",
        )
    return {
        "approvalPath": location,
        "planSha256": cfg["planSha256"],
        **{key: plan[key] for key in ("freezeSha256", "reviewSha256", "scopeSha256")},
    }


def validate(schedule, expected, prepared):
    doc = read(schedule, expected, True)
    client, sdk = common(doc)
    source = doc["source"]
    method = preparation_method(source, sdk)
    meta = read(prepared / "proposals.json", canonical=True)
    require(
        meta["group"] == "benchmark"
        and meta["sdkSha256"] == identity(sdk)
        and meta["inputs"].keys() == set(protocol.TASKS),
        "unrelated staging",
    )
    review_pin = doc["protocol"]["tasks"]["AI01"]["review"]
    registration = doc["cells"]["AI01-A"]["approvalPath"]
    registered = local(ROOT, registration).parent / "reviews.json"
    reviews = decode(stored(source, registered.relative_to(ROOT).as_posix()), True)
    require(
        identity(reviews) == pin(review_pin)
        and reviews["proposalsSha256"] == identity(meta)
        and reviews["tasks"].keys() == set(protocol.TASKS) - WRITTEN,
        "different campaign or approval set",
    )
    docs = {Path(key).name: stored(source, key).decode() for key in DOCS}
    env = stored(source, "docs/trials/environment.md")
    packs = {}
    seen = set()
    shared = None
    for task in protocol.TASKS:
        area = prepared / task
        original = tree(area / "oracle")
        details = MATERIAL["tasks"][task]
        base = sub(original, "base/")
        require(
            original["evidence/materials.json"] == MATERIALS
            and original["intent.md"] == MATERIAL["intentSha256"]
            and original["brief.md"] == details["publicSha256"]["A"]
            and original["sdk.json"] == identity(sdk)
            and bool(base) == (details["start"] == "supplied"),
            "wrong staged material",
        )
        for key, value in sub(MATERIAL["fixtures"], task + "/").items():
            name = key if key in {"criteria.json", "checks.json"} else "evidence/" + key
            require(original[name] == value, "wrong task fixture")
        approved = authorization(doc, area, task, original, reviews, sdk, review_pin)
        mode = "starter" if task in WRITTEN else "operator"
        for arm in protocol.ARMS:
            identifier = task + "-" + arm
            cfg = doc["cells"][identifier]
            trial = pin(cfg["trial"], 32)
            require(trial not in seen, "reused client ID")
            seen.add(trial)
            pack = read(schedule.parent / "packs" / (identifier + ".json"), canonical=True)
            fields(pack, "instructions application docs prompt")
            if base or task not in WRITTEN:
                pinned = training(base or sub(original, "training/"))
                supplied = fingerprint(pack["instructions"])
                same(supplied, visible(pinned, arm), "skill visibility or instructions changed")
                if arm == "B" and shared is None:
                    shared = pack["instructions"]
                    require(
                        shared["AGENTS.md"] == shared["CLAUDE.md"]
                        and all(any(k.startswith(prefix) for k in shared) for prefix in SKILLS),
                        "missing instructions or skills",
                    )
            if shared is not None:
                same(pack["instructions"], visible(shared, arm), "unmatched installed instructions")
            message = (
                brief(source, task, arm).decode().rstrip()
                + "\n\n"
                + env.decode().strip()
                + "\n\nActive time limit in seconds: 9000.\n"
            )
            require(
                pack["docs"] == docs
                and pack["prompt"] == message
                and fingerprint(pack["application"]) == base,
                "unmatched prompt, documentation or source",
            )
            extra = {"warmup": True, **method} if method else {}
            if task in {"AI02", "AI04", "AI06"}:
                extra["predecessor"] = doc["cells"][task + "-A"]["predecessor"]
                predecessor = fields(extra["predecessor"], "format files prefixes shape guard")
                require(
                    predecessor["format"] == "proven.trials.predecessor.v1"
                    and predecessor["files"] == base,
                    "different predecessor snapshot",
                )
            same(
                cfg,
                {
                    **approved,
                    **extra,
                    "format": "proven.study.cell.v1",
                    "task": task,
                    "project": details["project"],
                    "arm": arm,
                    "trial": trial,
                    "start": "supplied" if base else "empty",
                    "profile": mode,
                    "commandSeconds": 5400,
                    "budget": BUDGET,
                    "sdk": sdk,
                    "client": {**client, "permissions": ACCESS[arm], "pack": identity(pack)},
                    "source": source,
                    "protocolSha256": doc["chart"]["protocolSha256"],
                },
                "changed assignment " + identifier,
            )
            packs[identifier] = pack
        row = {
            "brief": original["brief.md"],
            "oracle": identity(original),
            "initial": identity(base),
            "criteria": original["evidence/rubric.json" if task in WRITTEN else "criteria.json"],
            "policy": identity({"mode": mode, "authorization": approved}),
            "cache": identity(
                {"sdk": identity(sdk), "userCache": "empty", "job": "new-github-hosted-x64", **method}
            ),
            "instructions": identity(
                {
                    "docs": docs,
                    "common": visible(shared, "A"),
                    "environment": digest(env),
                }
            ),
            "review": review_pin,
        }
        same(doc["protocol"]["tasks"][task], row, "different matched inputs " + task)
    return doc, packs


def dispatch(root, document, tickets):
    """Match the exact issued contiguous slices. Git overlays have a single allowed path."""
    require(type(tickets) is list, "expected ordered tickets")
    source = document["source"]
    order = document["chart"]["order"]
    chosen = {}
    previous = None
    controls = set()
    for ref in tickets:
        ticket = fields(linked(root, ref, True), "control assignment sha256")
        control = pin(ticket["control"], 40)
        assignment = fields(ticket["assignment"], "format source trials")
        count = len(assignment["trials"])
        batch = order[len(chosen) : len(chosen) + count]
        expected = {c["id"]: document["cells"][c["id"]] for c in batch}
        require(
            1 <= count <= 8
            and len(batch) == count
            and control not in controls
            and assignment["format"] == "proven.trials.v1"
            and assignment["source"] == source
            and ticket["sha256"] == identity(assignment)
            and stored(control, POLICY) == encode(assignment)
            and git(
                "diff-tree",
                "-r",
                "--no-renames",
                "--no-commit-id",
                "--name-status",
                source,
                control,
            )
            == ("A\t" + POLICY + "\n").encode(),
            "unrelated, substituted or repeated control",
        )
        parents = git("show", "-s", "--format=%P", control).decode().split()
        require(
            parents
            and parents[-1] == source
            and len(parents) in (1, 2)
            and (not previous or previous == parents[0]),
            "broken batch history",
        )
        same(
            assignment["trials"],
            {v["trial"]: v for v in expected.values()},
            "out-of-order batch, missing cell or reassignment",
        )
        chosen.update({name: control for name in expected})
        controls.add(control)
        previous = control
    return chosen
