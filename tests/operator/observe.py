"""Independent installed-SDK grant observer. Only in an isolated offline guest.

The operator supplies the pinned, pre-reviewed application and evidence.
These tests make no approval decisions, never edit the primary source and
do not launch a candidate. The two read-only CLI queries must use the
actual pinned checker. Every other case must show no child launches.
"""

from __future__ import annotations

import argparse
import os
import re
import signal
import subprocess
import sys
import time
import traceback
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from common import (
    compact,
    digest,
    direct,
    distinct,
    path,
    pin,
    put,
    read,
    require,
    save,
    sha,
    tree,
)

STRACE = Path("/usr/bin/strace")
ENV = {"LANG": "C.UTF-8", "LC_ALL": "C.UTF-8", "PATH": "/usr/bin:/bin"}


def launches(file):
    events = []
    pending = {}
    for line in direct(file).read_text().splitlines():
        match = re.fullmatch(r"\s*(\d+)\s+(.*)", line)
        require(match, "unknown trace prefix")
        pid, event = match.groups()
        if event.startswith(("--- ", "+++ ")):
            continue
        if event.endswith("<unfinished ...>"):
            require(pid not in pending, "overlapping launch")
            pending[pid] = event.removesuffix("<unfinished ...>")
            continue
        if event.startswith("<... exec"):
            require(pid in pending and " resumed>" in event, "unmatched event")
            event = pending.pop(pid) + event.split(" resumed>", 1)[1]
        match = re.fullmatch(r'execve(?:at\([^,]*, |\()"([^"\\]*)".*\)\s+=\s+(-?[0-9]+)(?: .*)?', event)
        require(match and match[2] == "0", f"unknown or failed launch {event}")
        events.append({"pid": int(pid), "path": match[1]})
    require(not pending and events, "incomplete launch trace")
    return events


def capture(directory, name, argv, expected, *, grant=None, code=None, display=False):
    root = directory / name
    root.mkdir(mode=0o700)
    env = ENV.copy()
    if grant:
        env.update(
            PROVEN_AUTHORITY=str(grant["authority"]), PROVEN_AUTHORITY_SHA256=grant["authoritySha256"]
        )
    command = [str(arg) for arg in argv]
    trace = root / "exec.trace"
    launch = [
        str(STRACE),
        "-f",
        "--seccomp-bpf",
        "-qq",
        "-s",
        "512",
        "-e",
        "trace=execve,execveat",
        "-o",
        str(trace),
        *command,
    ]
    request = {
        "argv": launch,
        "cwd": str(directory),
        "expected": expected,
        "code": code,
        "checkerExpected": display,
        "authoritySha256": grant["authoritySha256"] if grant else None,
    }
    save(root / "request.json", request)
    start = time.monotonic_ns()
    with (
        (root / "stdout").open("xb") as out,
        (root / "stderr").open("xb") as err,
        subprocess.Popen(
            launch,
            env=env,
            cwd=directory,
            stdin=subprocess.DEVNULL,
            stdout=out,
            stderr=err,
            start_new_session=True,
        ) as job,
    ):
        try:
            status = job.wait(timeout=600)
        except BaseException:
            if job.poll() is None:
                os.killpg(job.pid, signal.SIGKILL)
            raise
    end = time.monotonic_ns()
    save(
        root / "result.json", {"status": status, "clock": "CLOCK_MONOTONIC", "startNs": start, "endNs": end}
    )
    events = launches(trace)
    save(root / "children.json", events)
    require(
        events[0]["path"] == command[0] and len(events) == 1 + int(display),
        f"{name} unexpected child execution",
    )
    if display:
        require(
            re.fullmatch(r"/proc/self/fd/\d+", events[1]["path"]),
            "checker must execute via its measured descriptor",
        )
    response = read(root / "stdout")
    require(
        response["schemaVersion"] == 1 and response["exit"] == status == expected,
        f"{name} expected {expected}, observed {status}",
    )
    if code:
        require(
            response["diagnostics"]
            and all(
                d["exit"] == expected and d["code"] == code and d["phase"] == "policy"
                for d in response["diagnostics"]
            ),
            f"{name} unexpected rejection",
        )
        require(response.get("grant") is None, f"{name} authorization despite rejection")
    else:
        require(not response["diagnostics"], f"{name} unexpected diagnostics")
    return response


def identity(args):
    return {
        "operatorSha256": sha(args.operator),
        "cliSha256": sha(args.sdk / "bin/proven"),
        "sdkLockSha256": sha(args.sdk / "sdk.lock.json"),
        "straceSha256": sha(STRACE),
        "scope": tree(args.scope),
        "review": tree(args.review),
        "app": tree(args.app, skip=("out", ".git")),
        "controller": {name: sha(HERE / name) for name in ("common.py", "observe.py")},
    }


def checker(args, document, plan, label):
    token = document["data"]["request"]
    require(isinstance(token, str) and token.isdecimal(), "missing checker challenge")
    source = args.out / "private/checker/requests" / token
    files = tree(source)
    raw = direct(source / "stdin").read_bytes()
    final = read(source / "final.json")
    process = read(source / "process.json")
    session = read(source / "session.json")
    challenge = session["challenge"]
    require(
        session["stage"] == "display"
        and session["version"] == 1
        and challenge["request"] == int(token)
        and challenge["nonce"] > 0
        and session["checker"]["elf"] == plan["bundleFiles"]["checker/program"]
        and session["checker"]["binding"] == plan["bundleFiles"]["checker/binding.json"]
        and final["challenge"] == challenge
        and final["status"] == "consumed"
        and final["failure"] is None
        and final["files"] == {k: v for k, v in files.items() if k != "final.json"}
        and process["sent"] == len(raw)
        and process["exit"] == 0
        and process["signal"] is None
        and process["failure"] is None
        and (source / "stderr").read_bytes() == b""
        and (source / "stdout").read_bytes() == f"1 2 {challenge['nonce']} {token} 0\n".encode(),
        "missing or contradictory checker execution",
    )
    for member in files:
        put(args.evidence / label / "checker" / member, direct(source / member).read_bytes())
    return token


def bound_grant(args, scope, result, source):
    grant = result["grant"]
    control = args.out / "authority.json"
    frozen = args.out / "authority.sha256"
    root = args.out / "bundle"
    require(
        result["decision"] == "ISSUED"
        and not grant["reused"]
        and grant["authority"] == str(control)
        and grant["authoritySha256"] == sha(control) == frozen.read_text().strip(),
        "unrelated or absent operator grant",
    )
    plan = read(control, grant["authoritySha256"])
    files = tree(root)
    registry = read(args.sdk / "share/projects.json")
    sdk = tree(args.sdk / "share")
    require(all(files.get(name) == pin for name, pin in sdk.items()), "changed installed policy")
    additional = scope["files"]
    require(
        not (sdk.keys() & additional.keys()) and all(files.get(k) == v for k, v in additional.items()),
        "changed or overlapping extension policy",
    )
    entry = read(root / "operator/issuance.json")
    rule = read(root / scope["rules"])
    draft = scope["kind"] == "development"
    if not draft:
        require(
            files.keys() == sdk.keys() | additional.keys() | {"operator/issuance.json"},
            "unapproved operator file",
        )
    else:
        require(
            rule["required"] == []
            and not rule["b15"]
            and not rule.get("operator")
            and tree(root / rule["baseline"]) == source
            and set(scope["mcp"]) <= {"check"},
            "draft grant can claim reviewed status",
        )
    expected = {
        "schemaVersion": 1,
        "application": str(args.app),
        "private": str(args.out / "private"),
        "bundle": str(root),
        "bundleFiles": files,
        "rules": scope["rules"],
        "reviewed": source,
        "revision": registry["revision"],
        "image": registry["image"],
        "cliSha256": scope["cliSha256"],
        "mcp": scope["mcp"],
        "timeoutSeconds": scope["timeoutSeconds"],
        "active": True,
        "prepared": None,
        "developmentOnly": draft,
    }
    subject = digest(
        compact(
            [scope["project"], scope["profile"], source, files, registry["revision"], scope["cliSha256"]]
        )
    )
    require(
        compact(plan) == compact(expected)
        and grant["sourceId"] == subject
        and grant["developmentOnly"] == draft
        and entry["scopeSha256"] == result["scopeSha256"] == sha(args.scope / "scope.json")
        and entry["reviewSha256"] == args.review_sha256
        and entry["intentSha256"] == scope["intentSha256"]
        and entry["operatorSha256"] == args.operator_sha256
        and entry["ownerScope"] == "INTENT_ONLY",
        "wrong source, SDK, grant or review binding",
    )
    save(
        args.evidence / "authority.observed.json",
        {"plan": plan, "marker": entry, "digest": grant["authoritySha256"]},
    )
    return grant, plan, rule


def flipped(value):
    pin(value)
    return ("0" if value[0] != "0" else "1") + value[1:]


def observed_operations(app):
    import tomllib

    with direct(app / "api.toml").open("rb") as src:
        api = tomllib.load(src)
    catalogue = read(app / "policy/catalogue.json")
    keys = sorted(set(api["route"]) | {"openapi"})
    require(keys == sorted(catalogue["properties"]), "catalogue and routes disagree")
    return keys, sorted((op, p) for op, props in catalogue["properties"].items() for p in props)


def check_messages(docs, source, operations, pairs, rule, grant, args):
    describe, contracts = docs
    require(
        all(
            v["result"] == "READ"
            and v["projectId"] == grant["project"]
            and v["snapshot"] == grant["sourceId"]
            and v["runId"] is None
            and v["proof"] is None
            and v["complete"] is None
            for v in docs
        ),
        "incorrect project or proof claim",
    )
    expected = {
        "operations": operations,
        "paths": sorted(source),
        "writable": sorted(rule["writable"]),
        "capabilities": sorted(read(args.scope / "scope.json")["mcp"]),
    }
    require(
        describe["description"] == expected
        and describe["command"] == "describe"
        and contracts["command"] == "contracts",
        "different read capability, operation or source inventory",
    )
    items = contracts["contracts"]
    claims = read(args.out / "bundle" / rule["claims"])["properties"]
    require(
        sorted((i["operationId"], i["propertyId"]) for i in items)
        == pairs
        == sorted((i["operationId"], i["propertyId"]) for i in claims),
        "missing or duplicate property",
    )
    for item in items:
        key = (item["operationId"], item["propertyId"])
        (claim,) = [i for i in claims if (i["operationId"], i["propertyId"]) == key]
        raw = direct(args.out / "bundle" / claim["source"]).read_bytes().decode()
        anchor = claim["anchor"]
        require(anchor and raw.count(anchor) == 1, "ambiguous clause anchor")
        body = raw[raw.index(anchor) :].split("\n\n", 1)[0].rstrip()
        require(
            body == item["formula"]
            and body
            and digest(body.encode()) == item["sha256"]
            and item["assumptions"] == claim["assumptions"]
            and rule["claims"] in item["dependencies"]
            and "framework/specs/Generality.antt" in item["dependencies"],
            "incomplete clause, dependency or assumption binding",
        )


def exercise(args):
    before = identity(args)
    scope = read(args.scope / "scope.json")
    review = read(args.review / "review.json", args.review_sha256)
    require(
        before["operatorSha256"] == args.operator_sha256
        and before["cliSha256"] == scope["cliSha256"]
        and before["sdkLockSha256"] == scope["sdkLockSha256"]
        and before["straceSha256"] == args.strace_sha256
        and review["scopeSha256"] == before["scope"]["scope.json"]
        and review["projectPath"] == str(args.app),
        "unrecognized SDK, operator, review, application path or strace",
    )
    require(not os.path.lexists(args.out), "issuance path must be fresh")
    save(args.evidence / "before.json", before)
    source = tree(args.app, skip=("out", ".git"))
    operations, pairs = observed_operations(args.app)
    scratch = args.evidence / "fixtures"
    scratch.mkdir(mode=0o700)
    copy = scratch / "invalid"
    for name in source:
        put(copy / name, direct(args.app / name).read_bytes())
    save(copy / "policy/self-approval.json", {"unauthorized": True})
    changed = scratch / "scope"
    save(changed / "scope.json", {**scope, "mcp": ["dev"]})

    def command(
        *, issue=False, app=args.app, review=args.review, scope=args.scope, review_pin=args.review_sha256
    ):
        common = [
            args.operator,
            "issue" if issue else "inspect",
            "--sdk",
            args.sdk,
            "--scope",
            scope,
            "--app",
            app,
            "--json",
        ]
        if issue:
            return [*common, "--review", review, "--review-sha256", review_pin, "--out", args.out]
        return common

    controls = {
        "changed-review": ("REVIEW_PIN", command(issue=True, review_pin=flipped(args.review_sha256))),
        "overlap": ("OVERLAP", command(issue=True, review=args.app / ".local-review")),
        "foreign-project": ("REVIEW_SCOPE", command(issue=True, app=copy)),
        "changed-scope": ("REVIEW_SCOPE", command(issue=True, scope=changed)),
        "forbidden-capability": ("CAPABILITY", command(scope=changed)),
        "self-approval": ("PROTECTED_EDIT", command(app=copy)),
    }
    for label, (reason, cmd) in controls.items():
        capture(args.evidence, label, cmd, 3, code=reason)
        require(not os.path.lexists(args.out), "issuance despite rejection")
    inspection = capture(args.evidence, "inspect", command(), 0)
    detail = inspection["summary"]
    require(
        inspection["decision"] == "INSPECTED"
        and inspection["grant"] is None
        and not os.path.lexists(args.out)
        and detail["sourceFiles"] == source
        and detail["ownerReview"] == "NOT_ASSESSED"
        and detail["permissions"] == scope["editable"]
        and detail["mcp"] == scope["mcp"]
        and sorted(i["operationId"] for i in detail["operations"]) == operations,
        "inaccurate or authorizing inspection",
    )
    result = capture(args.evidence, "issue", command(issue=True), 0)
    require(result["summary"] == {**detail, "ownerReview": "INTENT_ONLY"}, "different reviewed snapshot")
    grant, plan, rule = bound_grant(args, scope, result, source)
    require(
        sha(args.out / "bundle" / rule["reference"]) == detail["openapiSha256"],
        "different reviewed OpenAPI",
    )

    def cli(*command):
        return [args.sdk / "bin/proven", *command, "--app", args.app, "--json"]

    wrong = {**grant, "authoritySha256": flipped(grant["authoritySha256"])}
    capture(args.evidence, "changed-authority", cli("describe"), 3, grant=wrong, code="GRANT_DRIFT")
    if grant["developmentOnly"]:
        capture(args.evidence, "no-strict", cli("prove", "--strict"), 3, grant=grant, code="REVIEW_PENDING")
    docs = []
    tokens = []
    for label in ("describe", "contracts"):
        document = capture(args.evidence, label, cli(label), 0, grant=grant, display=True)
        tokens.append(checker(args, document, plan, label))
        docs.append(document)
    require(len(set(tokens)) == len(tokens), "reused checker challenge")
    check_messages(docs, source, operations, pairs, rule, grant, args)
    state = tree(args.out)
    repeated = capture(args.evidence, "reuse", command(issue=True), 0)
    require(
        repeated == {**result, "grant": {**grant, "reused": True}} and tree(args.out) == state,
        "grant or history replaced",
    )
    require(identity(args) == before, "operator input changed during observation")
    return {
        "decision": "OBSERVED",
        "authoritySha256": grant["authoritySha256"],
        "sourceId": grant["sourceId"],
        "scopeSha256": review["scopeSha256"],
        "reviewSha256": args.review_sha256,
        "checkerRequests": tokens,
        "operations": operations,
        "claims": pairs,
        "developmentOnly": grant["developmentOnly"],
        "proof": "NOT_ASSESSED",
        "logs": tree(args.evidence),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for k in ("sdk", "scope", "app", "review", "operator", "out", "evidence"):
        parser.add_argument("--" + k, required=True, type=path)
    for k in ("operator-sha256", "review-sha256", "strace-sha256"):
        parser.add_argument("--" + k, required=True, type=pin)
    args = parser.parse_args()
    devices = [
        line.partition(":")[0].strip() for line in Path("/proc/net/dev").read_text().splitlines()[2:]
    ]
    require(
        os.geteuid() != 0 and os.uname().machine == "x86_64" and devices == ["lo"],
        "run only as a non-root account in the offline x86_64 guest",
    )
    os.umask(0o077)
    distinct(args.scope, args.sdk, args.app, args.review, args.out, args.evidence)
    distinct(args.scope, args.operator, args.app, args.review, args.out, args.evidence)
    direct(args.out.parent, True)
    direct(args.evidence.parent, True)
    args.evidence.mkdir(mode=0o700)
    try:
        summary = exercise(args)
        save(args.evidence / "summary.json", summary)
        print(compact({k: v for k, v in summary.items() if k != "logs"}).decode())
    except BaseException:
        put(args.evidence / "failure.log", traceback.format_exc().encode())
        raise


if __name__ == "__main__":
    main()
