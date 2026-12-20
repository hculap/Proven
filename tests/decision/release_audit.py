"""Independent, data-only stage 5 and 6 observer. Never issues a decision."""

import os
import re
from pathlib import Path

from toolchain.adjudication import observations, sources
from toolchain.trials.channel import digest, identity, require
from toolchain.trials.judge.records import (
    checksum,
    decode,
    direct,
    encode,
    exact,
    read,
    sha,
    sub,
    tree,
)

REPO = Path(__file__).absolute().parents[2]
PHASES = ("opening", "missing", "swapped", "lost", "restored")
PURPOSE = "DISPOSABLE_NON_RELEASE_ONLY"
PROGRAM = "3b0ffaabd60cdbb66aa0def4d96b815650fa8d86da44e462467de32f7946ae43"
PIN = {
    "binding": "1170982cdc6e0d8db52655896fd5e1d144de6f658aa8c07fe70d566b0569eb67",
    "compiler": "f33002fbf311d44a0c1d4df229dbcbed5bdb06e401a992fb12f615fdc35747e0",
    "verdictAction": "b09ee8b3a982420f33e34f14d1800fe471075d61d027858b593af581e1c95943",
    "publishAction": "69e167c7e6e3cd49a8ff912f09518c4d47229d636643aadc52beb9af77bc4bdb",
    "elf": "c03208a2e5f3e77d53b816fb546c696f21be060dbebe512fa7d1609ead449a5d",
}
FAULTS = {
    "missing": b"checker must have a direct absolute path\n",
    "swapped": b"checker identity differs from the verified publication\n",
    "lost": b"missing checker trace file\n",
}
TRACE = {
    "session.json",
    "invocation.json",
    "identities.json",
    "process.json",
    "stdin",
    "stdout",
    "stderr",
}
SUBJECT = {8: "probe", 13: "extension", 14: "reproduction", 114: "replay"}
STAGE = {"native": "nativeRelease", "public": "publicRelease"}
SUPPLEMENTS = {"SDK": 6, "U": 4, "AG": 6, "AIV": 6, "AI": 10, "SI": 5}


def archive_member(name):
    """Only specific non-issuing test records can cross the private worker boundary."""
    parts = name.split("/")
    if len(parts) == 1:
        return name in {
            "host.log",
            "checker.log",
            "acceptance.lock.json",
            "true.header",
            "host.json",
            "sources.json",
            "observation.json",
        }
    kind, rest = parts[0], "/".join(parts[1:])
    if kind == "inventories":
        return rest in {k + ".json" for k in sources.ROLES}
    if kind == "strict":
        return rest in {
            k + ext for k in sources.ROLES for ext in (".capture", ".receipt")
        }
    if kind == "reservations":
        if rest == "format.json" or re.fullmatch(r"ids/[1-9][0-9]{0,19}", rest):
            return True
        return bool(
            len(parts) == 4
            and parts[1] == "requests"
            and re.fullmatch(r"[1-9][0-9]{0,19}", parts[2])
            and parts[3] in TRACE | {"final.json", "lost-stdout"}
        )
    if kind != "controls" or len(parts) < 3 or parts[1] not in PHASES:
        return False
    phase, member = parts[1], "/".join(parts[2:])
    if member in {
        "before.json",
        "after.json",
        "request.json",
        "wrapper.json",
        "output.json",
        "mount.log",
        "log/process.json",
        "log/guest.json",
        "log/end.json",
        "log/stdout",
        "log/stderr",
    }:
        return True
    if member == "log/loss.json":
        return phase == "lost"
    # Keep forensic hashes and raw non-report fragments even on an unexpected success.
    # The outcome verifier separately rejects them on each refusal path.
    return member in {
        "views.json",
        "fragments/release/checker/receipt.json",
        "fragments/release/lineage.json",
    } or bool(re.fullmatch(r"fragments/release/roles/[1-9][0-9]{0,19}[.]json", member))


def same(actual, expected, why):
    require(encode(actual) == encode(expected), why)


def positive(number):
    return type(number) is int and 0 < number < 2**64


def vector(scope):
    tasks = [(n, f"T{n:02}") for n in range(1, 15)] + [(114, "T14-replay")]
    require(scope in STAGE, "unknown release scope")
    tasks.extend((100 + n, f"G{n}") for n in range(1, 7 if scope == "native" else 10))
    if scope == "public":
        for tag, start, count in (("SDK", 200, 6), ("AG", 300, 6), ("SI", 400, 5)):
            tasks.extend((start + n, f"{tag}{n:02}") for n in range(1, count + 1))
    return dict(tasks)


def subject_files(pkg, assignment):
    roots, ledgers = observations.inventory(pkg, assignment)
    require(
        {k: identity(v) for k, v in ledgers.items()}
        == assignment["audit"]["inventories"],
        "different sealed application inputs",
    )
    previous = {}
    for kind in sources.ROLES:
        row = roots[kind]
        request = row["receipt"]["challenge"]["request"]
        folder = f"acceptance/{request}/"
        expected = ledgers[kind][folder + "invocation.json"]
        require(
            row["receipt"]["invocation"] == expected
            and row["receipt"]["stage"] == "strict"
            and ledgers[kind][folder + "final.json"] == row["receipt"]["record"]
            and ledgers[kind][folder + "receipt.json"]
            == sha(pkg / "strict" / f"{kind}.receipt")
            and row["receipt"] == read(pkg / "strict" / f"{kind}.receipt"),
            "unbound prior strict receipt",
        )
        previous[kind] = read(pkg / "strict" / f"{kind}.capture", expected)
        live = previous[kind]["observed"]["report"]["live"]
        spec = assignment["roles"][kind]
        require(
            live["scope"]["project"] == "inventory"
            and live["scope"]["profile"]
            == ("extension" if kind in sources.TRIALS else "base")
            and live["scope"]["run"] == spec["runId"]
            and live["scope"]["revision"] == spec["commit"]
            and live["seal"]["elf"] == row["elfSha256"]
            and previous[kind]["authority"]["stage"] == "strict",
            "wrong strict subject",
        )
    return previous, observations.layout(ledgers, assignment["docket"]["files"])


def expected_claim(dossier, prior):
    scope = dossier["mode"]
    base = prior["base"]
    stage = STAGE[scope]
    docket = dossier["docket"]
    pin = docket["sha256"]
    decision = decode(docket["files"]["docket.json"].encode())
    action = {"primary": "service", "caller": PROGRAM, "command": pin}
    authority = dict(base["authority"], stage=stage, action=action)
    proposal = dict(base["proposal"], stage=stage, action=action)
    roles = vector(scope)
    extra = authority["baseline"]["extra"]
    checks = base["observed"]["report"]["checks"]
    bindings = base["trusted"]["links"]
    require(
        bindings["subjects"]["profile"] == "b15"
        and all(positive(key) and key > 1000 for key in extra)
        and len(set(extra)) == len(extra)
        and [r["key"] for r in checks] == [*range(1, 13), *extra]
        and [r["key"] for r in bindings["traces"]] == [*range(1, 13), *extra],
        "incorrect prior role schedule",
    )
    originals = {
        c["key"]: [t, c] for t, c in zip(bindings["traces"], checks, strict=True)
    }
    linked = {k: v["observed"]["report"]["live"] for k, v in prior.items()}
    linked["probe"] = bindings["subjects"]["subjects"]["probe"]
    parent = linked["base"]
    observations_by_key = {}
    traces, assessments = [], []
    for key in [*roles, *extra]:
        role = SUBJECT.get(key, "base")
        subject = linked[role]
        old = originals.get(key)
        measure = {
            "key": key,
            "parent": parent,
            "subject": subject,
            "payload": subject["seal"]["elf"],
            "passed": True,
            "full": True,
            "executed": True,
            "log": old[0]["digest"] if old else None,
        }
        if old is not None:
            same(old[1], measure, "changed B15 observation or probe")
        review = [roles[key], decision["records"][roles[key]]] if key in roles else None
        row = {
            "format": "proven.release.role.v1",
            "stage": stage,
            "key": key,
            "docketSha256": pin,
            "parent": parent,
            "subject": subject,
            "payload": subject["seal"]["elf"],
            "review": review,
            "b15": old,
            "measured": measure,
            "measurements": decision["inputs"],
        }
        name = f"release/roles/{key}.json"
        observations_by_key[name] = identity(row)
        traces.append({"key": key, "digest": identity(row)})
        assessments.append(dict(measure, log=identity(row)))
    release = {
        "profile": "release",
        "subjects": {k: v for k, v in linked.items() if k != "base"},
    }
    trusted = dict(
        base["trusted"], links=dict(bindings, traces=traces, subjects=release)
    )
    observed = dict(
        base["observed"], report=dict(base["observed"]["report"], checks=assessments)
    )
    return {
        "authority": authority,
        "proposal": proposal,
        "trusted": trusted,
        "observed": observed,
    }, observations_by_key


def wire(claim, challenge):
    """Expand the protocol-v1 positive grammar from the authenticated B15 claim."""
    authority = claim["authority"]
    context = authority["live"]
    baseline = authority["baseline"]
    trust = baseline["trust"]
    proof = claim["trusted"]["proof"]
    links = claim["trusted"]["links"]
    base = claim["observed"]["report"]["live"]
    proposal = claim["proposal"]
    require(
        authority["active"] is True
        and authority["isolated"] is True
        and authority["grant"] == trust
        and trust["checker"] == PIN["binding"]
        and trust["scheme"] == "b15"
        and trust["transport"] == "native"
        and trust["overlay"] == "frozen"
        and not baseline["insertions"]
        and authority["reviewed"] == proposal["scope"] == context == base["scope"]
        and authority["rights"] == proposal["effects"]
        and baseline == proposal["measured"]
        and proof["seal"] == base["seal"],
        "untrusted primary release grant",
    )
    table = {}

    def tok(name, value):
        require(type(value) is str and value, "missing typed identity")
        return table.setdefault((name, value), len(table) + 1)

    def scoped(c):
        return [
            tok("project", c["project"]),
            tok("profile", c["profile"]),
            tok("input", c["inputs"]),
            tok("revision", c["revision"]),
            tok("run", c["run"]),
        ]

    def sealed(c):
        require(
            c["elf"] == c["publishedBytes"] == c["verdictBytes"],
            "different publication",
        )
        return [
            tok("verdict", c["verdict"]),
            tok("publication", c["publication"]),
            *([tok("executable", c["elf"])] * 3),
        ]

    def bound(c):
        return scoped(c["scope"]) + sealed(c["seal"])

    names = sorted(baseline["classes"])
    for name in names:
        tok("object", name)
    access = [None, "read", "execute", "body", "proof", "test", "approvedDeclaration"]
    trusted = [
        tok(k, trust[k])
        for k in (
            "project",
            "profile",
            "policy",
            "specification",
            "permissions",
            "roots",
            "checker",
        )
    ] + [2, 1, 1]
    nodes = []
    for n in baseline["protected"]:
        nodes.append(
            [
                tok("item", n["key"]),
                {"proof": 1, "structural": 2}[n["role"]],
                tok("operation", n["operation"]),
                tok("formula", n["formula"]),
                tok("symbol", n["target"]),
                tok("arguments", n["arguments"]),
                tok("dependencies", n["edges"]),
                tok("source", n["source"]),
                tok("effect", n["effects"]),
            ]
        )
    world = [
        *trusted,
        len(nodes),
        *(v for n in nodes for v in n),
        len(names) + 1,
        0,
        *(access.index(baseline["classes"][n]) for n in names),
        len(baseline["extra"]),
        *baseline["extra"],
        0,
    ]
    primary = scoped(context)
    effects = [len(authority["rights"])]
    for right in authority["rights"]:
        require(
            right["target"] in names and right["access"] in ("read", "execute"),
            "mutable release rights",
        )
        effects += [tok("object", right["target"]), access.index(right["access"])]
    stage = {"nativeRelease": 5, "publicRelease": 6}[authority["stage"]]
    header = [1, stage, challenge["nonce"], challenge["request"]]
    payload = [
        *header,
        *world,
        *trusted,
        *primary,
        *primary,
        1,
        1,
        *effects,
        stage,
        *primary,
        header[-1],
        *effects,
        *world,
        2,
        *sealed(proof["seal"]),
    ]
    for role in ("probe", "extension", "reproduction", "replay"):
        payload += bound(links["subjects"]["subjects"][role])
    transcript = tok("log", links["transcript"])
    payload += [
        transcript,
        len(links["traces"]),
        *(tok("log", row["digest"]) for row in links["traces"]),
    ]
    full = bound(base)
    payload += [*primary, *primary, *full, *full, 1, len(nodes)]
    for node, source in zip(nodes, baseline["protected"], strict=True):
        payload += [
            *node,
            *full,
            node[1],
            1,
            1,
            1,
            tok("log", proof["logs"][source["key"]]),
        ]
    rows = claim["observed"]["report"]["checks"]
    payload += [*full, full[-1], transcript, *primary, len(rows)]
    for row in rows:
        payload += [
            row["key"],
            *full,
            *bound(row["subject"]),
            tok("executable", row["payload"]),
            1,
            1,
            1,
            tok("log", row["log"]),
        ]
    ids = [{"token": v, "kind": k, "value": n} for (k, n), v in table.items()]
    return (
        ids,
        (" ".join(map(str, payload)) + "\n").encode(),
        (" ".join(map(str, header)) + " 0\n").encode(),
    )


def result_view(root, output):
    """Project only tested fields while the full private positive still exists."""
    require(
        sha(root / "report.json") == output["report.json"]
        and sha(root / "report.md") == output["report.md"]
        and sha(root / "inputs.json") == output["inputs.json"]
        and sha(root / "diagnostics.jsonl") == output["diagnostics.jsonl"],
        "missing or changed final release views",
    )
    doc = read(root / "report.json")
    require(
        (root / "report.md")
        .read_bytes()
        .startswith(b"# Proven guarantee report\n\n**FULL**"),
        "missing FULL diagnostic rendering",
    )
    run, checks = doc["run"], doc["checks"]
    return {
        "views": {name: output[name] for name in observations.VIEWS},
        "run": {k: run[k] for k in ("commit", "runId", "scope", "status", "transport")},
        "links": run["linkedRuns"][-3:],
        "checkerReceipt": checks["checkerReceipt"],
        "original": checks["original"],
        "expanded": checks["expanded"],
        "gates": {key: row["status"] for key, row in checks["gates"].items()},
        "additional": {key: row["status"] for key, row in checks["additions"].items()},
    }


def decision_fields(facts, doc, output):
    require(
        facts["checkerReceipt"] == "release/checker/receipt.json"
        and facts["original"] == "FULL"
        and facts["expanded"] == ("PASS" if doc["mode"] == "public" else "NOT_RUN"),
        "wrong checker, original outcome or expanded outcome",
    )
    same(
        facts["views"],
        {name: output[name] for name in observations.VIEWS},
        "changed report digests",
    )
    live = doc["roles"]["base"]
    same(
        facts["run"],
        {
            "runId": live["runId"],
            "commit": live["commit"],
            "transport": "native",
            "scope": doc["mode"].upper() + "_RELEASE",
            "status": "FULL",
        },
        "different active release",
    )
    expected = "PASS" if doc["mode"] == "public" else "PENDING"
    same(
        facts["gates"],
        {f"G{k}": ("PASS" if k <= 6 else expected) for k in range(1, 10)},
        "incorrect gate scope",
    )
    same(
        facts["additional"],
        {
            f"{prefix}{i:02}": expected
            for prefix, n in SUPPLEMENTS.items()
            for i in range(1, n + 1)
        },
        "incorrect additional requirement status",
    )
    same(
        facts["links"],
        [
            {
                "kind": "EXTENSION" if key == "extension" else "REPRODUCTION",
                "runId": doc["roles"][key]["runId"],
                "reportSha256": doc["roles"][key]["reportSha256"],
                "evidence": f"release/runs/{key}/report.json",
            }
            for key in ("extension", "reproduction", "replay")
        ],
        "missing or incorrect linked decision subjects",
    )


def request_shape(ticket, host, phase):
    doc = ticket["assignment"]
    key = PIN["elf"]
    if phase == "swapped":
        key = host["substituteSha256"]
    elif phase == "missing":
        key = None
    return {
        "format": "proven.release.controls.request.v1",
        "purpose": PURPOSE,
        "exercise": phase,
        "id": identity([identity(ticket), host["run"], phase]),
        "permissionSha256": identity(doc["permission"]),
        "mode": doc["mode"],
        "stage": STAGE[doc["mode"]],
        "docketSha256": doc["docket"]["sha256"],
        "roles": doc["roles"],
        "programs": {
            "/operator/adjudicate": PROGRAM,
            "/operator/checker/program": key,
            "/operator/checker/binding.json": PIN["binding"],
            "/usr/bin/python3.12": host["pythonSha256"],
            "/loss.py": sha(REPO / "tests/decision/loss.py"),
            "/invoke.py": sha(REPO / "toolchain/adjudication/invoke.py"),
            "/observe.py": sha(REPO / "toolchain/release_controls/observe.py"),
        },
    }


def exact_result(phase, code, stdout, stderr):
    if phase in FAULTS:
        require(
            type(code) is int and code == 3 and not stdout and stderr == FAULTS[phase],
            "expected specific operator refusal and no successful publication",
        )
        return None
    require(
        phase in ("opening", "restored")
        and type(code) is int
        and code == 0
        and not stderr
        and stdout
        and stdout.endswith(b"\n")
        and stdout.count(b"\n") == 1,
        "missing genuine release-path positive",
    )
    return decode(stdout)


def verify_command(folder, request, prior_stop):
    log = folder / "log"
    expected = {"guest.json", "process.json", "stdout", "stderr", "end.json"}
    phase = request["exercise"]
    if phase == "lost":
        expected.add("loss.json")
    require(
        set(tree(log)) == expected
        and read(folder / "wrapper.json") == 0
        and not direct(folder / "mount.log").stat().st_size,
        "wrapper, process or isolation error",
    )
    same(read(folder / "request.json"), request, "unrelated exercise request")
    require(sha(folder / "request.json") == identity(request), "noncanonical request")
    guest, process, end = [
        read(log / k) for k in ("guest.json", "process.json", "end.json")
    ]
    env = guest["environment"]
    flags = env["flags"]
    require(
        guest["requestSha256"] == end["requestSha256"] == identity(request)
        and guest["programs"] == request["programs"]
        and env["uid"] > 0
        and env["gid"] > 0
        and env["interfaces"] == [[1, "lo"]]
        and env["tracer"] == env["capabilities"] == 0
        and env["noNewPrivileges"] is True
        and flags.keys() == {"/", "/operator", "/proc", "/sealed", "/result"}
        and all(bool(v & os.ST_RDONLY) == (k != "/result") for k, v in flags.items())
        and all(
            all(flags[key] & flag for flag in (os.ST_NOEXEC, os.ST_NOSUID, os.ST_NODEV))
            for key in ("/sealed", "/result")
        )
        and not flags["/operator"] & os.ST_NOEXEC,
        "unsecured operator or mismatched process",
    )
    programs = request["programs"]
    directory = {
        k.removeprefix("/operator/"): v
        for k, v in programs.items()
        if k.startswith("/operator/") and v is not None
    }
    directory["request.json"] = identity(request)
    before, after = read(folder / "before.json"), read(folder / "after.json")
    require(
        before["driver"] == after["driver"] == directory,
        "different operator or checker on disk",
    )
    same(
        process["argv"],
        [
            "/operator/adjudicate",
            "release",
            request["mode"],
            "/sealed",
            request["docketSha256"],
            "/operator/checker/program",
            "/operator/checker/binding.json",
            "/result/state",
            "/result/out/" + request["roles"]["base"]["runId"],
        ],
        "different command",
    )
    require(
        positive(process["pid"])
        and prior_stop < process["startNs"] < process["stopNs"] <= end["endNs"]
        and process["stdoutSha256"] == sha(log / "stdout")
        and process["stderrSha256"] == sha(log / "stderr"),
        "wrong invocation order or logs",
    )
    result = exact_result(
        phase,
        process["exit"],
        (log / "stdout").read_bytes(),
        (log / "stderr").read_bytes(),
    )
    return result, end["endNs"]


def reservation(directory, prior, current, store, phase, stage, claim, last):
    require(
        prior.items() <= current.items() <= store.items(),
        "earlier checker history changed",
    )
    if phase in ("missing", "swapped"):
        require(current == prior, "a replacement checker yielded a decision")
        return None, last
    new = current.keys() - prior.keys()
    requests = {k.split("/")[1] for k in new if k.startswith("requests/")}
    require(len(requests) == 1, "missing, duplicate or untracked release call")
    (request,) = requests
    prefix = f"requests/{request}/"
    path = directory / prefix
    session = read(path / "session.json")
    challenge = exact(session["challenge"], "nonce request")
    nonce, number = challenge["nonce"], challenge["request"]
    require(
        positive(nonce)
        and positive(number)
        and nonce != number
        and request == str(number)
        and positive(session["operatorUnixMicros"])
        and session["operatorUnixMicros"] > last,
        "replayed or stale checker identity",
    )
    same(
        session,
        {
            "version": 1,
            "stage": stage,
            "challenge": challenge,
            "checker": PIN,
            "timeoutMicros": 300_000_000,
            "operatorUnixMicros": session["operatorUnixMicros"],
        },
        "different checker, stage or timeout",
    )
    for value in (number, nonce):
        name = f"ids/{value}"
        require(
            name in new and read(directory / name) == challenge, "unreserved identity"
        )
    found = sub(current, prefix)
    first = {"format.json"} if not prior else set()
    require(
        new == first | {f"ids/{nonce}", f"ids/{number}"} | {prefix + k for k in found}
        and current["format.json"] == digest(b'"proven.checker.v1"\n'),
        "unknown checker data",
    )
    lost = phase == "lost"
    stream = "lost-stdout" if lost else "stdout"
    require(
        found.keys() == (TRACE - {"stdout"}) | {stream, "final.json"},
        "incomplete checker record",
    )
    same(
        read(path / "invocation.json"), claim, "different release request or authority"
    )
    ids, stdin, stdout = wire(claim, challenge)
    same(read(path / "identities.json"), ids, "invalid typed protocol identities")
    require(
        (path / "stdin").read_bytes() == stdin
        and (path / stream).read_bytes() == stdout
        and not (path / "stderr").read_bytes(),
        "invalid raw checker exchange",
    )
    proc = read(path / "process.json")
    require(
        positive(proc["elapsedMicros"])
        and proc["elapsedMicros"] <= session["timeoutMicros"],
        "checker timeout",
    )
    same(
        proc,
        {
            "exit": 0,
            "signal": None,
            "failure": None,
            "sent": len(stdin),
            "elapsedMicros": proc["elapsedMicros"],
        },
        "checker process did not succeed",
    )
    accepted = found.copy()
    final = accepted.pop("final.json")
    accepted["stdout"] = accepted.pop(stream)
    failure = (
        {
            "kind": {"cause": "storage"},
            "message": "missing checker trace file",
            "request": number,
        }
        if lost
        else None
    )
    same(
        read(path / "final.json"),
        {
            "status": "refused" if lost else "consumed",
            "challenge": challenge,
            "files": accepted,
            "failure": failure,
        },
        "missing checker disposition",
    )
    return {
        "record": final,
        "stage": stage,
        "invocation": found["invocation.json"],
        "checker": PIN["binding"],
        "challenge": challenge,
    }, session["operatorUnixMicros"]


def confirm_loss(log, receipt, prior, now, end):
    evidence = read(log / "loss.json")
    req = receipt["challenge"]["request"]
    process = read(log / "process.json")
    require(
        process["startNs"]
        <= evidence["startNs"]
        <= evidence["lostNs"]
        <= process["stopNs"]
        <= evidence["stopNs"]
        <= end,
        "wrong result-loss timing",
    )
    directory = f"requests/{req}/"
    same(
        evidence,
        {
            "version": 1,
            "event": "archive-result-loss",
            "stage": receipt["stage"],
            "ordinal": 1,
            "request": str(req),
            "checkerSha256": PIN["elf"],
            "previousCount": 1,
            "previousSha256": digest(
                encode({k: v for k, v in prior.items() if k != "format.json"})
            ),
            "stdoutSha256": now[directory + "lost-stdout"],
            "retained": directory + "lost-stdout",
            "finalSha256": receipt["record"],
            "failure": {
                "kind": {"cause": "storage"},
                "message": "missing checker trace file",
                "request": req,
            },
            **{k: evidence[k] for k in ("startNs", "lostNs", "stopNs")},
        },
        "wrong result removed or unrelated storage failure",
    )


def outputs(
    folder, doc, phase, response, receipt, current, carried, role_files, bindings
):
    """Distinguish files staged before the checker from newly granted outputs."""
    listing = read(folder / "output.json")
    require(type(listing) is dict, "malformed output inventory")
    for value in listing.values():
        checksum(value)
    retained = tree(folder / "fragments") if (folder / "fragments").exists() else {}
    if phase in ("missing", "swapped"):
        require(
            not listing and not retained and not (folder / "views.json").exists(),
            "unexpected output on pin refusal",
        )
        return
    extra = observations.delta(listing, carried, True)
    lineage = "release/lineage.json"
    trail = read(folder / "fragments" / lineage, extra[lineage])
    docket = decode(doc["docket"]["files"]["docket.json"].encode())
    require(
        trail["scope"] == doc["mode"]
        and trail["controller"] == docket["controller"]
        and trail["differences"] == docket["differences"]
        and trail["reviewer"] == docket["reviewer"]
        and trail["measurements"] == bindings
        and {key: identity(value) for key, value in trail["comparisons"].items()}
        == doc["audit"]["comparisons"],
        "unrelated or missing lineage comparison",
    )
    if phase == "lost":
        require(
            extra == retained == {lineage: extra[lineage]}
            and not (folder / "views.json").exists(),
            "publication, role, receipt or report after a lost response",
        )
        return
    control = "release/checker/receipt.json"
    require(
        retained == {lineage: extra[lineage], control: extra[control], **role_files},
        "wrong role bytes or unexpected exported material",
    )
    same(read(folder / "fragments" / control), receipt, "different copied receipt")
    req = receipt["challenge"]["request"]
    traces = sub(current, f"requests/{req}/")
    expected = {
        **retained,
        **{"release/checker/" + k: v for k, v in traces.items()},
        **{name: listing[name] for name in observations.VIEWS},
    }
    same(extra, expected, "different or incomplete positive output")
    same(
        response,
        {
            "scope": doc["mode"].upper() + "_RELEASE",
            "runId": doc["roles"]["base"]["runId"],
            "docketSha256": doc["docket"]["sha256"],
            "reportSha256": listing["report.json"],
            "receipt": receipt,
        },
        "different positive exposure",
    )
    decision_fields(read(folder / "views.json"), doc, listing)


def summary(pkg, ticket, number):
    """Replay the test archive without a Rust executable or a production state path."""
    doc = ticket["assignment"]
    require(
        doc["purpose"] == PURPOSE and doc["mode"] in STAGE, "not an observer assignment"
    )
    host = read(pkg / "host.json")
    require(
        host["ticketSha256"] == identity(ticket)
        and host["run"] == number
        and host["control"] == ticket["control"]
        and host["attempt"] == 1
        and host["arch"] == "x86_64"
        and host["os"] == "ubuntu24"
        and host["image"]
        and checksum(host["pythonSha256"])
        and checksum(host["substituteSha256"]) != PIN["elf"]
        and host["checker"] == {"binding.json": PIN["binding"], "program": PIN["elf"]}
        and sha(pkg / "acceptance.lock.json")
        == doc["checkerLockSha256"]
        == sha(sources.LOCK)
        and sha(pkg / "true.header") == host["headerSha256"]
        and direct(pkg / "host.log").stat().st_size > 0
        and direct(pkg / "checker.log").stat().st_size > 0,
        "wrong host, run or build",
    )
    header = (pkg / "true.header").read_bytes()
    require(
        len(header) == 20
        and header[:7] == b"\x7fELF\x02\x01\x01"
        and header[18:] == b"\x3e\0",
        "expected genuine substitute image",
    )
    subjects, carried = subject_files(pkg, doc)
    bindings = {k: d["observed"]["report"]["live"] for k, d in subjects.items()}
    claim, role_files = expected_claim(doc, subjects)
    sealed = {k: digest(v.encode()) for k, v in doc["docket"]["files"].items()}
    sealed.update(
        {
            f"runs/{kind}/{path}": value
            for kind, path, value in carried.values()
            if kind != "docket"
        }
    )
    folder = pkg / "reservations"
    store = tree(folder)
    require(
        {p.name for p in (pkg / "controls").iterdir()} == set(PHASES),
        "wrong control set",
    )
    previous, stamp, last = {}, 0, 0
    findings = []
    for phase in PHASES:
        case = pkg / "controls" / phase
        request = request_shape(ticket, host, phase)
        response, stamp = verify_command(case, request, stamp)
        before, after = read(case / "before.json"), read(case / "after.json")
        current = after["reservations"]
        require(
            before["reservations"] == previous
            and before["inputsSha256"] == after["inputsSha256"] == identity(sealed),
            "changed incoming history or sealed inputs",
        )
        receipt, last = reservation(
            folder, previous, current, store, phase, request["stage"], claim, last
        )
        if phase == "lost":
            confirm_loss(case / "log", receipt, previous, current, stamp)
        outputs(
            case, doc, phase, response, receipt, current, carried, role_files, bindings
        )
        previous = current
        findings.append(
            {
                "exercise": phase,
                "observerRequest": request["id"],
                "checkerChallenge": receipt and receipt["challenge"],
                "expectedExit": 3 if phase in FAULTS else 0,
                "denial": FAULTS.get(phase, b"").decode().strip() or None,
                "observationSha256": identity(tree(case)),
                "privateOutputLedgerSha256": sha(case / "output.json"),
            }
        )
    require(
        previous == store
        and len({f["observerRequest"] for f in findings}) == len(PHASES),
        "unobserved checker history or repeated exercise",
    )
    return {
        "format": "proven.release.controls.observation.v1",
        "purpose": PURPOSE,
        "eligible": False,
        "observation": "MATCH",
        "scope": doc["mode"],
        "ticketSha256": identity(ticket),
        "operatorSha256": PROGRAM,
        "checkerSha256": PIN["binding"],
        "evidenceSha256": identity(store),
        "workflowRun": number,
        "controls": findings,
    }
