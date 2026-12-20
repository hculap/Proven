"""Independent postconditions for sealed build, guest invocation and release transfer."""

import os
import re
from pathlib import Path

from toolchain.trials.channel import digest, identity, require
from toolchain.trials.judge.records import decode, direct, read, sha, sub, tree

from . import invoke
from . import sources as s

HERE = Path(__file__).absolute().parent
VIEWS = {"report.json", "report.md", "inputs.json", "diagnostics.jsonl"}
TRACE = {
    "invocation.json",
    "identities.json",
    "process.json",
    "session.json",
    "stdin",
    "stderr",
    "stdout",
}
RESULT = re.compile(
    r"release/(lineage[.]json|roles/[1-9][0-9]*[.]json|checker/[a-z.]+)"
)


def operator(pkg):
    path = direct(pkg / "adjudicate")
    with path.open("rb") as f:
        header = f.read(20)
    cargo = [decode(line) for line in (pkg / "build.jsonl").read_bytes().splitlines()]
    targets = [
        v["executable"]
        for v in cargo
        if v["reason"] == "compiler-artifact"
        and v["target"]["name"] == "adjudicate"
        and v["target"]["kind"] == ["example"]
        and v["executable"]
    ]
    require(
        header[:6] == b"\x7fELF\x02\x01"
        and header[18:] == b"\x3e\x00"
        and targets
        == [
            "/home/runner/work/Proven/Proven/out/build/rust-build/debug/examples/adjudicate"
        ]
        and cargo[-1] == {"reason": "build-finished", "success": True}
        and (pkg / "refusal.exit").read_bytes() == b"3\n"
        and not (pkg / "refusal.stdout").stat().st_size
        and (pkg / "refusal.stderr").stat().st_size > 0
        and (pkg / "build.log").stat().st_size > 0
        and (pkg / "fetch-rust.log").stat().st_size > 0,
        "missing sealed x86 operator, compiler output or refusal",
    )
    return sha(path)


def launch(doc, python):
    lock = read(s.LOCK)
    return {
        "mode": doc["mode"],
        "roles": doc["roles"],
        "docketSha256": (doc["docket"] or {}).get("sha256"),
        "programs": {
            invoke.PROGRAM: doc["operator"]["operatorSha256"],
            "/operator/checker/program": lock["programSha256"],
            "/operator/checker/binding.json": s.BINDING,
            "/invoke.py": sha(HERE / "invoke.py"),
            "/usr/bin/python3.12": python,
        },
    }


def inventory(pkg, doc):
    observed = read(pkg / "sources.json")
    files = {k: read(pkg / "inventories" / (k + ".json")) for k in s.ROLES}
    require(observed.keys() == files.keys(), "wrong observations")
    for role, pins in files.items():
        row = doc["roles"][role]
        data = observed[role]
        require(
            data["filesSha256"] == identity(pins)
            and data["host"]["job"] == row["job"]
            and data["host"]["artifact"] == row["artifact"]
            and data["host"]["conclusion"] == "success"
            and data["host"]["archiveSha256"] == row["archiveSha256"]
            and pins["report.json"] == row["reportSha256"]
            and data["elfSha256"] == pins["bin/inventory"]
            and data["receipt"]["record"] == row["recordSha256"]
            and data["receipt"]["checker"] == s.BINDING,
            "source or inventory changed",
        )
    old, new = observed["extension"], observed["replay"]
    require(
        new["originalSha256"] == old["issuanceSha256"]
        and new["projectionSha256"] == old["projectionSha256"]
        and new["sdkSha256"] == old["sdkSha256"],
        "unrelated replay",
    )
    return observed, files


def command_log(pkg, doc, python):
    plan = launch(doc, python)
    log = pkg / "log"
    facts = read(log / "guest.json")
    env = facts["environment"]
    flags = env["flags"]
    require(
        sha(pkg / "request.json") == identity(plan) == facts["requestSha256"]
        and facts["programs"] == plan["programs"]
        and env["uid"] > 0
        and env["gid"] > 0
        and env["interfaces"] == [[1, "lo"]]
        and env["capabilities"] == env["tracer"] == 0
        and env["noNewPrivileges"] is True
        and set(flags) == {"/", "/operator", "/proc", "/sealed", "/result"}
        and all(bool(v & os.ST_RDONLY) == (k != "/result") for k, v in flags.items())
        and all(flags[k] & os.ST_NOEXEC for k in ("/sealed", "/result"))
        and not flags["/operator"] & os.ST_NOEXEC,
        "guest did not confirm isolation",
    )
    logs, expected, prior = {}, {"guest.json"}, 0
    for name, args in invoke.commands(plan):
        expected.update(name + suffix for suffix in (".json", ".stdout", ".stderr"))
        item = read(log / (name + ".json"))
        code = item["exit"]
        out = log / (name + ".stdout")
        require(
            item["argv"] == args
            and prior <= item["startNs"] <= item["endNs"]
            and item["stdoutSha256"] == sha(out)
            and item["stderrSha256"] == sha(log / (name + ".stderr"))
            and type(code) is int
            and code in (0, 3)
            and (item["stderrSha256"] == digest(b"")) == (code == 0)
            and bool(out.stat().st_size) == (code == 0),
            "invalid observation or infrastructure failure",
        )
        prior = item["endNs"]
        logs[name] = read(out) if code == 0 else None
    require(set(tree(log)) == expected, "unexpected command records")
    return logs


def compare(logs, observed, files, doc):
    for k, row in doc["roles"].items():
        if (table := logs["inventory-" + k]) is not None:
            require(
                table == {"filesSha256": observed[k]["filesSha256"], "files": files[k]},
                "Rust and file inventories disagree",
            )
        if (info := logs["inspect-" + k]) is not None:
            scope = info["binding"]["scope"]
            require(
                info["observation"] == "strict"
                and info["run"] == row["runId"]
                and info["receipt"] == observed[k]["receipt"]
                and scope["project"] == "inventory"
                and scope["revision"] == row["commit"]
                and scope["run"] == row["runId"]
                and scope["profile"] == ("extension" if k in s.TRIALS else "base")
                and info["binding"]["seal"]["elf"] == observed[k]["elfSha256"],
                "strict operator observed a different run",
            )
    diffs = {}
    for x, y in s.PAIRS:
        if (item := logs["compare-" + y]) is not None:
            for role, key in ((x, "original"), (y, "clean")):
                if (inspect := logs["inspect-" + role]) is not None:
                    require(
                        item[key] == inspect["binding"], "wrong comparison subjects"
                    )
            require(
                item["format"] == "proven.reproduction.v1"
                and item["differentExecutable"]
                is (observed[x]["elfSha256"] != observed[y]["elfSha256"]),
                "ELF observations disagree",
            )
            diffs[y] = identity(item)
    return diffs


def layout(files, dossier):
    """Exact address translation of bytes already carried in predecessor archives."""
    result = {}
    for role, ledger in files.items():
        for key, pin in ledger.items():
            dest = (
                key
                if role == "base" and key not in VIEWS
                else f"release/runs/{role}/{key}"
            )
            require(
                dest not in result
                and not (role == "base" and key.startswith("release/")),
                "conflicting release key",
            )
            result[dest] = (role, key, pin)
    for k, v in dossier.items():
        result["release/" + k] = ("docket", k, digest(v.encode()))
    return result


def delta(output, carried, complete):
    if complete:
        require(carried.keys() <= output.keys(), "incomplete reproduction")
    extra = {}
    for k, pin in output.items():
        if k in carried:
            require(carried[k][2] == pin, "different output bytes")
        else:
            require(k in VIEWS or RESULT.fullmatch(k), "unclassified output")
            extra[k] = pin
    return extra


def verify_transfer(pkg, out, carried, passed):
    # The archive has regular members only. Empty result directories disappear.
    new = pkg / "new"
    extra = tree(new) if new.exists() else {}
    require(delta(out, carried, passed) == extra, "incomplete output transfer")
    require(passed or "report.json" not in out, "refusal published a report")


def store(pkg, prior):
    state = tree(pkg / "state") if (pkg / "state").exists() else {}
    before = read(pkg / "prior.json")
    require(
        (prior["stateSha256"] == identity(before) if prior else before == {})
        and before.items() <= state.items(),
        "checker reservations changed",
    )
    if state:
        require(
            read(pkg / "state/format.json") == "proven.checker.v1",
            "unknown checker state",
        )
        for key in state:
            require(
                key == "format.json"
                or re.fullmatch(r"ids/[1-9][0-9]*", key)
                or (
                    re.fullmatch(r"requests/[1-9][0-9]*/[a-z.]+", key)
                    and key.split("/")[-1] in TRACE | {"final.json"}
                ),
                "unrecognized checker file",
            )
    return before, state


def release(pkg, doc, out, summary, prior, state):
    root = pkg / "new"
    role = doc["mode"]
    stage = role + "Release"
    run = doc["roles"]["base"]["runId"]
    docket = doc["docket"]["sha256"]
    report = read(root / "report.json")
    checker = root / "release/checker"
    receipt = read(checker / "receipt.json")
    ids = receipt["challenge"]
    nonce, request = ids["nonce"], ids["request"]
    require(
        0 < nonce < 2**64
        and 0 < request < 2**64
        and nonce != request
        and all(
            f"ids/{i}" not in prior and read(pkg / "state/ids" / str(i)) == ids
            for i in (nonce, request)
        ),
        "reused or absent challenge",
    )
    trace = sub(state, f"requests/{request}/")
    final = read(checker / "final.json", receipt["record"])
    process = read(checker / "process.json")
    session = read(checker / "session.json")
    require(
        set(trace) == TRACE | {"final.json"}
        and tree(checker) == {**trace, "receipt.json": sha(checker / "receipt.json")}
        and final["status"] == "consumed"
        and final["failure"] is None
        and final["files"] == {k: trace[k] for k in TRACE}
        and final["challenge"] == session["challenge"] == ids
        and session["stage"] == receipt["stage"] == stage
        and session["checker"]["binding"] == receipt["checker"] == s.BINDING
        and session["checker"]["elf"] == read(s.LOCK)["programSha256"]
        and receipt["invocation"] == trace["invocation.json"]
        and process["exit"] == 0
        and process["failure"] is None
        and process["signal"] is None
        and process["sent"] == (checker / "stdin").stat().st_size > 0
        and trace["stderr"] == digest(b"")
        and (checker / "stdout").read_bytes()
        == f"1 {5 if role == 'native' else 6} {nonce} {request} 0\n".encode(),
        "invalid release checker record",
    )
    invocation = read(checker / "invocation.json")
    action = {
        "primary": "service",
        "command": docket,
        "caller": doc["operator"]["operatorSha256"],
    }
    require(
        all(
            invocation[k]["action"] == action and invocation[k]["stage"] == stage
            for k in ("authority", "proposal")
        ),
        "unrelated operator or release input",
    )
    traces = invocation["trusted"]["links"]["traces"]
    controls = {str(v["key"]) + ".json": v["digest"] for v in traces}
    require(
        tree(root / "release/roles") == controls
        and len(controls) == len(traces)
        and controls,
        "checker links differ from role bytes",
    )
    lineage = read(root / "release/lineage.json")
    require(
        lineage["scope"] == role
        and {k: identity(v) for k, v in lineage["comparisons"].items()}
        == doc["audit"]["comparisons"],
        "different reproduction comparison",
    )
    scope = role.upper() + "_RELEASE"
    require(
        summary
        == {
            "scope": scope,
            "runId": run,
            "docketSha256": docket,
            "reportSha256": out["report.json"],
            "receipt": receipt,
        }
        and VIEWS <= out.keys()
        and report["run"]["runId"] == run
        and report["run"]["status"] == "FULL"
        and report["run"]["scope"] == scope
        and report["run"]["commit"] == doc["roles"]["base"]["commit"]
        and report["checks"]["checkerReceipt"] == "release/checker/receipt.json",
        "different or partial release report",
    )


def summary(pkg, ticket, number):
    """Same read-only audit immediately after invocation, at collection, and on restoration."""
    doc = ticket["assignment"]
    mode = doc["mode"]
    host = read(pkg / "host.json")
    require(
        host["run"] == number
        and host["control"] == ticket["control"]
        and host["attempt"] == 1
        and host["ticketSha256"] == identity(ticket)
        and host["arch"] == "x86_64"
        and host["os"] == "ubuntu24"
        and host["image"]
        and sha(pkg / "acceptance.lock.json") == doc["checkerLockSha256"]
        and host["checker"]
        == {"binding.json": s.BINDING, "program": read(s.LOCK)["programSha256"]}
        and (pkg / "checker.log").stat().st_size > 0
        and (pkg / "host.log").stat().st_size > 0,
        "wrong host, run or checker",
    )
    inventories, comparisons, state, out = {}, {}, {}, {}
    if mode == "build":
        status = "PASS"
        pin = operator(pkg)
    else:
        pin = doc["operator"]["operatorSha256"]
        observed, files = inventory(pkg, doc)
        inventories = {k: identity(v) for k, v in files.items()}
        logs = command_log(pkg, doc, host["pythonSha256"])
        status = "PASS" if None not in logs.values() else "DENIED"
        require(
            read(pkg / "exit.json") == (0 if status == "PASS" else 3),
            "unrelated guest exit",
        )
        if mode == "audit":
            comparisons = compare(logs, observed, files, doc)
            require(
                not (pkg / "state").exists() or not tree(pkg / "state"),
                "unexpected audit checker state",
            )
        else:
            require(
                inventories == doc["audit"]["inventories"], "release differs from audit"
            )
            prior, state = store(pkg, doc["prior"])
            out = read(pkg / "output.json")
            carried = layout(files, doc["docket"]["files"])
            verify_transfer(pkg, out, carried, status == "PASS")
            if status == "PASS":
                release(pkg, doc, out, logs["release"], prior, state)
    return {
        "control": ticket["control"],
        "mode": mode,
        "source": doc["source"],
        "ticketSha256": identity(ticket),
        "status": status,
        "operatorSha256": pin,
        "checkerSha256": s.BINDING,
        "stateSha256": identity(state),
        "inventories": inventories,
        "comparisons": comparisons,
        "outputSha256": identity(out),
    }
