"""Independent byte/role observations on the original checker sessions, never grants."""

from toolchain.ci.admission import require
from toolchain.trials.judge.records import checksum, read, tree

STAGES = {
    "authorize": (1, "preflight"),
    "display": (2, "preflight"),
    "prove": (3, "artifact"),
    "strict": (4, "suite"),
}
FILES = {
    "session.json",
    "invocation.json",
    "identities.json",
    "stdin",
    "stdout",
    "stderr",
    "process.json",
}


def checker_identity(lock, binding):
    result = {
        "binding": lock["bindingSha256"],
        "elf": lock["programSha256"],
        "compiler": lock["compilerSha256"],
    }
    for key, mnemonic in (
        ("verdictAction", "RattleVerdict"),
        ("publishAction", "RattlePublish"),
    ):
        [row] = [
            row
            for row in binding["executed"]
            if row["mnemonic"] == mnemonic
            and row["target"] == "//acceptance:acceptance"
        ]
        result[key] = checksum(row["actionKey"])
    return result


def exchange(directory, identity):
    """Check all archived bytes even where the consumer relies on the enclosing ledger."""
    files = tree(directory)
    require(
        set(files) == FILES | {"receipt.json", "final.json"}, "unexpected session files"
    )
    receipt = read(directory / "receipt.json")
    challenge = receipt["challenge"]
    nonce, request = challenge["nonce"], challenge["request"]
    require(
        nonce != request
        and all(type(i) is int and 0 < i < 2**64 for i in (nonce, request)),
        "invalid checker challenge",
    )
    stage = receipt["stage"]
    number, shape = STAGES[stage]
    session = read(directory / "session.json")
    final = read(directory / "final.json")
    require(
        session["version"] == 1
        and session["stage"] == stage
        and session["challenge"] == final["challenge"] == challenge
        and session["checker"] == identity
        and receipt["checker"] == identity["binding"]
        and final["status"] == "consumed"
        and final["failure"] is None
        and final["files"] == {k: files[k] for k in FILES}
        and receipt["invocation"] == files["invocation.json"]
        and receipt["record"] == files["final.json"],
        "unbound response or receipt",
    )
    header = f"1 {number} {nonce} {request} ".encode()
    sent = (directory / "stdin").read_bytes()
    reply = (directory / "stdout").read_bytes()
    process = read(directory / "process.json")
    require(
        sent.startswith(header)
        and sent.endswith(b"\n")
        and sent.count(b"\n") == 1
        and reply == header + b"0\n"
        and not (directory / "stderr").read_bytes()
        and process["sent"] == len(sent)
        and process["exit"] == 0
        and process["signal"] is None
        and process["failure"] is None
        and 0 < process["elapsedMicros"] <= session["timeoutMicros"],
        "invalid raw result",
    )
    invocation = read(directory / "invocation.json")
    a, p = invocation["authority"], invocation["proposal"]
    require(
        a["stage"] == p["stage"] == stage
        and a["action"] == p["action"]
        and a["reviewed"] == a["live"] == p["scope"]
        and a["active"] is True
        and a["isolated"] is True
        and a["baseline"] == p["measured"]
        and a["grant"] == a["baseline"]["trust"]
        and a["grant"]["checker"] == identity["binding"]
        and invocation["trusted"]["shape"] == invocation["observed"]["shape"] == shape,
        "different scope, checker, action or observation",
    )
    return {
        "receipt": receipt,
        "files": files,
        "process": process,
        "originalResponse": reply.decode("ascii"),
        "scope": a["live"],
    }, invocation


def build(invocation):
    trusted = invocation["trusted"]["proof"]
    observed = invocation["observed"]["build"]
    authority = invocation["authority"]
    bound = {"seal": trusted["seal"], "scope": authority["live"]}
    seal = bound["seal"]
    nodes = authority["baseline"]["protected"]
    rows = observed["obligations"]
    require(
        observed["before"] == observed["after"] == bound["scope"]
        and observed["verdict"] == observed["published"] == bound
        and seal["verdictBytes"] == seal["publishedBytes"] == checksum(seal["elf"])
        and observed["transport"] == "native"
        and nodes
        and [r["node"] for r in rows] == nodes
        and len(rows) == len(trusted["logs"]),
        "unbound proof or ELF",
    )
    for row in rows:
        node = row["node"]
        require(
            row["bound"] == bound
            and row["status"]
            == ("structural" if node["role"] == "structural" else "proved")
            and row["full"] is row["executed"] is row["production"] is True
            and checksum(row["log"]) == trusted["logs"][node["key"]],
            "non-production or missing obligation",
        )
    return bound


def strict(directory, name, request, invocation, state, parent, authenticated):
    links = invocation["trusted"]["links"]
    report = invocation["observed"]["report"]
    subject = links["subjects"]
    checks = report["checks"]
    rows = state["tests"]
    require(
        subject["profile"] == "b15"
        and report["live"] == parent
        and report["finalScope"] == parent["scope"]
        and report["tested"] == parent["seal"]["elf"]
        and checksum(report["transcript"]) == links["transcript"]
        and [row["key"] for row in checks] == list(range(1, 13))
        and links["traces"]
        == [{"key": row["key"], "digest": checksum(row["log"])} for row in checks]
        and read(directory / f"strict/{request}.json")
        == {"receipt": name, "observations": report, "links": links},
        "strict B15 result, role, trace or coverage mismatch",
    )
    probe = subject["subjects"]["probe"]
    require(
        probe != parent
        and probe in authenticated
        and probe["seal"]["elf"]
        == rows["T08"]["detail"]["probeSha256"]
        != parent["seal"]["elf"],
        "missing distinct authenticated T08",
    )
    for check in checks:
        target = probe if check["key"] == 8 else parent
        require(
            check["parent"] == parent
            and check["subject"] == target
            and check["payload"] == target["seal"]["elf"]
            and check["passed"] is check["executed"] is check["full"] is True,
            "wrong B15 test identity or result",
        )


def audit(directory, private, state, checker, decision):
    seen = set()
    observations = []
    authenticated = []
    parent = None
    proof = state["proof"]
    for name in state["checkerReceipts"]:
        parts = name.split("/")
        require(
            len(parts) == 3
            and parts[0] == "acceptance"
            and parts[1].isascii()
            and parts[1].isdigit()
            and parts[2] == "receipt.json",
            "invalid receipt key",
        )
        record, invocation = exchange((directory / name).parent, checker)
        receipt = record["receipt"]
        request = str(receipt["challenge"]["request"])
        stage = receipt["stage"]
        require(request == parts[1], "receipt from another request")
        expected = {k: v for k, v in record["files"].items() if k != "receipt.json"}
        require(
            tree(private / "requests" / request) == expected,
            "different private transcript",
        )
        for key in ("nonce", "request"):
            n = receipt["challenge"][key]
            require(
                n not in seen
                and read(private / "ids" / str(n)) == receipt["challenge"],
                "stale or foreign challenge reservation",
            )
            seen.add(n)
        grant = invocation["authority"]["grant"]
        scope = record["scope"]
        require(
            grant["scheme"] == "b15"
            and grant["overlay"] == "frozen"
            and grant["transport"] == "native"
            and grant["project"] == scope["project"] == "inventory"
            and grant["profile"] == scope["profile"] == "base"
            and scope["run"] == state["runId"]
            and scope["revision"] == state["revision"] == decision["subject"],
            "different authority, profile or run",
        )
        if stage in ("prove", "strict"):
            bound = build(invocation)
            record["bound"] = bound
            if name == proof["receipt"]:
                require(
                    stage == "prove"
                    and bound["seal"]["elf"] == proof["identity"]
                    and scope["inputs"] == proof["inputSha256"],
                    "wrong parent proof",
                )
                parent = bound
            if stage == "strict":
                require(
                    bound == parent
                    and name == state["checkerReceipts"][-1]
                    and receipt == decision["receipt"],
                    "not the final B15 receipt",
                )
                strict(
                    directory, name, request, invocation, state, parent, authenticated
                )
            else:
                authenticated.append(bound)
        observations.append({"file": name, **record})
    stages = [row["receipt"]["stage"] for row in observations]
    require(
        stages[0] == "authorize" and "prove" in stages and stages[-1] == "strict",
        "mandatory checker stages absent",
    )
    return observations
