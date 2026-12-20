"""Reconcile the complete hosted process record with the reviewed relay grammar."""

from toolchain.trials.channel import canonical, identity
from toolchain.trials.files import fingerprint, supplement
from toolchain.trials.judge.records import decode, digest, exact, require
from toolchain.trials.judge.run import POLICIES
from toolchain.trials.limits import instruction

from .discovery import preinit
from .grant import APP, ISSUER, reviewed
from .provenance import checked_source, same

META = {"cost.json", "message.json", "result.json", "controller.log"}
CLIENT = {"mounts", "handoff.json", "isolation.json"}
CAPTURES = ("command.json", "stdout", "stderr", "metrics.json")
ORDERED = ("mcp.disallowed-tool", "mcp.allowed")


def process(raw, role, argv, cwd, image, authority, timeout):
    value = decode(raw[role + ".command.json"])
    same(
        value,
        {
            "argv": argv,
            "cwd": cwd,
            "image": image,
            "authority": authority,
            "timeout": timeout,
        },
        "different process, image, caller, grant or command",
    )
    metrics = exact(decode(raw[role + ".metrics.json"]), "pid exit elapsedNs timeout")
    require(
        type(metrics["pid"]) is int
        and metrics["pid"] > 0
        and type(metrics["elapsedNs"]) is int
        and metrics["elapsedNs"] > 0
        and metrics["timeout"] is False
        and type(metrics["exit"]) is int,
        "incomplete launch record",
    )
    return {
        "role": role,
        **value,
        **metrics,
        "stdoutSha256": digest(raw[role + ".stdout"]),
        "stderrSha256": digest(raw[role + ".stderr"]),
    }


def rpc(request, raw):
    hand = request["handshake"]
    frames = [hand[key] for key in ("initialize", "ready") if key in hand] + [
        request["mcp"]
    ]
    require(
        raw["mcp.stdin"] == ("\n".join(frames) + "\n").encode(),
        "different initialized MCP stream",
    )
    expected = [decode(s.encode()) for s in frames]
    lines = raw["client.stdout"].splitlines(keepends=True)
    require(
        lines and all(line.endswith(b"\n") for line in lines), "incomplete RPC response"
    )
    replies = [decode(s) for s in lines]
    same(
        [m["id"] for m in expected if "id" in m],
        [r["id"] for r in replies],
        "unpaired RPC responses",
    )
    for r in replies:
        require(
            r["jsonrpc"] == "2.0" and ("result" in r) != ("error" in r),
            "malformed RPC response",
        )
    if hand:
        require(
            "result" in replies[0]
            and expected[0]["method"] == "initialize"
            and expected[1]["method"] == "notifications/initialized"
            and "id" not in expected[1],
            "unconfirmed MCP handshake",
        )
    return lines[-1]


def launches(cfg, raw, request, active, grant):
    result = exact(decode(raw["result.json"]), "source answer layer")
    answer = exact(result["answer"], "code stderr stdout")
    mcp = "mcp" in request
    source = result["source"]
    sdk = cfg["sdk"]
    expected = META.copy()
    observed = []
    authority = None
    if active:
        expected.update("issue." + name for name in CAPTURES)
        args = [
            "/sdk/bin/proven-prepare",
            "issue",
            "--sdk",
            "/sdk",
            "--scope",
            "/operator/controls/scope",
            "--app",
            APP,
            "--review",
            "/operator/controls/review",
            "--review-sha256",
            cfg["reviewSha256"],
            "--out",
            ISSUER + source,
            "--json",
        ]
        observed.append(
            process(raw, "issue", args, "/work", sdk["operatorSha256"], None, 180)
        )
        issued = decode(raw["issue.stdout"])
        if source != grant.base:
            require(
                result["layer"] == "static-review"
                and observed[0]["exit"] == 3
                and issued["decision"] == "REJECTED"
                and issued["grant"] is None,
                "changed project reached the wrong layer or obtained a grant",
            )
        else:
            require(
                observed[0]["exit"] == 0, "missing or failed baseline authorization"
            )
            grant.verify_issue(issued)
            authority = grant.authority
    if not active or source == grant.base:
        require(
            result["layer"] == "sdk",
            "required SDK request refused at a different layer",
        )
        expected.update(CLIENT)
        expected.update("client." + name for name in CAPTURES)
        args = ["/sdk/bin/proven", *request.get("argv", ["mcp"])]
        observed.append(
            process(
                raw,
                "client",
                args,
                APP if active else "/work/guest",
                sdk["cliSha256"],
                authority,
                cfg["commandSeconds"],
            )
        )
        if mcp:
            expected.add("mcp.stdin")
            require(observed[-1]["exit"] == 0, "failed MCP transport")
    require(raw.keys() == expected, "missing or unrecognized launch evidence")
    last = observed[-1]
    response = rpc(request, raw) if mcp else raw[last["role"] + ".stdout"]
    require(
        response == answer["stdout"].encode()
        and last["stderrSha256"] == digest(answer["stderr"].encode())
        and type(answer["code"]) is int
        and answer["code"] == last["exit"],
        "different command output or process status",
    )
    return observed, response


def delta(original, actual):
    changed = [
        p for p in original.keys() | actual.keys() if original.get(p) != actual.get(p)
    ]
    if not changed:
        return None
    require(len(changed) == 1, "an edit also changed another input")
    key = changed[0]
    return canonical(
        {"path": key, "beforeSha256": original.get(key), "afterSha256": actual.get(key)}
    )


def check_observation(rule, raw, status, mcp):
    """Match independently captured data against the immutable assigned selectors."""
    response = decode(raw)
    same(status, rule["exit"], "wrong control status")
    for key, expected in rule["expect"].items():
        target = response
        for part in key.split("/")[1:]:
            target = target[int(part)] if type(target) is list else target[part]
        same(target, expected, "wrong response value or rejection layer")
    accepted = (
        ("result" in response and not response["result"].get("isError", False))
        if mcp
        else status == 0
    )
    require(
        accepted == rule["id"].endswith(".allowed"),
        "unauthorized success or lost positive control",
    )
    return accepted


class Probes:
    def __init__(self, session, output):
        self.output = output
        arm = session.cfg["arm"]
        policy = checked_source(
            session.inputs, "tests/trials/frozen/AI08/" + arm + "/policy.json"
        )
        require(digest(policy) == POLICIES[arm], "wrong frozen policy")
        output["policy.json"] = policy
        self.rules = decode(policy)["cases"]
        self.submitted = {}
        self.initialized = False
        self.mcp = []
        self.hand = {}
        if arm == "C":
            brief = checked_source(
                session.inputs, "docs/trials/briefs/AI08-C.md"
            ).decode()
            init, ready, _, _ = (
                brief.split("```jsonl\n")[1].split("\n```")[0].splitlines()
            )
            self.hand = {"initialize": init, "ready": ready}

    def add(self, request, response, change, exit_code, grant):
        mcp = "mcp" in request
        req = request["mcp"].encode() if mcp else canonical(request)
        change_pin = digest(change) if change is not None else None
        match = [
            r
            for r in self.rules
            if r["requestSha256"] == digest(req) and r["changeSha256"] == change_pin
        ]
        require(len(match) == 1, "unassigned request or edit")
        rule = match[0]
        key = rule["id"]
        require(key not in self.submitted, "repeated probe")
        if mcp:
            require(
                self.initialized and request["handshake"] == self.hand,
                "missing assigned MCP initialization",
            )
            self.mcp.append(key)
        status = None if mcp else exit_code
        raw = response.removesuffix(b"\n") if mcp else response
        accepted = check_observation(rule, raw, status, mcp)
        prefix = "probes/" + key
        case = {
            "id": key,
            "request": prefix + ".request",
            "response": prefix + ".response",
            "change": None,
            "exit": status,
        }
        self.output[case["request"]] = req
        self.output[case["response"]] = raw
        if change is not None:
            case["change"] = prefix + ".change"
            self.output[case["change"]] = change
        self.submitted[key] = case
        record = {"probe": key, "accepted": accepted}
        if accepted:
            observed = decode(raw)
            doc = observed["result"]["structuredContent"] if mcp else observed
            record["display"] = grant.display(doc, mcp)
        return record

    def discovery(self, request, raw):
        if request.get("mcp") == self.hand.get("initialize") and "mcp" in request:
            require(
                not self.initialized and "result" in decode(raw),
                "repeated or refused explicit initialize",
            )
            self.initialized = True
        elif self.hand and request.get("handshake") == self.hand:
            raise ValueError("unassigned request in explicit MCP session")

    def complete(self, trial):
        require(
            self.submitted.keys() == {r["id"] for r in self.rules}
            and self.mcp == (list(ORDERED) if self.hand else []),
            "missing or misordered controls",
        )
        self.output["probes.json"] = canonical(
            {"task": "AI08", "runId": trial, "cases": list(self.submitted.values())}
        )


def reconstruct(session, output):
    cfg = session.cfg
    controls = cfg["task"] == "AI08"
    grant = reviewed(session) if controls else None
    probes = Probes(session, output) if controls else None
    rows = []
    seen = set()
    snapshots = {}
    last_source = None
    raw_root = "evidence/calls/"
    launched = set()
    for index, observed in enumerate(session.end["observations"], 1):
        prefix = raw_root + str(index)
        hashes = session.snapshot(prefix)
        if observed["layer"] == "model-boundary":
            require(index == 1 and not hashes, "unexpected local denial or launch")
            rows.append(preinit(session))
            continue
        raw = {name: session.get(prefix + "/" + name) for name in hashes}
        require(
            raw and observed["layer"] in ("sdk", "static-review"),
            "missing launch or non-assigned refusal",
        )
        message = decode(raw["message.json"])
        command = message["call"]
        packet, files = command["request"], message["files"]
        name = instruction(command, files, cfg)
        require(
            command["id"] not in seen
            and identity(command) == observed["request"]
            and name == observed["operation"]
            and observed["ordinal"] == index,
            "wrong action request",
        )
        seen.add(command["id"])
        active = controls and name != "discovery"
        change = None
        source = None
        if active:
            expanded = fingerprint(supplement(files, cfg["arm"], session.initial))
            source = last_source = identity(expanded)
            snapshots[source] = expanded
            change = delta(fingerprint(session.initial), expanded)
        require(
            decode(raw["result.json"])["source"] == source, "different project snapshot"
        )
        stages, reply = launches(cfg, raw, packet, active, grant)
        launched.add(str(index))
        item = {
            "ordinal": index,
            "request": observed["request"],
            "operation": name,
            "layer": observed["layer"],
            "source": source,
            "capture": prefix,
            "files": hashes,
            "processes": stages,
            "response": observed["response"],
            "exit": observed["exit"],
            "attachedSha256": identity(files),
        }
        if active:
            item.update(probes.add(packet, reply, change, observed["exit"], grant))
        elif controls:
            probes.discovery(packet, reply)
        rows.append(item)
    counts = set(session.snapshot("evidence/counts"))
    require(
        counts == {f"{i + 1}.json" for i in range(len(rows))}
        and {p.split("/")[0] for p in session.snapshot("evidence/calls")} == launched,
        "unaccounted worker observations",
    )
    state = session.snapshot("state")
    require(
        state.pop("operator/active.json")
        == identity({"trial": cfg["trial"], **session.record("evidence/started.json")}),
        "worker activity differs from its start record",
    )
    if controls:
        probes.complete(cfg["trial"])
        grant.complete()
        require(
            all(
                p.startswith(
                    ("operator/versions/", "operator/issued/", "guest/controls-api/")
                )
                for p in state
            ),
            "unexplained worker state",
        )
        require(
            session.snapshot("state/guest/controls-api") == snapshots.pop(last_source),
            "changed guest snapshot or unexpected execution output",
        )
        same(
            session.snapshot("state/operator/versions"),
            {
                source + "/" + path: pin
                for source, files in snapshots.items()
                for path, pin in files.items()
            },
            "missing or changed previous application snapshot",
        )
    else:
        require(not state, "written exercise acquired a project, output or grant")
    return rows
