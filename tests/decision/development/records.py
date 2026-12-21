"""One independent reader for operation scope, final records, losses and effects."""

from control import CLI, LOCK, REV, closed, run_pins
from loss import PIN, RETAINED, header
from probes import parse, require, sha
from subjects import (
    APP,
    checksum,
    digest,
    direct,
    encode,
    files,
    identity,
    local,
    read,
    token,
)

USE = "use-checked-program"
CANCEL = "background-cancel"
CHECK = ("generate", "check")
STAGE = {"publish-checked-program": "prove", USE: "prove", "read": "display"}
SOURCE_ONLY = {CANCEL, "copy-starter", "background-submit", "generate", "read"}
PRIVATE = {CANCEL, "copy-starter", "read"}
MOUNTS = ("missing", "swapped")
PUBLISH = "publish-checked-program"
BUILD = ("generate", "build", PUBLISH)
WORKER = ("background-submit", "generate", "check", "build", PUBLISH)
EMPTY = {
    "runs": {},
    "latest": {},
    "activation": {},
    "jobs": {},
    "head": None,
    "requests": {},
    "previousSha256": identity({}),
}


def kept(old, after, scope):
    require(old.items() <= after.items(), scope + " replaced or disappeared")
    return set(after) - set(old)


def single(values):
    require(len(values) == 1, "expected one new item")
    return next(iter(values))


def envelope(doc, command, status):
    require(
        doc["schemaVersion"] == 1
        and doc["command"] == command
        and type(doc["exit"]) is int
        and doc["exit"] == status
        and isinstance(doc["data"], dict)
        and isinstance(doc["diagnostics"], list)
        and len(doc["diagnostics"]) == int(status != 0),
        "unexpected command, status or diagnostic count",
    )


def no_verdict(doc):
    require(
        all(
            doc[k] is None
            for k in ("proof", "elf", "sha256", "decision", "address", "port")
        )
        and doc["complete"] is not True
        and "servicePid" not in doc["data"],
        "ineligible response exposes a verdict or a service",
    )


def refusal(doc, command, fault, lost, *, result="REJECTED"):
    broken = fault in MOUNTS
    status = 3 if broken else 6
    envelope(doc, command, status)
    no_verdict(doc)
    issue = doc["diagnostics"][0]
    require(
        doc["result"] == result
        and issue["exit"] == status
        and issue["severity"] == "error"
        and not doc["contracts"]
        and doc["description"] is None,
        "different refusal or unrelated exposure",
    )
    if broken:
        require(
            lost is None
            and issue["phase"] == "policy"
            and issue["code"] == "SDK_PIN"
            and issue["message"] == "SDK input changed at share/checker/program"
            and doc["runId"] is None
            and not doc["artifacts"],
            "different SDK fault",
        )
    else:
        require(
            issue["phase"] == "acceptance"
            and issue["code"] == "CHECKER_REJECTED"
            and issue["message"] == "missing checker trace file"
            and issue["facts"] == ["request " + lost["request"], "kind Storage"],
            "unrelated loss or diagnostic",
        )
    if result == "REJECTED":
        allowed = (
            {"inputSha256"}
            if fault == USE
            else ({"runRecord"} if command == "check" and not broken else set())
        )
        require(doc["data"].keys() == allowed, "unauthorized result data")
    elif result == "RELOAD_FAILED":
        require(
            doc["complete"] is False
            and doc["data"].keys() <= {"generation", "inputSha256"},
            "unexpected failed generation",
        )
    else:
        require(
            result == "FAILED" and doc["data"].keys() == {"request", "background"},
            "unexpected failure mode",
        )


def no_effect(before, after):
    require(
        all(
            before[k] == after[k]
            for k in ("jobs", "head", "latest", "activation", "runs")
        ),
        "unexpected execution, submission or promotion",
    )


def failure(number):
    return {
        "kind": {"cause": "storage"},
        "message": "missing checker trace file",
        "request": number,
    }


def loss_record(receipt, before, after, target, stage, ordinal, label):
    require(
        receipt["version"] == 1
        and receipt["event"] == "archive-result-loss"
        and receipt["request"] == target
        and receipt["checkerSha256"] == PIN["elf"]
        and receipt["stage"] == stage
        and receipt["ordinal"] == ordinal
        and receipt["previousSha256"] == before["previousSha256"]
        and receipt["previousCount"] == len(before["requests"])
        and receipt["retained"] == f"requests/{target}/{RETAINED}"
        and receipt["failure"] == failure(int(target))
        and before["atNs"]
        <= receipt["startNs"]
        <= receipt["lostNs"]
        <= receipt["stopNs"]
        <= after["atNs"],
        "wrong loss preimage, order or observer at " + label,
    )


def receipt_row(path, session, pins, lost):
    final = read(direct(path, "final.json"), pins["final.json"])
    challenge = session["challenge"]
    require(
        final["challenge"] == challenge
        and final["status"] == ("refused" if lost else "consumed")
        and final["failure"] == (failure(challenge["request"]) if lost else None)
        and (RETAINED in pins) == bool(lost),
        "wrong terminal status or retained stream",
    )
    out = RETAINED if lost else "stdout"
    raw = direct(path, "stdin").read_bytes()
    frame = direct(path, out).read_bytes()
    process = read(direct(path, "process.json"))
    require(
        raw.startswith(header(session))
        and raw.endswith(b"\n")
        and frame == header(session) + b"0\n"
        and not direct(path, "stderr").read_bytes()
        and process["sent"] == len(raw)
        and process["exit"] == 0
        and process["signal"] is process["failure"] is None
        and 0 < process["elapsedMicros"] <= session["timeoutMicros"] == 30_000_000,
        "not a clean affirmative checker execution",
    )
    if lost:
        require(
            lost["stdoutSha256"] == pins[out]
            and lost["finalSha256"] == pins["final.json"],
            "different intercepted stdout or terminal record",
        )
    return {
        "stage": session["stage"],
        "challenge": challenge,
        "invocation": pins["invocation.json"],
        "checker": PIN["binding"],
        "record": pins["final.json"],
    }


def action(command, step, key):
    if step == "copy-starter":
        variant = 'New { name: "my-api" }'
    elif command == "prove":
        if step == "background-submit":
            variant = "Background { action: Start }"
        else:
            name = {"read": "Status", CANCEL: "Cancel"}.get(step, "Worker")
            variant = "Background { action: " + name + '("' + key + '") }'
    else:
        variant = {
            "dev": "Dev",
            "build": "Build",
            "check": 'Check { only: Some("initial") }',
        }[command]
    stage = STAGE.get(step, "authorize")
    return identity([command, variant, stage, step, str(APP), key, LOCK])


def verify_scope(inv, command, step, key, actor, inputs):
    stage = STAGE.get(step, "authorize")
    auth, proposal = inv["authority"], inv["proposal"]
    caller = checksum(auth["action"]["caller"])
    if actor is not None:
        require(caller == identity(["local-cli", CLI, token(actor)]), "different actor")
    expected = {
        "caller": caller,
        "command": action(command, step, key),
        "primary": "service",
    }
    # Production log preimages serialize Scope in declaration order.
    bound = {
        "project": "hello",
        "profile": "general-v1",
        "inputs": inputs,
        "revision": REV,
        "run": key,
    }
    require(
        auth["stage"] == proposal["stage"] == stage
        and auth["action"] == proposal["action"] == expected
        and auth["live"] == auth["reviewed"] == proposal["scope"] == bound
        and auth["active"] is True
        and auth["isolated"] is True
        and auth["rights"] == proposal["effects"]
        and auth["baseline"] == proposal["measured"]
        and auth["grant"] == auth["baseline"]["trust"]
        and auth["grant"]["checker"] == PIN["binding"]
        and auth["grant"]["scheme"] == "standalone",
        "unbound private request",
    )
    if stage != "prove":
        require(
            inv["trusted"] == inv["observed"] == {"shape": "preflight"},
            "unexpected proof in early call",
        )
    return bound, caller


def staged(run, inv):
    seal = inv["trusted"]["proof"]["seal"]
    elf = sha(direct(run, "build/link/products/hello"))
    require(
        seal["verdictBytes"]
        == seal["publishedBytes"]
        == seal["elf"]
        == elf
        == sha(direct(run, "build/link/products/hello.verdict"))
        and seal["publication"] != seal["verdict"],
        "raw verdict, publication or staged bytes changed",
    )
    return elf


def published(run, doc, state, receipt, elf):
    proof = state["proof"]
    require(
        read(direct(run, "bin/publication.json")) == proof
        and proof["receipt"] == receipt
        and proof["inputSha256"] == identity(state["inputs"])
        and proof["status"] == doc["proof"] == "PROVED"
        and doc["freshness"] == "CURRENT"
        and proof["executable"] == "bin/hello"
        and doc["elf"] == f"out/{run.name}/bin/hello"
        and sha(direct(run, "bin/hello")) == proof["identity"] == doc["sha256"] == elf
        and {row["path"] for row in doc["artifacts"]}
        >= {"bin/hello", "bin/publication.json", receipt, "state.json"},
        "publication or proof pointer mismatch",
    )


def no_publication(run, state):
    require(
        state["proof"] is None and not local(run, "bin").exists(),
        "refused request produced publication",
    )


def run_evidence(run, state, expected, inv, command, status, version=None):
    """Earlier gates may have succeeded. Check the exact boundary they reached."""
    path = direct(run, "commands/" + token(inv) + ".json")
    row = read(path)
    require(
        row["runId"] == run.name
        and row["command"] == command
        and row["invocation"] == inv
        and row["inputs"] == identity(state["inputs"])
        and row["source"] == state["sourceId"]
        and row["exit"] == status
        and state["checkerReceipts"] == expected,
        "different command or receipt sequence",
    )
    if version is not None:
        folder, table = version
        accepted = {k.split("/")[1] for k in table if k.startswith("acceptance/")}
    else:
        folder = run
        root = local(run, "acceptance")
        accepted = {x.name for x in root.iterdir()} if root.exists() else set()
    require(
        accepted == {rel.split("/")[1] for rel in expected},
        "unexpected acceptance export",
    )
    require(
        [
            parse(x)
            for x in direct(folder, "diagnostics.jsonl").read_bytes().splitlines()
        ]
        == state["diagnostics"],
        "stale command diagnostics",
    )


def run_state(run, subjects, view, accepted, version=None):
    state = read(direct(version[0] if version else run, "state.json"))
    generated = {}
    if "generate" in accepted:
        generated = files(local(run, "generated"))
        require(
            generated and files(local(run, "source")) == subjects.sources[view],
            "wrong staged inputs",
        )
    else:
        require(
            not local(run, "source").exists() and not local(run, "generated").exists(),
            "generation after refused grant",
        )
    require(
        local(run, "build").exists() == ("build" in accepted)
        and local(run, "check").exists() == ("check" in accepted)
        and state["schemaVersion"] == 1
        and state["project"] == "hello"
        and state["profile"] == "general-v1"
        and state["revision"] == REV
        and state["sourceId"] == subjects.source_id(view)
        and state["runId"] == run.name
        and state["generated"] == generated
        and state["inputs"] == state["after"] == subjects.inputs(view, generated)
        and state["subset"] is None,
        "unexpected trial, build, altered input or unrelated run",
    )
    return state


def sealed(path, record, pins):
    expected = pins.copy()
    expected["receipt.json"] = sha(direct(path, "receipt.json"))
    require(
        files(path) == expected and read(path / "receipt.json") == record,
        "acceptance export does not match the consumed request",
    )


def activation(before, after, source=None):
    old = before["activation"]
    new = after["activation"]
    require(new.keys() == after["latest"].keys(), "missing pointer measurement")
    if source is None:
        require(new == old, "publication pointer rewritten without a decision")
    else:
        require(
            source in new
            and new == old | {source: new[source]}
            and new.get(source) != old.get(source)
            and len(new[source]) == 3
            and all(type(n) is int and n > 0 for n in new[source]),
            "missing or unrelated activation",
        )


def unchanged_prior(before, after, run, source, success, *, job=False):
    require(
        single(kept(before["runs"], after["runs"], "earlier run")) == run
        and after["latest"]
        == (before["latest"] | {source: run} if success else before["latest"]),
        "unexpected run or activation",
    )
    activation(before, after, source if success else None)
    if job:
        require(
            single(kept(before["jobs"], after["jobs"], "job")) == run
            and after["head"] == run,
            "different terminal ledger",
        )
    else:
        require(
            before["jobs"] == after["jobs"] and before["head"] == after["head"],
            "unexpected job submitted",
        )


class Chain:
    def __init__(self, tape, app, replay):
        self.tape = tape
        self.app = app
        self.replay = replay
        self.inventory = {}
        self.challenges = set()
        self.requests = []
        self.rows = []
        self.previous = EMPTY
        self.exposed = set()
        self.artifacts = {}
        self.versions = {}
        self.callers = set()

    def scope(self, key, view, generated=None):
        return identity(self.tape.subjects.inputs(view, generated))

    def observe(self, name):
        before = self.previous
        after = self.tape.observe(name)
        self.previous = after
        return before, after

    def request(self, name, pins):
        path = local(self.tape.journal, "requests/" + name)
        session = read(direct(path, "session.json"))
        pair = session["challenge"]
        require(
            session["checker"] == PIN
            and session["version"] == 1
            and pair.keys() == {"nonce", "request"}
            and str(pair["request"]) == name,
            "wrong checker, session or challenge",
        )
        for n in pair.values():
            require(
                type(n) is int and 0 < n < 2**64 and n not in self.challenges,
                "bad or repeated challenge",
            )
            self.challenges.add(n)
            self.inventory["ids/" + str(n)] = digest(encode(pair) + b"\n")
        for file, pin in pins.items():
            self.inventory[f"requests/{name}/{file}"] = pin
        return session

    def verify(
        self,
        name,
        view,
        prior,
        current,
        command,
        key,
        steps,
        actor,
        *,
        generated=None,
        submit=None,
        lost=None,
        requested=None,
    ):
        """Each call has a distinct private directory. No successful retry is allowed."""
        fresh = kept(prior["requests"], current["requests"], "prior checker record")
        require(
            len(fresh) == len(steps), "missing or extra checker decision at " + name
        )
        calls = {}
        for request in fresh:
            require(request.isascii() and request.isdigit(), "invalid request ID")
            root = local(self.tape.journal, "requests/" + request)
            pins = closed(root)
            require(
                identity(pins) == current["requests"][request],
                "terminal request changed",
            )
            session = self.request(request, pins)
            inv = read(direct(root, "invocation.json"))
            digest_key = inv["proposal"]["action"]["command"]
            require(digest_key not in calls, "duplicate operation")
            calls[digest_key] = root, pins, session, inv
        require(
            current["previousSha256"] == identity(self.inventory),
            "private journal drift",
        )

        receipts = []
        elf = None
        then = prior.get("utcUs", 0)
        run = local(self.app, "out/" + token(key)) if key is not None else None
        for step in steps:
            stage = STAGE.get(step, "authorize")
            code = action(command, step, key)
            require(code in calls, "wrong command preimage for " + step)
            root, pins, session, inv = calls.pop(code)
            stamp = session["operatorUnixMicros"]
            require(
                session["stage"] == stage
                and type(stamp) is int
                and then <= stamp <= current["utcUs"],
                "wrong stage, ordering or checker time",
            )
            then = stamp
            if requested is not None and step == steps[0]:
                require(root.name == requested, "unrelated request in reply")
            failure_here = lost if step == steps[-1] else None
            if failure_here:
                ordinal = sum(STAGE.get(s, "authorize") == stage for s in steps)
                loss_record(
                    failure_here, prior, current, root.name, stage, ordinal, name
                )
            receipt = receipt_row(root, session, pins, failure_here)
            source_only = step in SOURCE_ONLY
            require(source_only or generated, "missing generated inputs")
            caller = submit if step == "background-submit" else actor
            source = self.scope(key, view, None if source_only else generated)
            scope, tag = verify_scope(inv, command, step, key, caller, source)
            require(
                caller is not None
                or step == CANCEL
                or (failure_here and step in ("read", "background-submit")),
                "missing caller",
            )
            if step in SOURCE_ONLY or step == USE:
                require(tag not in self.callers, "repeated checker caller")
                self.callers.add(tag)
            if step in (PUBLISH, USE):
                elf = staged(run, inv)
            if self.replay:
                self.replay(root, run, view, scope, session, inv, failure_here)
            if step not in PRIVATE and not failure_here:
                sealed(local(run, "acceptance/" + root.name), receipt, pins)
                receipts.append("acceptance/" + root.name + "/receipt.json")
            else:
                require(
                    run is None or not local(run, "acceptance/" + root.name).exists(),
                    "receipt exported without consumption",
                )
            self.requests.append(
                {
                    "name": name,
                    "step": step,
                    "stage": stage,
                    "key": key,
                    "request": root.name,
                    "actor": caller,
                    "caller": tag,
                    "record": receipt["record"],
                    "status": "refused" if failure_here else "consumed",
                }
            )
        require(not calls and (lost is None or steps), "unused request or loss")
        return receipts, elf

    def record(self, name, reply, fault=None, lost=None, *, run=None):
        actor = reply["invocationId"]
        if actor is not None:
            require(token(actor) not in self.exposed, "duplicate invocation")
            self.exposed.add(actor)
        self.rows.append(
            {
                "case": name,
                "command": reply["command"],
                "runId": run or reply["runId"],
                "invocation": actor,
                "result": reply["result"],
                "exit": reply["exit"],
                "fault": fault,
                "loss": lost,
            }
        )

    def completed(self, name, doc, command, view, steps, lost, *, terminal=None):
        before, after = self.observe(name)
        key = token(doc["runId"])
        run = local(self.app, "out/" + key)
        subjects = self.tape.subjects
        ok = lost is None
        background = terminal is not None
        source = subjects.source_id(view)
        diagnostic = command == "check"
        unchanged_prior(
            before, after, key, source, ok and not diagnostic, job=background
        )
        version = None
        if background and ok:
            version = self.tape.version(run, name, after["runs"][key])
            self.versions[key] = version
        require(
            doc["projectId"] == "hello"
            and doc["snapshot"] == source
            and (version is not None or identity(files(run)) == after["runs"][key]),
            "different run or application",
        )
        state = run_state(run, subjects, view, steps if ok else steps[:-1], version)
        submit = requested = None
        if background:
            submit, requested = doc["invocationId"], doc["data"]["request"]
            actor = token(terminal["workerInvocationId"])
            require(actor not in self.exposed, "worker reuses an invocation")
            self.exposed.add(actor)
        else:
            actor = token(doc["invocationId"])
        receipts, elf = self.verify(
            name,
            view,
            before,
            after,
            command,
            key,
            steps,
            actor,
            generated=state["generated"],
            submit=submit,
            lost=lost,
            requested=requested,
        )
        run_evidence(run, state, receipts, actor, command, 0 if ok else 6, version)
        if not background:
            require(doc["diagnostics"] == state["diagnostics"], "different refusal")
            self.reply(run, doc, state, elf)
        if diagnostic:
            no_publication(run, state)
            require(
                doc["data"]["runRecord"]
                == {"path": "state.json", "sha256": sha(direct(run, "state.json"))},
                "different diagnostic run",
            )
        elif ok:
            require(elf and not state["diagnostics"], "incomplete positive")
            require(
                state["proof"]["receipt"] == receipts[-1], "publication receipt differs"
            )
            self.artifacts[key] = (state, elf)
        else:
            require(len(state["diagnostics"]) == 1, "wrong failed run")
            no_publication(run, state)
        return state

    def reply(self, run, doc, state, elf, *, historical=False):
        seen = set()
        for row in doc["artifacts"]:
            key = row["path"]
            require(
                key not in seen
                and sha(
                    direct(
                        self.versions[run.name][0]
                        if run.name in self.versions
                        and key in ("state.json", "diagnostics.jsonl")
                        else run,
                        key,
                    )
                )
                == row["sha256"],
                "stale or duplicate artifact",
            )
            seen.add(key)
        if doc["command"] == "dev":
            require(
                doc["data"]["inputSha256"] == identity(state["inputs"]),
                "wrong generation inputs",
            )
        if historical:
            require(
                {
                    "bin/hello",
                    "bin/publication.json",
                    state["proof"]["receipt"],
                    "state.json",
                }
                <= seen,
                "historical links missing after rejected use",
            )
        elif state["proof"] is not None:
            published(run, doc, state, state["proof"]["receipt"], elf)
        else:
            require(
                not any(k.startswith("bin/") for k in seen), "unexpected executable"
            )

    def reuse(self, key, name, doc, lost):
        before, after = self.observe(name)
        run = local(self.app, "out/" + key)
        subjects = self.tape.subjects
        view = self.tape.view
        source = subjects.source_id(view)
        require(
            doc["runId"] == key == before["latest"][source]
            and doc["projectId"] == "hello"
            and doc["snapshot"] == source
            and all(before[k] == after[k] for k in ("head", "jobs", "latest"))
            and after["runs"] == before["runs"] | {key: after["runs"][key]},
            "dev selected or created a different run",
        )
        activation(before, after, None if lost else source)
        old_state, old_elf = self.artifacts[key]
        old_files = self.versions[key][1]
        version = self.tape.version(run, name, after["runs"][key])
        self.versions[key] = version
        state = run_state(run, subjects, view, WORKER, version)
        actor = token(doc["invocationId"])
        receipts, elf = self.verify(
            name,
            view,
            before,
            after,
            "dev",
            key,
            (USE,),
            actor,
            generated=state["generated"],
            lost=lost,
        )
        require(elf == old_elf, "different staged ELF on reuse")
        # A failed use retains the last valid publication. The command log and
        # rejection stay in this run after a subsequent, independently granted use.
        expected = old_state["checkerReceipts"] + receipts
        require(
            state
            == old_state
            | {
                "checkerReceipts": expected,
                "diagnostics": old_state["diagnostics"] + doc["diagnostics"],
            },
            "unrelated mutation of the historical state",
        )
        run_evidence(run, state, expected, actor, "dev", 6 if lost else 0, version)
        self.reply(run, doc, state, elf, historical=bool(lost))
        additions = {
            "commands/" + actor + ".json": sha(
                direct(run, "commands/" + actor + ".json")
            )
        }
        if not lost:
            gate = receipts[0].removesuffix("/receipt.json")
            additions.update(
                {gate + "/" + k: v for k, v in files(local(run, gate)).items()}
            )
        require(
            not (old_files.keys() & additions.keys())
            and version[1]
            == old_files
            | additions
            | {k: version[1][k] for k in ("state.json", "diagnostics.jsonl")},
            "old evidence changed or unexpected generation, build or use",
        )
        self.artifacts[key] = (state, elf)

    def end(self, suite):
        state = self.previous
        actual = run_pins(self.app)
        expected = state["runs"].copy()
        # A refused submit reserves an empty run directory. The regular-file
        # transport has no member for it. Never exempt any nonempty tree.
        for key in expected.keys() - actual.keys():
            require(expected.pop(key) == identity({}), "missing run tree")
        require(
            self.tape.turn == 5
            and expected == actual
            and files(self.app, True) == self.tape.subjects.sources[self.tape.view],
            "incomplete mounts, application or output",
        )
        if self.tape.history:
            require(
                {p.name for p in (self.tape.root / "history").iterdir()}
                == self.tape.history,
                "unrelated history",
            )
            for key, version in self.versions.items():
                require(
                    identity(version[1]) == actual[key],
                    "historical branch not reconciled",
                )
        allowed = {"requests"} | ({"background"} if state["jobs"] else set())
        require(
            {p.name for p in self.tape.journal.iterdir()} == allowed
            and {p.name for p in (self.tape.journal / "requests").iterdir()}
            == set(state["requests"]),
            "unrelated journal entry",
        )
        if state["jobs"]:
            require(
                files(self.tape.journal / "background")
                == {key + ".json": pin for key, pin in state["jobs"].items()},
                "changed terminal jobs",
            )
        return {
            "format": "proven.decision.development.v1",
            "suite": suite,
            "eventsSha256": self.tape.done(),
            "frames": self.tape.steps,
            "cases": self.rows,
            "requests": self.requests,
            "versions": sorted(self.tape.history),
            "final": state,
            "journalSha256": identity(files(self.tape.journal)),
        }
