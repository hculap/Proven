"""Inert worker replay controls. No guest, sockets, compiler or launcher."""

import copy
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

HERE = Path(__file__).absolute().parent
REPO = HERE.parents[2]
sys.path[:0] = [str(REPO), str(HERE), str(HERE.parent), str(HERE.parent / "appliance"),
                str(REPO / "tests/sdk/developer"), str(REPO / "tests/sdk"),
                str(REPO / "toolchain/install-checks")]

import test_commission as fixtures
from common import digest, sha, tree
from toolchain.iteration.loopback import commission_audit as a
from toolchain.iteration.loopback import prepare
from toolchain.iteration.loopback import worker_observer as w
from toolchain.iteration.loopback import worker_review as review


def pin(value):
    return digest(value.encode())


def uid(n):
    return f"00000000-0000-4000-8000-{n:012x}"


def profile():
    library = dict(format="proven.worker-library.v1", releaseCredit=False, compilerSha256=w.CLIENT,
                   engineSha256=w.WORKER, workerSha256=w.COMPONENTS, cacheSha256=pin("archive"),
                   cacheManifestSha256=pin("cache"), librarySha256=pin("{}"), library={},
                   upstreamProjectionSha256=pin("steps"), coldReceiptSha256=pin("cold"),
                   restoreReceiptSha256=pin("restore"))
    approved = digest(w.encode(library) + b"\n")
    plan, _ = fixtures.profiles()
    plan["workerProgram"] = w.settings(library, approved)
    plan["warmGraphProto"] = dict(format="proven.warm-graph-proto.v1", releaseCredit=False)
    plan["inputs"]["experiment.txt"] = digest(w.MARKER)
    tools = [*prepare.NATIVE_TOOLS, HERE / "worker_observer.py", HERE.parent / "graph_wire.py"]
    plan["loopbackProbe"]["tools"] = {p.name: sha(p) for p in tools}
    return plan, library, approved


class Gate(unittest.TestCase):
    def test_only_explicit_unsigned_hello(self):
        plan, library, approved = profile()
        w.profile(plan, w.MARKER, library, approved)
        for k, v in (("signed", True), ("releaseCredit", 0), ("warmGraphProto", {}),
                     ("workerCommission", {}), ("rattleTicket", {}), ("rattleAction", {}),
                     ("reload", {}), ("sealedSdk", {}), ("rustPeer", {})):
            with self.subTest(key=k), self.assertRaises((ValueError, KeyError)):
                w.profile({**plan, k: v}, w.MARKER, library, approved)
        for k in plan["workerProgram"]:
            bad = {**plan, "workerProgram": {**plan["workerProgram"], k: pin("different")}}
            with self.subTest(field=k), self.assertRaises(ValueError):
                w.profile(bad, w.MARKER, library, approved)
        for marker in (w.MARKER.strip(), b"commission-restore-01\n", b"rust-peer-03\n"):
            with self.assertRaises(ValueError):
                w.profile(plan, marker, library, approved)
        with self.assertRaises(ValueError):
            w.profile(plan, w.MARKER, library, pin("unapproved"))
        with self.assertRaises(ValueError):
            w.profile(plan, w.MARKER, dict(library, releaseCredit=True), approved)
        del plan["loopbackProbe"]["tools"]["worker_observer.py"]
        with self.assertRaises(ValueError):
            w.profile(plan, w.MARKER, library, approved)

    def test_three_distinct_campaigns(self):
        plan, library, _ = profile()
        common = dict(mode="restore-only", signed=False, releaseCredit=False, run=5, attempt=1,
                      revision="b" * 40, repository="hculap/Proven",
                      workflow=".github/workflows/worker-commission.yml",
                      commission=dict(name="worker-commission-1", id=11, zipSha256=pin("kit"),
                                      tarSha256=pin("kit tar")),
                      cold=dict(name="worker-cold-1", id=12, zipSha256=pin("cold"),
                                tarSha256=library["cacheSha256"]),
                      inventorySha256=pin("control"), coldReceiptSha256=pin("issued"),
                      reviewSha256=pin("review"), projectionSha256=pin("cold projection"),
                      commandSha256=pin("cold command"), dispatchSha256=pin("dispatch"),
                      workerSha256=w.COMPONENTS, cacheManifestSha256=library["cacheManifestSha256"])
        checks = dict(observedImages=51, cacheFiles=1, graphSha256=pin("graph"),
                      spawnsSha256=pin("cold spawns"), librarySha256=library["librarySha256"],
                      upstreamProjectionSha256=library["upstreamProjectionSha256"])
        library["library"] = {"proof-edges.json": [], "theorems.json": {}}
        with tempfile.TemporaryDirectory() as home:
            root = Path(home)

            def save(doc):
                data = w.encode(doc) + b"\n"
                key = digest(data)
                (root / (key + ".json")).write_bytes(data)
                return key

            cold = save(dict(common, format="proven.cold-replay.v1", result="MATCH", checks=checks))
            auth = save(dict(common, format="proven.worker-restore-authorization.v1", assessmentSha256=cold))
            base = {k: library[k] for k in ("workerSha256", "compilerSha256", "engineSha256", "cacheSha256",
                                            "cacheManifestSha256", "upstreamProjectionSha256", "librarySha256")}
            record = dict(base, format="proven.restore-replay.v1", signed=False, releaseCredit=False,
                          run=7, revision="a"*40, attempt=1, repository="hculap/Proven", result="MATCH",
                          workflow=".github/workflows/worker-restore.yml", authorizationSha256=auth,
                          restored=56, executed=0, coldAssessmentSha256=cold,
                          coldRun=5, coldRevision=common["revision"], rawColdReceiptSha256=common["coldReceiptSha256"],
                          coldProjectionSha256=common["projectionSha256"], graphSha256=checks["graphSha256"],
                          spawnsSha256=pin("restore spawns"), commandSha256=pin("restore command"),
                          projectionSha256=pin("restored"), checks=dict(cacheFiles=1, proofEdges=0, theorems=0))

            def check(doc):
                key = save(doc)
                return review.lineage(root, plan, dict(library, coldReceiptSha256=cold,
                                                       restoreReceiptSha256=key), {"cas": "irrelevant"})

            self.assertEqual(check(record)[0]["run"], 5)
            for k, v in (("run", 5), ("run", 2), ("revision", plan["revision"]),
                         ("executed", 1), ("restored", 57), ("releaseCredit", True),
                         ("coldAssessmentSha256", pin("changed")), ("commandSha256", common["commandSha256"]),
                         ("graphSha256", pin("other")), ("spawnsSha256", checks["spawnsSha256"])):
                with self.subTest(field=k), self.assertRaises(ValueError):
                    check({**record, k: v})
            (root / (auth + ".json")).write_bytes(b"{}")
            with self.assertRaises(ValueError):
                check(record)

    def test_idle_wire(self):
        nonce = uid(9)
        previous = [[uid(3), pin("last")]]
        valid = a.wire([nonce, 1, pin("last"), {}]) + b"\n"
        self.assertEqual(w.response(valid, nonce, previous, {})[1], 1)
        for raw in (valid[:-1], valid + valid, valid.replace(b"{}", b"{ }"), valid + b"\n",
                    valid.replace(b",1,", b",true,"), valid.replace(nonce.encode(), uid(6).encode()),
                    valid.replace(pin("last").encode(), pin("wrong").encode())):
            with self.assertRaises(ValueError):
                w.response(raw, nonce, previous, {})

        class Wire:
            def __init__(self, chunks):
                self.chunks, self.out = list(chunks), []

            def sendall(self, data):
                self.out.append(data)

            def recv(self, _):
                return self.chunks.pop(0)

        with patch.object(w.select, "select", return_value=([], [], [])):
            channel = Wire([valid[:13], valid[13:], b"K"])
            self.assertEqual(w.inspect_tip(channel, nonce, previous, {}), valid)
            self.assertEqual(channel.out, [b"I" + nonce.encode(), b"A"])
            for pieces in ([b""], [valid, b""], [valid, b"KA"], [valid + b"x\n"]):
                with self.assertRaises(ValueError):
                    w.inspect_tip(Wire(pieces), nonce, previous, {})

    def test_only_closed_anchored_runs(self):
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp) / "out"
            src.mkdir()
            records = {}
            for n in range(4):
                name = f"p-{n:032x}"
                folder = src / name
                folder.mkdir()
                (folder / "test").write_bytes(b"sample")
                records[name] = dict(runId=name, files=tree(folder))
            dest = Path(tmp) / "duplicate"
            dest.write_bytes(b"sample")
            self.assertEqual(tree(src), review.closed_runs(src, records)["files"])
            with patch.object(review, "MAX_BYTES", 23), self.assertRaises(ValueError):
                review.closed_runs(src, records)
            (folder / "test").write_bytes(b"change")
            with self.assertRaises(ValueError):
                review.closed_runs(src, records)
            (folder / "test").unlink()
            (folder / "test").symlink_to(dest)
            with self.assertRaises(ValueError):
                review.closed_runs(src, records)

    def test_no_unobserved_image_or_automatic_credit(self):
        with self.assertRaises(ValueError):
            review.accepted({"status": "OBSERVED", "unobservedImages": {"baseline": ["body"]}})


def node(ino, mode=0o100555, size=40, device=9):
    return dict(device=device, inode=ino, uid=1001, gid=1001, mode=mode, links=1, bytes=size,
                modified=[2, 1], changed=[2, 1])


def epoch():
    products = {k: pin(k) for k in w.NAMES}
    files = {f"cas/{v[:2]}/{v}": v for v in products.values()}
    members = {k: dict(sha256=pin(k), producer=node(n), installed=node(n, 0o100444, device=6))
               for n, k in enumerate(w.NAMES, 100)}
    enrolled = dict(planSha256=pin("plan"), upstreamSha256=pin("prior"), engineSha256=w.WORKER,
                    casSha256=a.stamp(dict(sorted(files.items()))), productsSha256=a.stamp(products),
                    project="hello", peerPid=2, peerStart=1, uid=1001, gid=1001,
                    sdkDevice=6, sdkMount=7, workDevice=9, workMount=8, members=members)
    return enrolled, files, products


def run(number=1):
    return dict(invocation=uid(number), peer=dict(pid=2, start=1, uid=1001, gid=1001, device=6),
                server=dict(pid=3, start=2), planSha256=pin("plan"),
                startNs=1000 * number, stopNs=1000 * number + 400, elapsedNs=380)


def linked(epoch, request, rule):
    records = []
    for n, member in enumerate(sorted(set(w.NAMES) & rule["inputs"].keys())):
        origin, target = map(str, w.location(member, pin(member)))
        source = epoch["members"][member]
        parent = node(200 + n, mode=0o40755)
        before = dict(parent=parent, link=node(300 + n, 0o120777, len(origin)), file=source["producer"])
        active = dict(parent=parent, link=node(400 + n, 0o120777, len(target)), file=source["installed"])
        records.append(dict(epochSha256=a.stamp(epoch), requestSha256=a.stamp(request),
                            actionSha256=rule["actionSha256"], member=member, sha256=pin(member),
                            original=origin, target=target, before=before, active=active, after=copy.deepcopy(active)))
    return records


class Custody(unittest.TestCase):
    def test_cas_and_immutable_mounts(self):
        enrolled, files, products = epoch()
        measurement = dict(sdkMount="7 2 0:6 / /sdk ro", sdkDevice=6)

        def check(value, index=files, restored=products):
            return review.enrollment(value, run(), pin("prior"), measurement, 9, index, restored)

        self.assertEqual(len(check(enrolled)), 29)
        for name, value in (("peerPid", 7), ("sdkMount", 6), ("workMount", 7), ("sdkDevice", 4),
                            ("upstreamSha256", pin("stale")), ("engineSha256", pin("changed"))):
            with self.subTest(name=name), self.assertRaises(ValueError):
                check({**enrolled, name: value})
        for name, value in (("inode", 101), ("mode", 0o100644), ("links", 2), ("bytes", 39), ("uid", 0)):
            mutated = copy.deepcopy(enrolled)
            mutated["members"][w.NAMES[0]]["installed"][name] = value
            with self.subTest(name=name), self.assertRaises(ValueError):
                check(mutated)
        with self.assertRaises(ValueError):
            check(enrolled, index={})
        with self.assertRaises(ValueError):
            check(enrolled, restored={**products, "extra": pin("unrelated")})

    def test_each_binding_before_active_after(self):
        enrolled = epoch()[0]
        request = dict(inode=1, nonce=pin("test"))
        rule = dict(mnemonic="RattleTheorem", actionSha256=pin("action"),
                    inputs={k: False for k in w.NAMES if k.endswith(".contracts")})
        records = linked(enrolled, request, rule)

        def check(items):
            return review.bindings({"request": request, "bindings": items}, rule, enrolled)

        self.assertEqual(check(records), 7)
        for items in (records[1:], records[::-1], records + records[:1]):
            with self.assertRaises(ValueError):
                check(items)
        for key in ("member", "sha256", "target", "original", "epochSha256", "actionSha256", "requestSha256"):
            with self.subTest(key=key), self.assertRaises(ValueError):
                check([{**records[0], key: "different"}, *records[1:]])
        for view in ("before", "active", "after"):
            for member in ("parent", "link", "file"):
                mutated = copy.deepcopy(records)
                mutated[0][view][member]["device"] = 222
                with self.subTest(view=view, member=member), self.assertRaises(ValueError):
                    check(mutated)
        body = {"mnemonic": "RattleBodies", "inputs": {}}
        self.assertEqual(review.bindings({"request": request}, body, enrolled), 0)
        with self.assertRaises(ValueError):
            review.bindings({"request": request, "bindings": []}, body, enrolled)


def when(value):
    return {"wallNs": value, "elapsedNs": value - 50}


def turn(number, *, role="hello.theorem", previous=None, exit_code=0):
    """Construct a client, server and compiler exchange with independent wire frames."""
    live = previous is not None and previous["stopped"] is None
    generation = 1 if previous is None else previous["offer"]["generation"] + int(not live)
    ticket = previous["offer"]["ticket"] + 1 if live else 1
    program = run(number)
    key = a.h.BIN + "app/" + role
    command = [w.DRIVER, "verdict" if role == "hello.verdict" else "theorem",
               "--crate-name", "hello", "--output", key]
    if role == "hello.tests.theorem":
        command.append("--tests")
    rule = dict(owner="//app:hello", primary=key, argv=command, mnemonic="RattleTheorem",
                inputs={k: False for k in w.NAMES if k.endswith(".contracts")},
                actionSha256=pin("action"), spawnSha256=a.stamp(command))
    result = dict(exit=exit_code, primary=None if exit_code else pin("output"), inputsSha256=pin("inputs"),
                  outputsSha256=pin("outputs"), spawnWindowMs=[0, 0])
    row = fixtures.receipt(program, rule, pin("approval"), result, number)
    request = row["request"]
    t = program["startNs"]
    argv = [w.ENGINE, "--proven-session-v2", *command[1:]]
    p = 2000 + 100 * number
    ident = dict(pid=p, start=8, thread=p+1, session=uid(p), pipes=[p+2, p+3, p+4],
                 ownerFds=[p+5, p+6, p+7], ownerPid=2, pidFd=p+8, procFd=p+9, idleFd=p+10,
                 device=6, inode=7, compilerSha256=w.WORKER, argvSha256=a.stamp(argv))
    if live:
        ident = previous["entered"]["identity"]
    offer = dict(role=role, session=ident["session"], generation=generation, ticket=ticket,
                 driverArgvSha256=a.stamp(command), argvSha256=a.stamp(argv))
    nonce = request["nonce"]
    entered = dict(identity=ident, answer=f"504102{ticket:02x}{nonce}")
    proc = dict(pid=ident["pid"], start=ident["start"], observedImage=True, startNs=t+20, stopNs=t+50,
                elapsedNs=30, compiler=w.ENGINE, compilerSha256=w.WORKER)
    message = b"app/proofs/Lib.antt:9:41\n" if exit_code else b""
    returned = dict(process=proc, answer=f"50{70 if exit_code else 86:02x}02{ticket:02x}{nonce}",
                    exit=exit_code, stderrHex=message.hex())
    shutdown = dict(identity=ident, offer=offer, exit=exit_code, requests=ticket,
                    stderrBytes=len(message), stderrSha256=digest(message), stoppedAt=when(t+45))
    trace = dict(offer=offer, nonce=nonce, sandbox=number, device=9, inode=request["inode"], driverArgv=command,
                 argv=argv, previousSha256=a.stamp(previous) if previous else None,
                 born=previous["born"] if live else when(t+6), activated=when(t+9),
                 enteredAt=when(t+12), released=when(t+20), returnedAt=when(t+50), finished=when(t+80),
                 token=f"{ticket:02x}{number:08x}{nonce}", entered=entered, go=f"504702{ticket:02x}{nonce}",
                 returned=returned, stopped=shutdown if exit_code else None, emptyTest=False)
    grant = row["grant"]
    grant.update(generation=offer, entered=entered)
    ready = row["ready"]
    ready["grantSha256"] = a.stamp(grant)
    reply = dict(readySha256=a.stamp(ready), returned=returned)
    end = dict(grantSha256=a.stamp(grant), readySha256=a.stamp(ready), resultSha256=a.stamp(reply),
               process=proc, exit=exit_code)
    row.update(result=reply, completion=end, acknowledged=dict(completionSha256=a.stamp(end), nonce=nonce),
               trace=trace, startedNs=t+19, closedNs=t+81)
    return row, rule, program, result, message


def verify(inputs, tickets):
    row, rule, program, result, message = inputs
    return review.ticket(row, rule, program, pin("approval"), result, tickets, set(), set(), set(), message)


class Live(unittest.TestCase):
    def test_command_window_cannot_replace_the_actual_spawn_window(self):
        run = dict(startNs=1, stopNs=100_000_000)
        row = dict(acceptedNs=10_000_000, closedNs=21_999_998)
        review.spawn_interval(run, row, [10, 20])
        for delta in (dict(acceptedNs=9_999_999), dict(closedNs=21_999_999),
                      dict(closedNs=22_000_000),
                      dict(closedNs=10_000_000)):
            with self.assertRaisesRegex(ValueError, "outside its own spawn"):
                review.spawn_interval(run, {**row, **delta}, [10, 20])

    def test_active_then_rejected_then_fresh_generation(self):
        tickets = review.Tickets(set())
        prior = None
        for number in range(1, 5):
            item = turn(number, previous=prior, exit_code=int(number == 3))
            proof = verify(item, tickets)
            prior = item[0]["trace"]
            self.assertEqual(proof["retired"], number == 3)
            self.assertEqual(proof["offer"]["generation"], 1 + (number == 4))
            self.assertEqual(proof["offer"]["ticket"], [1, 2, 3, 1][number-1])
            self.assertEqual(bool(tickets.idle()), number != 3)

    def test_worker_must_use_real_ancestry_frames_and_process(self):
        valid = turn(1)
        for modify in (
            lambda row: row["family"]["wrapper"].update(parent=1),
            lambda row: row["grant"].update(commandSha256=pin("different")),
            lambda row: row["trace"].update(token="moved"),
            lambda row: row["trace"].update(go="stale"),
            lambda row: row["trace"].update(previousSha256=pin("other")),
            lambda row: row["trace"]["entered"].update(answer="other"),
            lambda row: row["trace"]["entered"]["identity"].update(ownerPid=3),
            lambda row: row["trace"]["entered"]["identity"].update(ownerFds=[3, 4, 5]),
            lambda row: row["trace"]["entered"]["identity"].update(pipes=[2, 2, 5]),
            lambda row: row["trace"]["returned"].update(exit=1),
            lambda row: row["trace"]["returned"]["process"].update(observedImage=False),
            lambda row: row["completion"].update(resultSha256=pin("stale")),
            lambda row: row["acknowledged"].update(nonce=pin("other")),
            lambda row: row.update(issuedNs=1009),
            lambda row: row.update(closedNs=row["receivedNs"] + 4),
            lambda row: row["trace"]["returnedAt"].update(elapsedNs=1),
        ):
            changed = copy.deepcopy(valid)
            modify(changed[0])
            with self.assertRaises(ValueError):
                verify(changed, review.Tickets(set()))

    def test_no_generation_break_or_failure_mask(self):
        tickets = review.Tickets(set())
        old = turn(1)
        verify(old, tickets)
        with self.assertRaises(ValueError):
            verify(turn(2), tickets)
        for variant in ("wrong transcript", "missing stop", "different exit"):
            failed = turn(2, previous=old[0]["trace"], exit_code=1)
            if variant == "wrong transcript":
                failed = (*failed[:-1], b"unrelated failure")
            elif variant == "missing stop":
                failed[0]["trace"]["stopped"] = None
            else:
                failed[0]["trace"]["stopped"]["exit"] = 0
            with self.subTest(variant=variant), self.assertRaises(ValueError):
                verify(failed, copy.deepcopy(tickets))

    def test_complete_ordered_retirement(self):
        tickets = review.Tickets(set())
        stops = []
        for n, role in enumerate(sorted(w.ROLES), 1):
            item = turn(n, role=role)
            verify(item, tickets)
            trace = item[0]["trace"]
            stops.append(dict(identity=trace["entered"]["identity"], offer=trace["offer"],
                              exit=0, requests=1, stderrBytes=0, stderrSha256=digest(b""),
                              stoppedAt=when(5000+n)))
        valid = a.wire(stops)
        self.assertEqual(len(tickets.shutdown(valid + b"\n", 5000, 5010)["pids"]), 3)
        for data in (valid, a.wire(stops[:-1])+b"\n", a.wire(stops[::-1])+b"\n", valid+b"\n\n"):
            with self.assertRaises(ValueError):
                tickets.shutdown(data, 5000, 5010)
        with self.assertRaises(ValueError):
            tickets.shutdown(valid + b"\n", 5010, 5020)

    def test_journal_and_boundary_census(self):
        row, rule, command, result, stderr = turn(1)
        command.update(code=0)
        state = SimpleNamespace(seen=set(), requests=[], admission={"peer": {"ids": [2]}})
        program = review.Program({}, {}, state)
        program.epoch = epoch()[0]
        row["bindings"] = linked(program.epoch, row["request"], rule)
        trace = row["trace"]
        idle = {"hello.theorem": dict(identity=trace["entered"]["identity"],
                                      generation=1, number=1, lastSha256=a.stamp(trace))}
        key = rule["primary"]
        journal = dict(format="proven.compiler-actions.v1", approvalSha256=pin("approval"),
                       invocation=command["invocation"], commands={key: row}, idle=idle, enrollment=program.epoch)
        args = (journal, command, pin("approval"), {key: rule}, {key: result, a.h.APP: {}}, stderr)
        with self.assertRaises(ValueError):
            copy.deepcopy(program).replay(a.wire(journal)+b"\n", *args)
        accepted = program.replay(a.wire(journal), *args)
        self.assertEqual(accepted["commands"][key]["bindings"], 7)
        program.paths = {"/work/actions"}
        fixed = {"/work/actions": 9}
        descriptors = [9, *range(2105, 2111)]
        item = dict(idle=idle, fixed=fixed, descriptors=descriptors)
        program.census(item, idle)
        for change in (dict(idle={}), dict(descriptors=descriptors + [10]), dict(fixed={"/work/actions": 10})):
            with self.assertRaises(ValueError):
                program.census({**item, **change}, idle)
        with self.assertRaises(ValueError):
            program.replay(a.wire(journal), *args)


if __name__ == "__main__":
    unittest.main()
