"""Offline digest-based review of the originally supplied decision archive."""

import hashlib
import json
import subprocess
import tarfile
import zipfile
from pathlib import Path

assert __debug__
HERE = Path(__file__).absolute().parent
BASE = HERE.parent
ARCHIVE = BASE / "decision.tar.zst"
JOB = BASE.parents[0] / "runs/job-156772335268.log"
PIN = "844730a141ffa82faf618906a83d5de78625feeaad57342bb9d1e557739c2854"
TEST = "evidence/decision/test/"
TGT = "006-modern-test-prove-2/"
RET = "retained/checker/requests/"
PREV = "004-modern-test-authorize-2/"
MIB = 1024**2


def digest(b):
    return hashlib.sha256(b).hexdigest()


def pin(f):
    assert f.resolve(strict=True) == f and f.is_file()
    with f.open("rb") as s:
        return hashlib.file_digest(s, "sha256").hexdigest()


def pairs(c):
    assert len(c) == len(dict(c))
    return dict(c)


def parse(b):
    return json.loads(b, object_pairs_hook=pairs)


def stream():
    assert pin(ARCHIVE) == PIN
    files, raw, order, total = {}, {}, [], 0
    seen = set()
    with subprocess.Popen(
        ["/usr/bin/zstd", "-qdc", "-M256MB", str(ARCHIVE)],
        stdout=subprocess.PIPE,
        env={},
    ) as proc:
        with tarfile.open(fileobj=proc.stdout, mode="r|", bufsize=MIB) as src:
            for t in src:
                name = t.name
                assert (
                    not name.startswith("/")
                    and Path(name).as_posix() == name
                    and ".." not in Path(name).parts
                )
                assert name not in seen
                seen.add(name)
                order.append(name + ("/" if t.isdir() else ""))
                if t.isdir():
                    continue
                total += t.size
                assert (
                    name not in files
                    and t.isfile()
                    and not t.issparse()
                    and total < 16 * 1024**3
                    and len(files) < 200000
                    and t.size <= 2 * 1024**3
                )
                f = src.extractfile(t)
                testing = name.startswith(TEST)
                select = (
                    testing
                    and t.size < 8 * MIB
                    and (
                        not name.startswith(TEST + "retained/out/")
                        or name.endswith(
                            (
                                "/state.json",
                                "/result.json",
                                "/receipt.json",
                                "/publication.json",
                                "/request.json",
                            )
                        )
                        or "/commands/" in name
                    )
                )
                if select or name in (
                    "checksums.txt",
                    "evidence/decision/outcomes.json",
                    "evidence/decision/plan.json",
                    "evidence/run-id",
                    "evidence/runner.txt",
                    "evidence/proven.sha256",
                    "evidence/inspect.sha256",
                    "evidence/controller-status.log",
                ):
                    b = raw[name] = f.read()
                    files[name] = digest(b)
                else:
                    h = hashlib.sha256()
                    while chunk := f.read(MIB):
                        h.update(chunk)
                    files[name] = h.hexdigest()
        assert not any(proc.stdout.read())
        assert proc.wait() == 0
    assert (BASE / "filelist").read_text().splitlines() == order
    return files, raw


REV = "eb28db19e760a4a5729c2cd87b154959b521aa1c"
RUN = "gh-50800249825-1"
ZIP = "d425c87b63fb2a34ee6f48d466c2d82dc1b813b8d468bae1657777ad6b4b8b73"
LOG = "d0ba38adce583195d30ab1f89a8ea2647390a816da6825d3245fbca202285710"
LIST = "dae44a989e10dc70925dc86ffd2b1231cd307bb22ab94b0db848cf64bb1cf37a"
PROOF = "005-cli-certify-positive-1/"
SPEC = {"authorize": 1, "prove": 3}
GATES = [
    ("prove", "use-checked-program"),
    ("authorize", "test-ready"),
    ("authorize", "tests/unit"),
    ("prove", "unit-observations"),
]
CHECKER = {
    "binding": "1170982cdc6e0d8db52655896fd5e1d144de6f658aa8c07fe70d566b0569eb67",
    "compiler": "f33002fbf311d44a0c1d4df229dbcbed5bdb06e401a992fb12f615fdc35747e0",
    "verdictAction": "b09ee8b3a982420f33e34f14d1800fe471075d61d027858b593af581e1c95943",
    "publishAction": "69e167c7e6e3cd49a8ff912f09518c4d47229d636643aadc52beb9af77bc4bdb",
    "elf": "c03208a2e5f3e77d53b816fb546c696f21be060dbebe512fa7d1609ead449a5d",
}


def encoded(obj):
    return json.dumps(
        obj, sort_keys=True, ensure_ascii=False, separators=(",", ":")
    ).encode()


def identity(obj):
    return digest(encoded(obj))


def control():
    assert pin(JOB) == LOG and pin(BASE / "filelist") == LIST
    log = JOB.read_bytes()
    for b in (
        ZIP.encode(),
        b"decision-modern-late-1",
        b"17442980010",
        REV.encode(),
        b"starting 006-modern-test-prove-2",
        b"refusal did not block acceptance",
    ):
        assert b in log
    archive = BASE / "faults.zip"
    assert pin(archive) == ZIP
    with zipfile.ZipFile(archive) as z:
        assert z.namelist() == [ARCHIVE.name]
        with z.open(ARCHIVE.name) as src:
            assert hashlib.file_digest(src, "sha256").hexdigest() == PIN


def tracked():
    git = ["/usr/bin/git", "--no-replace-objects"]
    tree = subprocess.check_output([*git, "ls-tree", "-rz", REV], env={})
    with subprocess.Popen(
        [*git, "cat-file", "--batch"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        env={},
    ) as proc:
        ret = {}
        for row in tree.split(b"\x00")[:-1]:
            info, key = row.split(b"\t", 1)
            mode, kind, oid = info.split()
            assert mode in [b"100644", b"100755"] and kind == b"blob"
            proc.stdin.write(oid + b"\n")
            proc.stdin.flush()
            observed, fmt, size = proc.stdout.readline().split()
            assert (observed, fmt) == (oid, kind)
            data = proc.stdout.read(int(size))
            assert len(data) == int(size) and proc.stdout.read(1) == b"\n"
            path = key.decode()
            assert path not in ret
            ret[path] = digest(data)
        proc.stdin.close()
        assert proc.wait() == 0
    return ret


def proof_of_control(files, raw):
    p = tracked()
    assert (
        raw["evidence/proven.sha256"]
        == "".join(f"{v}  {k}\n" for k, v in p.items()).encode()
    )
    assert (
        raw["checksums.txt"]
        == "".join(
            f"{files[k]}  {k}\n" for k in sorted(files.keys() - {"checksums.txt"})
        ).encode()
    )
    assert (
        raw["evidence/run-id"] == RUN.encode() + b"\n"
        and not raw["evidence/controller-status.log"]
    )
    plan = parse(raw["evidence/decision/plan.json"])
    assert plan["group"] == "modern-late" and plan["runId"] == RUN
    assert plan["cases"] == {
        "test": [["authorize", 2], ["prove", 2]],
        "mutate": [["authorize", x] for x in range(2, 7)] + [["prove", 2]],
    }
    assert parse(raw["evidence/decision/outcomes.json"]) == {
        "mutate": "OBSERVED",
        "test": "FAILED",
    }
    local = {
        f.relative_to(BASE / "call6").as_posix(): pin(f)
        for f in (BASE / "call6").rglob("*")
        if f.is_file()
    }
    assert (
        local
        and local.items() <= files.items()
        and all(k.startswith(TEST + TGT + "client/") for k in local)
    )
    return {
        "tracked": len(p),
        "trackedManifestSha256": files["evidence/proven.sha256"],
        "fileCount": len(files),
        "manifestSha256": files["checksums.txt"],
        "copiesCompared": len(local),
    }


def analyze(files, raw):
    def get(x):
        b = raw[TEST + x]
        assert digest(b) == files[TEST + x]
        return b

    def doc(x):
        return parse(get(x))

    def nodes(path):
        return {
            k.removeprefix(TEST + path): v
            for k, v in files.items()
            if k.startswith(TEST + path)
        }

    def frames(path):
        return [parse(b) for b in get(path).splitlines()]

    assert nodes("retained/") == doc("retained.json")
    assert set(nodes(TGT)) == {
        "before.json",
        *(
            "client/" + s
            for s in ["command.json", "stdin", "stdout", "stderr", "observer.json"]
        ),
    }
    assert (
        get("failure.log")
        .rstrip()
        .endswith(b"ValueError: refusal did not block acceptance")
    )
    assert len({k.split("/")[0] for k in nodes("") if k[0].isdigit()}) == 6
    op = doc("retained/operator.json")
    assert op["active"] is True and op["revision"] == REV and "test" in op["mcp"]
    grant = files[TEST + "retained/operator.json"]
    cli = op["cliSha256"]
    assert cli.encode() in raw["evidence/inspect.sha256"]
    b6 = doc(TGT + "before.json")
    assert b6["previous"] == doc(PROOF + "after.json")["current"]
    assert b6["artifacts"] == doc(PROOF + "after.json")["artifacts"]
    ids = set()
    sessions = {}
    for name in {k.split("/")[0] for k in nodes(RET)}:
        d = RET + name + "/"
        session = doc(d + "session.json")
        c = session["challenge"]
        stage = session["stage"]
        assert (
            session["version"] == 1 and session["checker"] == CHECKER and stage in SPEC
        )
        assert (
            session["timeoutMicros"] == 30000000 and session["operatorUnixMicros"] > 0
        )
        assert set(c) == {"nonce", "request"} and str(c["request"]) == name
        for val in c.values():
            assert type(val) == int and 0 < val < 2**64 and val not in ids
            ids.add(val)
            assert doc("retained/checker/ids/" + str(val)) == c
        final = doc(d + "final.json")
        lost = final["status"] == "refused"
        leaf = "lost-stdout" if lost else "stdout"
        assert set(nodes(d)) == {
            "final.json",
            "invocation.json",
            "session.json",
            "process.json",
            "identities.json",
            "stdin",
            "stderr",
            leaf,
        }
        hashes = nodes(d)
        hashes.pop("final.json")
        hashes["stdout"] = hashes.pop(leaf)
        failure = (
            {
                "kind": {"cause": "storage"},
                "message": "missing checker trace file",
                "request": c["request"],
            }
            if lost
            else None
        )
        assert final == {
            "status": "refused" if lost else "consumed",
            "failure": failure,
            "challenge": c,
            "files": hashes,
        }
        proc = doc(d + "process.json")
        duration = proc["elapsedMicros"]
        assert 0 < duration <= session["timeoutMicros"] and proc == {
            "sent": len(get(d + "stdin")),
            "exit": 0,
            "signal": None,
            "elapsedMicros": duration,
            "failure": None,
        }
        header = f"1 {SPEC[stage]} {c['nonce']} {c['request']} ".encode()
        assert (
            get(d + "stdin").startswith(header)
            and get(d + leaf) == header + b"0\n"
            and get(d + "stderr") == b""
        )
        sessions[name] = session
    assert len(sessions) == 20 and len(ids) == 40
    ordered = sorted(sessions, key=lambda k: sessions[k]["operatorUnixMicros"])
    assert len({s["operatorUnixMicros"] for s in sessions.values()}) == len(ordered)

    def prefix(n):
        return {q: files[TEST + RET + q + "/final.json"] for q in ordered[:n]}

    def stages(start, stop):
        return [sessions[k]["stage"] for k in ordered[start:stop]]

    for i, (before, after) in enumerate(
        [(0, 3), (3, 7), (7, 10), (10, 13), (13, 16)], 1
    ):
        call = next(
            k.split("/")[0] + "/" for k in nodes("") if k.startswith(f"{i:03d}-")
        )
        assert doc(call + "before.json")["previous"] == prefix(before) and doc(
            call + "after.json"
        )["current"] == prefix(after)
        assert stages(before, after) == (
            ["authorize", "authorize", "prove"]
            if i % 2
            else [x[0] for x in GATES][: after - before]
        )
        result = doc(call + "record.json")["result"]
        assert result["code"] == (6 if i == 4 else 0)
    assert b6["previous"] == prefix(16) and stages(16, 20) == [x[0] for x in GATES]
    assert [
        i
        for i, q in enumerate(ordered, 1)
        if doc(RET + q + "/final.json")["status"] != "consumed"
    ] == [13]
    q4 = ordered[12]
    ref = RET + q4 + "/"
    lost = doc(PREV + "lost.json")
    r4 = doc(PREV + "record.json")
    assert (
        lost["request"],
        lost["event"],
        lost["previousCount"],
        lost["ordinal"],
        lost["stage"],
    ) == (q4, "archive-result-loss", 10, 2, "authorize")
    assert (
        lost["retained"] == "requests/" + q4 + "/lost-stdout"
        and lost["stdoutSha256"] == files[TEST + ref + "lost-stdout"]
    )
    assert (
        lost["finalSha256"] == files[TEST + ref + "final.json"]
        and lost["failure"] == doc(ref + "final.json")["failure"]
    )
    assert (
        r4["startNs"]
        <= lost["startNs"]
        <= lost["lostNs"]
        <= lost["stopNs"]
        <= r4["stopNs"]
    )
    assert (
        r4["result"]["diagnostic"] == "CHECKER_REJECTED"
        and r4["result"]["result"] == "REJECTED"
    )
    prior = {}
    for name in ordered[:10]:
        prior.update(
            {
                "requests/" + name + "/" + k: v
                for k, v in nodes(RET + name + "/").items()
            }
        )
        for v in sessions[name]["challenge"].values():
            path = "ids/" + str(v)
            prior[path] = files[TEST + "retained/checker/" + path]
    assert identity(prior) == lost["previousSha256"]

    def mcp(call):
        assert not get(call + "client/stderr")
        spec = doc(call + "client/command.json")
        assert (
            spec["tool"] == "test"
            and spec["version"] == "modern"
            and spec["protocolVersion"] == "2026-07-28"
        )
        assert (
            spec["authoritySha256"] == grant
            and spec["cliSha256"] == cli
            and spec["expected"] == "CHECKER_REJECTED"
        )
        assert spec["cwd"] == op["application"] and spec["arguments"] == {
            "runId": spec["requestedRun"],
            "snapshot": spec["snapshot"],
            "projectId": spec["projectId"],
        }
        req, rep = [frames(call + "client/" + k) for k in ["stdin", "stdout"]]
        assert [x["method"] for x in req] == [
            "server/discover",
            "tools/list",
            "tools/call",
        ]
        assert (
            len(rep) == 3
            and [x["id"] for x in rep] == [x["id"] for x in req]
            and all(x["jsonrpc"] == "2.0" for x in req + rep)
        )
        assert req[-1]["params"]["arguments"] == spec["arguments"]
        result = rep[-1]["result"]
        assert result["isError"] == (call == PREV)
        return spec, result["structuredContent"]

    _, denial = mcp(PREV)
    assert (
        denial["exit"] == 6
        and denial["result"] == "REJECTED"
        and not denial["complete"]
    )
    assert (
        len(denial["diagnostics"]) == 1
        and denial["diagnostics"][0]["code"] == "CHECKER_REJECTED"
    )
    assert denial["diagnostics"][0]["facts"] == ["request " + q4, "kind Storage"]
    assert denial["diagnostics"][0]["message"] == "missing checker trace file"
    meta, ok = mcp(TGT)
    rid = meta["requestedRun"]
    run = "retained/out/" + rid + "/"
    state = doc(run + "state.json")
    assert (
        state["runId"]
        == rid
        == ok["runId"]
        == doc(PROOF + "record.json")["result"]["runId"]
    )
    assert state["verifiedTests"] is True and len(state["checkerReceipts"]) == 7
    assert (
        state["revision"] == REV
        and state["sourceId"] == meta["snapshot"] == ok["snapshot"]
    )
    assert (
        ok["exit"] == 0
        and ok["result"] == "TESTED"
        and ok["command"] == "test"
        and ok["proof"] == "PROVED"
        and ok["complete"]
        and not ok["diagnostics"]
    )
    pub = doc(run + "bin/publication.json")
    assert (
        pub["status"] == "PROVED"
        and pub["identity"] == files[TEST + run + pub["executable"]] == ok["sha256"]
    )
    assert meta["previous"] == {
        "elf": "out/" + rid + "/" + pub["executable"],
        "sha256": ok["sha256"],
        "publicationSha256": files[TEST + run + "bin/publication.json"],
    }
    assert ok["elf"] == meta["previous"]["elf"]
    ev = doc(TGT + "client/observer.json")
    assert (
        ev["status"] == "FAILED"
        and ev["finding"] == "ValueError: refusal did not block acceptance"
        and ev["processExit"] == 0
    )
    commands = [doc(run + "commands/" + k) for k in nodes(run + "commands/")]
    assert len(commands) == 2 and sorted(x["command"] for x in commands) == [
        "prove",
        "test",
    ]
    invocation = ok["invocationId"]
    t = next(x for x in commands if x["command"] == "test")
    assert t["invocation"] == invocation and t["runId"] == rid and t["exit"] == 0
    assert t["source"] == state["sourceId"] and t["inputs"] == identity(state["inputs"])
    for ix, q in enumerate(ordered[13:]):
        sub = RET + q + "/"
        receipt = state["checkerReceipts"][ix]
        assert receipt == "acceptance/" + q + "/receipt.json"
        public = nodes(run + "acceptance/" + q + "/")
        public.pop("receipt.json")
        assert public == nodes(sub)
        assert doc(run + receipt) == {
            "challenge": sessions[q]["challenge"],
            "invocation": files[TEST + sub + "invocation.json"],
            "stage": sessions[q]["stage"],
            "checker": CHECKER["binding"],
            "record": files[TEST + sub + "final.json"],
        }
    stages_out = []
    for q, (stage, label) in zip(ordered[16:], GATES, strict=True):
        sub = RET + q + "/"
        frame = doc(sub + "invocation.json")
        a = frame["authority"]
        proposal = frame["proposal"]
        assert (
            a["active"] and a["isolated"] and a["stage"] == proposal["stage"] == stage
        )
        assert (
            a["live"] == a["reviewed"] == proposal["scope"]
            and a["live"]["inputs"] == identity(state["inputs"])
            and a["live"]["run"] == rid
        )
        assert (
            a["rights"] == proposal["effects"] and a["baseline"] == proposal["measured"]
        )
        action = identity(
            [
                "test",
                'Test { run_id: "' + rid + '", suite: None }',
                stage,
                label,
                op["application"],
                rid,
                grant,
            ]
        )
        assert (
            proposal["action"]
            == a["action"]
            == {
                "primary": "service",
                "command": action,
                "caller": identity(["local-mcp", cli, invocation]),
            }
        )
        stages_out.append(
            {
                "stage": stage,
                "label": label,
                "processMicros": doc(sub + "process.json")["elapsedMicros"],
                "disposition": "consumed",
                "stdoutSha256": files[TEST + sub + "stdout"],
                "finalSha256": files[TEST + sub + "final.json"],
            }
        )
    return {
        "measuredCLI": cli,
        "checker": CHECKER["elf"],
        "decisionRecords": len(sessions),
        "uniqueReservations": len(ids),
        "retainedFiles": len(nodes("retained/")),
        "prior": 16,
        "lostEarlier": 1,
        "controlLossSha256": files[TEST + PREV + "lost.json"],
        "preStateSha256": files[TEST + TGT + "before.json"],
        "runId": rid,
        "publishedElf": ok["sha256"],
        "toolTranscriptSha256": files[TEST + TGT + "client/stdout"],
        "observerSha256": files[TEST + TGT + "client/observer.json"],
        "failureLogSha256": files[TEST + "failure.log"],
        "freshGates": stages_out,
    }


def denials(files, raw):
    """Alter only copies in memory, including inner manifest pins. Never run a client."""
    fresh = {
        key.split("/")[0]
        for key in (
            k.removeprefix(TEST + RET) for k in files if k.startswith(TEST + RET)
        )
    } - parse(raw[TEST + TGT + "before.json"])["previous"].keys()
    by_time = sorted(
        fresh,
        key=lambda k: parse(raw[TEST + RET + k + "/session.json"])[
            "operatorUnixMicros"
        ],
    )
    tail = TEST + RET + by_time[-1] + "/"
    first = TEST + RET + by_time[0] + "/"
    loss = TEST + PREV + "lost.json"
    different = parse(raw[loss])
    different["ordinal"] = 1
    cases = {
        "absent-final-proof-output": {tail + "stdout": None},
        "earlier-authorization-loss-as-target-proof-loss": {
            TEST + TGT + "lost.json": raw[loss]
        },
        "earlier-proof-output-for-target": {tail + "stdout": raw[first + "stdout"]},
        "wrong-authorization-ordinal": {loss: encoded(different)},
        "altered-consumed-output-with-refreshed-local-hashes": {
            tail + "stdout": raw[first + "stdout"],
            tail + "final.json": encoded(
                {
                    **parse(raw[tail + "final.json"]),
                    "files": {
                        **parse(raw[tail + "final.json"])["files"],
                        "stdout": files[first + "stdout"],
                    },
                }
            ),
        },
    }
    refusals = []
    for reason, changes in cases.items():
        mods = raw.copy()
        pins = files.copy()
        for key, data in changes.items():
            if data is None:
                del mods[key], pins[key]
            else:
                mods[key] = data
                pins[key] = digest(data)
        root = TEST + "retained/"
        listing = TEST + "retained.json"
        mods[listing] = encoded(
            {
                key.removeprefix(root): pin
                for key, pin in pins.items()
                if key.startswith(root)
            }
        )
        pins[listing] = digest(mods[listing])
        try:
            analyze(pins, mods)
        except AssertionError:
            refusals.append(reason)
        else:
            raise RuntimeError("Did not reject " + reason)
    return refusals


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("Assertions required")
    control()
    files, raw = stream()
    out = proof_of_control(files, raw)
    out.update(analyze(files, raw))
    out.update(
        outcome="CONTROL_NOT_DELIVERED",
        eligibility="INCOMPLETE",
        revision=REV,
        runIdHosted=RUN,
        job=156772335268,
        group="modern-late",
        archiveSha256=PIN,
        zipSha256=ZIP,
        fileListSha256=LIST,
        jobLogSha256=LOG,
        offlineDenials=denials(files, raw),
    )
    print(json.dumps(out, indent=2, sort_keys=True))
