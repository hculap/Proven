"""Read the independent activation, proof and retirement clocks from data."""

import hashlib
import json
import re
import uuid

TOOL = "/operator/worker/rattle"
ROLE = ("hello.theorem", "hello.tests.theorem", "hello.verdict")
CWD = re.compile(
    r"/work/guest/home/\.cache/bazel/_bazel_tester/ec754d40a506e7809bd8b5ea8888a4f2"
    r"/sandbox/processwrapper-sandbox/([1-9][0-9]{0,9})/execroot/_main"
)


def need(ok):
    if not ok:
        raise ValueError("unlinked compiler ticket")


def encoded(data):
    return json.dumps(
        data, sort_keys=True, ensure_ascii=False, allow_nan=False, separators=(",", ":")
    ).encode()


def digest(data):
    return hashlib.sha256(data).hexdigest()


def pin(data):
    return digest(encoded(data))


def replay(study, table, capture, compiler):
    """Match measured driver calls to disjoint generations of compiler processes."""
    available = {}
    sessions = set()
    for (phase, role, key), entry in capture.items():
        if not role or phase == "control":
            need(entry["ticket"] is None and entry["receipt"]["ticketSha256"] is None)
        else:
            need(role in ROLE and phase in ("cold", "changed", "broken", "repair"))
            need((phase, role) not in available)
            available[(phase, role)] = (key, entry)
    durations = {}
    terminations = []
    restarts = []
    owners = set()
    missing = {(group, role) for group in (1, 2) for role in ROLE}
    for session, row in study["sessions"].items():
        role, group, task = row["role"], row["generation"], row["identity"]
        need(type(group) is int and (group, role) in missing)
        missing.remove((group, role))
        start = row["startedNs"]
        if group == 2:
            restarts.append(start)
            phases = ["repair"]
        elif role == "hello.verdict":
            phases = ["cold", "changed"]
        else:
            phases = ["cold", "changed", "broken"]
        need([s["phase"] for s in row["steps"]] == phases)
        who = (task["pid"], task["start"])
        need(who not in owners and who[0] > 1 and who[1] > 0 and start > 0)
        owners.add(who)
        need(
            str(uuid.UUID(session, version=4)) == session == task["session"]
            and session not in sessions
            and task["compilerSha256"] == compiler
        )
        sessions.add(session)
        previous = start
        for number, item in enumerate(row["steps"], 1):
            phase = item["phase"]
            key, record = available.pop((phase, role))
            invocation = table["commands"][key]
            argv = [TOOL, "--proven-session-v2", *invocation[1:]]
            need(
                row["argv"] == argv
                and task["argvSha256"] == pin(argv)
                and pin(invocation) == key
                and invocation[invocation.index("--output") + 1]
                == "bazel-out/k8-fastbuild/bin/app/" + role
            )
            hello, done, trace = record["hello"], record["receipt"], record["ticket"]
            process = done["process"]
            result = trace["result"]
            issued = hello["nonce"]
            active = CWD.fullmatch(hello["cwd"])
            need(
                active
                and 0 < int(active[1]) < 2**32
                and re.fullmatch("[0-9a-f]{64}", issued)
            )
            req = trace["request"]
            need(req["device"] > 0 and req["inode"] > 0)
            request = {
                "kind": "activate",
                "permitSha256": done["permitSha256"],
                "nonce": issued,
                "generation": group,
                "ticket": number,
                "sandbox": int(active[1]),
                "device": req["device"],
                "inode": req["inode"],
            }
            tail = bytes((2, number)) + bytes.fromhex(issued)
            arrived = {
                "kind": "entered",
                "requestSha256": pin(request),
                "identity": task,
                "answer": (b"PA" + tail).hex(),
            }
            go = {"kind": "execute", "enterSha256": pin(arrived), "nonce": issued}
            code = int(phase == "broken")
            errors = bytes.fromhex(result["stderrHex"])
            if code:
                need(
                    b"app/proofs/Lib.antt:9:41" in errors
                    and b"this hole needs " in errors
                )
            returned = {
                "kind": "returned",
                "goSha256": pin(go),
                "exit": code,
                "process": process,
                "answer": ((b"PF" if code else b"PV") + tail).hex(),
                "stderrHex": errors.hex(),
            }
            expected = {
                "request": request,
                "entered": arrived,
                "go": go,
                "result": returned,
            }
            need(
                encoded(trace) == encoded(expected)
                and pin(expected) == item["traceSha256"] == done["ticketSha256"]
                and item["build"] == done["build"] == study["history"][phase]["build"]
                and item["exit"] == done["exit"] == code
                and issued == done["nonce"] == item["nonce"]
                and process["observedImage"] is True
                and (process["pid"], process["start"]) == who
                and process["compilerSha256"] == compiler
                and process["compiler"] == TOOL
                and item["stderrSha256"] == digest(errors)
            )
            enter, release, stop = item["enteredNs"], item["releasedNs"], item["stopNs"]
            need(
                previous < enter
                and record["startNs"] <= enter < release < stop <= record["endNs"]
                and stop - release == process["elapsedNs"]
            )
            durations.setdefault(phase, {})[role] = stop - release
            previous = stop
        retired = row["terminal"]
        at = retired["stoppedNs"]
        last = errors if code else b""
        need(
            retired["exit"] == code
            and retired["requests"] == len(phases)
            and retired["stderrSha256"] == digest(last)
            and retired["stderrBytes"] == len(last)
            and (release < at <= stop if code else stop < at)
        )
        if group == 1:
            terminations.append(at)
    need(not available and not missing and max(terminations) < min(restarts))
    return {
        "durationsNs": durations,
        "workers": len(owners),
        "sessionSha256": pin(study["sessions"]),
    }
