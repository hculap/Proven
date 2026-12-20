"""Observe installed-only rules, with no supplied authority or prepared cache."""

import hashlib
import os
import re
import socket
import sys
import time
from contextlib import nullcontext
from pathlib import Path

HERE = Path(__file__).absolute().parent
TRUSTED = HERE.parents[2]
sys.path[:0] = [str(HERE), str(TRUSTED)]
import client

from tests.decision import mcp_call as mcp
from tests.decision.loss import FILES, MARKER, PIN, Loss, header, session
from toolchain.cli.prepare import direct, put, read, require, sha, snapshot
from toolchain.decision_controls.subject import effect, files, save, state, unchanged, verify_call

SDK = Path("/sdk")
BUNDLE = SDK / "share"
PROGRAM = BUNDLE / "checker/program"
WORK = Path("/work")
OUTPUT = Path("/result")
DAMAGED = ("missing", "swapped")
PHASES = ("baseline", *DAMAGED, "recovery")
ROUTE = {
    "baseline": [
        ("sample", "new", None),
        ("sample", "describe", None),
        ("sample", "check", None),
        ("sample", "prove", None),
        ("sample", "test", None),
        ("sample", "mutate", None),
        ("sample", "strict", None),
        ("sample", "read-report", None),
    ],
    "recovery": [
        ("sample", "read-report", None),
        ("recovery", "new", "authorize"),
        ("recovery", "new", None),
        ("recovery", "prove", "prove"),
        ("recovery", "prove", None),
        ("recovery", "test", None),
        ("recovery", "mutate", None),
        ("recovery", "strict", "strict"),
        ("sample", "describe", "display"),
        ("sample", "describe", None),
        ("sample", "strict", None),
        ("sample", "read-report", None),
    ],
}
for phase in DAMAGED:
    ROUTE[phase] = [
        (app, cmd, phase)
        for app, cmd in (
            ("recovery", "new"),
            ("sample", "check"),
            ("sample", "prove"),
            ("sample", "strict"),
            ("sample", "describe"),
            ("sample", "read-report"),
        )
    ]


def key(value):
    return hashlib.sha256(mcp.encode(value)).hexdigest()


def verify_mount(catalogue, phase):
    for folder in (SDK, BUNDLE / "checker", TRUSTED):
        require(os.statvfs(folder).f_flag & os.ST_RDONLY, "writable authority")
    require(
        os.geteuid()
        and os.getuid() == os.geteuid()
        and os.uname().machine == "x86_64"
        and socket.if_nameindex()[0][1] == "lo"
        and len(socket.if_nameindex()) == 1
        and not any(k.startswith("PROVEN_") or "TOKEN" in k for k in os.environ)
        and not Path("/usr/bin/python3").exists()
        and sha(client.CLI) == catalogue["cli"]
        and sha(SDK / "sdk.lock.json") == catalogue["lock"]
        and sha(BUNDLE / "checker/binding.json") == PIN["binding"],
        "expected the dedicated clean installed SDK guest",
    )
    expected = catalogue["share"].copy()
    require(expected["checker/program"] == PIN["elf"], "wrong original checker")
    if phase == "swapped":
        expected["checker/program"] = catalogue["substitute"]
        require(
            catalogue["substitute"] != PIN["elf"]
            and os.access(PROGRAM, os.X_OK)
            and PROGRAM.read_bytes().startswith(b"\x7fELF"),
            "not a distinct executable",
        )
    elif phase == "missing":
        del expected["checker/program"]
        require(not os.path.lexists(PROGRAM), "checker still present")
    require(snapshot(BUNDLE) == expected, "different damaged view")
    return {"share": key(expected), "checker": expected.get("checker/program")}


def describe(catalogue):
    manifest = read(BUNDLE / "projects.json")
    starter = manifest["starter"]
    (rule,) = [v for k in manifest["policies"] if (v := read(BUNDLE / k))["baseline"] == starter]
    require(rule["profile"] == "general-v1" and starter == "examples/hello", "wrong starter")
    files = snapshot(BUNDLE / starter)
    source = key(
        [
            rule["project"],
            rule["profile"],
            files,
            catalogue["share"],
            manifest["revision"],
            catalogue["cli"],
        ]
    )
    return rule["project"], source, files


def consumed(requests, fresh, lost):
    new = {}
    if lost:
        require(lost["request"] in fresh, "loss outside the command")
    for name in sorted(fresh):
        if lost and name == lost["request"]:
            continue
        path = requests / name
        info = session(path)
        phase = verify_call(path)
        final = read(path / "final.json")
        require(
            set(final["files"]) == FILES
            and info["checker"] == PIN
            and (path / "stdin").read_bytes().startswith(header(info))
            and read(path / "process.json")["sent"] == (path / "stdin").stat().st_size,
            "unbound accepted checker transcript",
        )
        new[name] = phase
    return new


def link(directory, checker, observations):
    state = read(directory / "state.json")
    require(state["runId"] == directory.name, "different live run")
    for name, stage in observations.items():
        where = directory / "acceptance" / name
        inside = snapshot(where)
        require(
            inside.pop("receipt.json") == sha(where / "receipt.json")
            and inside == snapshot(checker / "requests" / name),
            "run differs from the original checker records",
        )
        require(
            f"acceptance/{name}/receipt.json" in state["checkerReceipts"]
            and read(where / "receipt.json")
            == {
                "stage": stage,
                "challenge": read(where / "session.json")["challenge"],
                "invocation": inside["invocation.json"],
                "checker": PIN["binding"],
                "record": inside["final.json"],
            },
            "receipt is not linked to this checker request",
        )
        if stage == "strict":
            path = directory / "strict" / (name + ".json")
            require(
                read(path)["receipt"] == f"acceptance/{name}/receipt.json",
                "strict proof lacks the consumed decision",
            )


def inputs(path):
    files = {}
    for item in direct(path, True).iterdir():
        if item.name == "out":
            direct(item, True)
        elif item.is_dir():
            files.update({item.name + "/" + k: v for k, v in snapshot(item).items()})
        else:
            require(item.lstat().st_nlink == 1, "shared application input")
            files[item.name] = sha(item)
    return files


class App:
    def __init__(self, app, catalogue):
        self.app = WORK / "guest" / app
        self.project, self.source, self.expected = describe(catalogue)
        self.private = WORK / "cache/proven" / key([str(self.app), catalogue["lock"]])
        self.checker = self.private / "checker"
        self.requests = self.checker / "requests"

    def snapshot(self):
        if self.app.exists():
            require(inputs(self.app) == self.expected, "starter input or policy changed")
        return {
            "effects": effect(self.app, self.private),
            "strict": files(self.app, "out/*/strict/*.json"),
            "requests": state(self.requests),
            "controller": snapshot(self.checker) if self.requests.is_dir() else {},
        }

    def observe(self, folder, op, run, fault):
        print(folder.name, op, fault or "positive", flush=True)
        loss = fault and fault not in DAMAGED
        if loss:
            self.checker.mkdir(mode=0o700, parents=True, exist_ok=True)
            marker = self.private / ".proven-negative-loss"
            if not marker.exists():
                put(marker, MARKER)
        before = self.snapshot()
        save(folder / "before.json", before)
        context = Loss(self.checker, PROGRAM, PIN["elf"], fault) if loss else nullcontext()
        start = time.monotonic_ns()
        with context as guard:
            doc = client.call(folder, self.app, op, run, self.project, self.source)
            lost = guard.finish() if guard else None
            if lost:
                save(folder / "lost.json", lost)
        end = time.monotonic_ns()
        after = self.snapshot()
        save(folder / "after.json", after)
        client.response(doc, op, run, self.app, self.project, self.source, fault)
        for group in ("requests", "controller"):
            require(before[group].items() <= after[group].items(), "older checker records changed")
        fresh = after["requests"].keys() - before["requests"].keys()
        rows = consumed(self.requests, fresh, lost)
        if fault:
            unchanged(before["effects"], after["effects"], fault, 1)
            require(before["strict"] == after["strict"], "unapproved strict receipt")
            if lost:
                require(
                    lost["stage"] == fault
                    and fault not in rows.values()
                    and doc["diagnostics"][0]["facts"][0] == "request " + lost["request"]
                    and not list(self.app.glob("out/*/acceptance/" + lost["request"])),
                    "wrong, retried or accepted checker request",
                )
            else:
                require(not fresh and after == before, "effect or checker call despite broken SDK")
                if op == "strict":
                    root = doc["data"]["refusalRoot"]
                    require(
                        root == f"out/{doc['invocationId']}/out/{run}"
                        and read(self.app / root / "report.json") == doc["data"]["report"],
                        "strict preflight refusal not preserved separately",
                    )
        else:
            required = {"display"} if op in client.READ else set(client.CLI_ROLES[op][1].split())
            require(required == set(rows.values()), "unobserved or unexpected checker phase")
            if op in client.READ or op == "new":
                require(set(rows) == {doc["data"]["request"]}, "missing current request")
            if op == "new":
                require(
                    doc["data"]["projectPath"] == str(self.app)
                    and snapshot(self.app) == self.expected,
                    "unexpected starter",
                )
        current = doc["runId"]
        if op in ("check", "prove", "test", "mutate", "strict") and (rows or lost):
            require(
                isinstance(current, str) and re.fullmatch("p-[0-9a-f]{32}", current), "unbound run"
            )
            directory = self.app / "out" / current
            link(directory, self.checker, rows)
            if op != "check" and (not fault or op == "strict"):
                seal = mcp.published(self.app, current)
                require(
                    (doc["proof"], doc["elf"], doc["sha256"])
                    == ("PROVED", seal["elf"], seal["sha256"]),
                    "different publication",
                )
            if op == "strict":
                require(
                    read(directory / "report.json") == doc["data"]["report"],
                    "different on-disk report",
                )
        record = {
            "operation": op,
            "fault": fault,
            "application": self.app.name,
            "run": current,
            "previous": run,
            "project": self.project,
            "source": self.source,
            "checker": str(self.checker),
            "requests": rows,
            "lost": lost["request"] if lost else None,
            "startNs": start,
            "stopNs": end,
            "exit": doc["exit"],
            "result": doc["result"],
            "decision": doc["decision"],
            "diagnostic": doc["diagnostics"][0]["code"] if fault else None,
            "responseSha256": sha(folder / "response.json"),
        }
        save(folder / "record.json", record)
        return record


def main(name):
    os.umask(0o077)
    require(TRUSTED == Path("/trusted") and name in PHASES, "bad mount")
    os.chdir(WORK)
    catalogue = read(TRUSTED / "catalogue.json")
    view = verify_mount(catalogue, name)
    save(OUTPUT / "view.json", view)
    if name in DAMAGED:
        # Help and malformed flags must still work without opening the SDK.
        # Preserve these separately. Neither counts as a checker refusal.
        subject = App("sample", catalogue)
        for op in client.PARSER:
            folder = OUTPUT / op
            folder.mkdir(mode=0o700)
            before = subject.snapshot()
            doc = client.call(folder, subject.app, op, None, subject.project, subject.source)
            client.parser_response(doc, op)
            require(before == subject.snapshot(), "parser side effect")
            save(folder / "unchanged.json", before)
    prior = {} if name == "baseline" else {"sample": read(WORK / "primary.json")["run"]}
    records = []
    for pos, (app, op, fault) in enumerate(ROUTE[name], 1):
        folder = OUTPUT / f"{pos:02d}-{app}-{op}"
        folder.mkdir(mode=0o700)
        selected = prior[app] if op in ("test", "mutate", "strict", "read-report") else None
        row = App(app, catalogue).observe(folder, op, selected, fault)
        records.append(row)
        if op == "prove" and not fault:
            require(row["run"] not in prior.values(), "reused run")
            prior[app] = row["run"]
    if name == "baseline":
        save(WORK / "primary.json", {"run": prior["sample"]})
    require(verify_mount(catalogue, name) == view, "changed SDK view")
    save(OUTPUT / "phase.json", {"name": name, "records": records, "view": view})


if __name__ == "__main__":
    main(sys.argv[1])
