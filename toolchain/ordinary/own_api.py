"""Use an SDK the way a person does, on a machine with an ordinary network.

The part `edits` starts from Hello, adds endpoints that nobody reviewed, makes a
mistake and repairs it. Then it starts the audio panel of the user guide as a
project of one's own. `proof` returns to the reviewed source, waits for its full
proof and builds it. `stops` ends a session at different moments of a proof,
with Ctrl-C as a person does and with a plain kill as an agent does.
`commands` checks, proves, tests and reports one unchanged Hello, as the guide
does. Answers over HTTP are observations. This grants no release credit and reads
no formal claim.
"""

import argparse
import http.client
import json
import os
import re
import shutil
import signal
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
GUIDE = REPO / "docs/sdk/USER-GUIDE.md"
PORT = 8080
PATIENCE = 1  # How much longer than a native machine to wait, for emulators.
GREETING = (200, {"message": "Hello, world!"})

HEALTH = {
    "api.toml": (
        "[route.hello]",
        (
            '[model.Health]\nstatus = "string"\n\n[route.health]\nget = "/health"\n'
            'ok = "Health"\naccess = "none"\n\n[route.hello]'
        ),
    ),
    "policy/catalogue.json": ('"hello": [', '"health": ["Up"], "hello": ['),
    "policy/bindings.json": (
        '"hello": {',
        (
            '"health": {"kind": "constant", "value": {"status": "up"}, '
            '"tests": ["response"], "assumptions": ["A02"]},\n    "hello": {'
        ),
    ),
}
PROOFS = ["proofs", "specs", "tests", "policy/unit.json"]


def blocks(label):
    """The files that the user guide shows under one label."""
    found = re.findall(
        rf"^\*\*{label}\*\* · `([^`]+)`\n\n```\w*\n(.*?)^```$",
        GUIDE.read_text(),
        re.MULTILINE | re.DOTALL,
    )
    assert found, label
    return dict(found)


class Trial:
    def __init__(self, sdk, work, out):
        self.program = sdk / "bin/proven"
        self.work = work
        self.out = out
        self.steps = []
        self.failures = []
        self.env = {
            "PATH": f"{sdk}/bin:/usr/bin:/bin",
            "HOME": str(work / "home"),
            "LANG": "C.UTF-8",
        }
        (work / "home").mkdir()

    def note(self, name, good, **facts):
        row = {"step": name, "ok": bool(good), **facts}
        self.steps.append(row)
        if not good:
            self.failures.append(name)
        print(json.dumps(row), flush=True)
        return good

    def run(self, name, *args, cwd, expected=0, limit=900):
        began = time.monotonic()
        done = subprocess.run(
            [self.program, *args],
            check=False,
            cwd=cwd,
            env=self.env,
            capture_output=True,
            timeout=limit * PATIENCE,
        )
        (self.out / f"{name}.stdout").write_bytes(done.stdout)
        (self.out / f"{name}.stderr").write_bytes(done.stderr)
        try:
            doc = json.loads(done.stdout.splitlines()[-1])
        except (IndexError, ValueError):
            doc = {}
        issues = [
            [d["code"], d["message"][:200], d["suggestedAction"][:160]]
            for d in doc.get("diagnostics", [])
        ]
        self.note(
            name,
            done.returncode == expected,
            exit=done.returncode,
            result=doc.get("result"),
            seconds=round(time.monotonic() - began, 2),
            issues=issues[:4],
        )
        return doc


# A script that starts a command with `&` leaves these two signals ignored in it.
BEHIND = ["/bin/bash", "-c", 'trap \'\' INT QUIT; exec "$0" "$@"']


class Session:
    """One running `proven dev` with the arrival time of every event."""

    def __init__(self, trial, name, app, behind=False):
        self.trial = trial
        self.name = name
        self.began = time.monotonic()
        self.errors = (trial.out / f"{name}.stderr").open("xb")
        self.log = (trial.out / f"{name}.jsonl").open("x")
        self.process = subprocess.Popen(
            [*(BEHIND if behind else []), trial.program, "dev", "--json"],
            cwd=app,
            env=trial.env,
            stdout=subprocess.PIPE,
            stderr=self.errors,
            start_new_session=True,
        )
        self.events = []
        self.changed = threading.Condition()
        self.reader = threading.Thread(target=self.read, daemon=True)
        self.reader.start()

    def read(self):
        for line in self.process.stdout:
            event = json.loads(line)
            at = time.monotonic()
            self.log.write(
                json.dumps({"at": round(at - self.began, 3), "event": event}) + "\n"
            )
            self.log.flush()
            with self.changed:
                self.events.append((at, event))
                self.changed.notify_all()
        with self.changed:
            self.changed.notify_all()

    def wait(self, since, limit, *names):
        """The next event with one of these names after position `since`."""
        end = time.monotonic() + limit * PATIENCE
        with self.changed:
            while True:
                for at, event in self.events[since:]:
                    if event["result"] in names:
                        return at, event
                left = end - time.monotonic()
                if left <= 0 or (
                    self.process.poll() is not None and not self.reader.is_alive()
                ):
                    return None, {"result": None, "seen": self.names(since)}
                self.changed.wait(min(left, 0.2))

    def names(self, since=0):
        return [
            f"{e['result']} {e['data'].get('generation')}"
            for _, e in self.events[since:]
        ]

    def stop(self, kind=signal.SIGINT):
        """Press Ctrl-C or kill. Say what still worked if the end takes long."""
        pressed = time.monotonic()
        self.process.send_signal(kind)
        busy = []
        while self.process.poll() is None:
            waited = time.monotonic() - pressed
            if waited > 180:
                os.killpg(self.process.pid, signal.SIGKILL)
                self.process.wait()
                break
            if waited > len(busy) * 4 + 2:
                busy.append({"after": round(waited, 1), **working(self.process.pid)})
                stacks(self.process.pid, self.trial.out / f"{self.name}-stacks.txt")
            time.sleep(0.05)
        seconds = round(time.monotonic() - pressed, 2)
        code = self.process.returncode
        self.reader.join(10)
        self.log.close()
        self.errors.close()
        left = subprocess.run(
            ["pgrep", "-s", str(self.process.pid), "-l"],
            check=False,
            capture_output=True,
            text=True,
        ).stdout
        (self.trial.out / f"{self.name}-busy.json").write_text(
            json.dumps(busy, indent=1) + "\n"
        )
        self.trial.note(
            f"{self.name}-stop",
            code == -kind and not left and not listening() and seconds < 15,
            exit=code,
            seconds=seconds,
            left=left,
            events=self.names(),
            busy=busy[-1:],
        )


def working(pid):
    """The threads of a process that use a processor, its files and tools."""
    threads, files, tools = [], set(), []
    for task in Path(f"/proc/{pid}/task").glob("*"):
        try:
            name = (task / "comm").read_text().strip()
            row = (task / "stat").read_text().rsplit(")", 1)[1].split()
        except OSError:
            continue
        threads.append(f"{name} {row[0]} {(int(row[11]) + int(row[12])) / 100:.1f}s")
    for link in Path(f"/proc/{pid}/fd").glob("*"):
        try:
            target = os.readlink(link)
        except OSError:
            continue
        if target.startswith("/") and not target.startswith("/dev"):
            files.add(target[-90:])
    for entry in Path("/proc").glob("[0-9]*"):
        try:
            row = (entry / "stat").read_text().rsplit(")", 1)[1].split()
            line = (entry / "cmdline").read_bytes().replace(b"\0", b" ").decode()
        except (OSError, ValueError):
            continue
        if row[1] == str(pid):
            tools.append(f"{row[0]} {line[:120]}")
    return {"threads": sorted(threads), "files": sorted(files)[:12], "tools": tools}


def stacks(pid, out):
    """Where each thread is, on a machine that has a debugger."""
    if shutil.which("gdb") and (not out.exists() or out.stat().st_size < 400_000):
        with out.open("a") as stream:
            subprocess.run(
                [
                    "sudo",
                    "gdb",
                    "-batch",
                    "-p",
                    str(pid),
                    "-ex",
                    "thread apply all bt 30",
                ],
                check=False,
                stdout=stream,
                stderr=subprocess.DEVNULL,
                timeout=60,
            )


class Usage(threading.Thread):
    """Sample how much memory and disk this machine needs for the whole trial."""

    def __init__(self, work):
        super().__init__(daemon=True)
        self.over = threading.Event()
        self.first = self.read()
        self.available = self.first["MemAvailable"]
        self.swapped = 0
        self.work = work
        self.empty = self.free = shutil.disk_usage(work).free

    @staticmethod
    def read():
        rows = (line.split() for line in Path("/proc/meminfo").read_text().splitlines())
        return {row[0].rstrip(":"): int(row[1]) for row in rows}

    def run(self):
        while not self.over.wait(0.5):
            now = self.read()
            self.available = min(self.available, now["MemAvailable"])
            self.swapped = max(self.swapped, now["SwapTotal"] - now["SwapFree"])
            self.free = min(self.free, shutil.disk_usage(self.work).free)

    def memory(self):
        size = {
            "memory": self.first["MemTotal"],
            "swap": self.first["SwapTotal"],
            "leastAvailable": self.available,
            "mostSwapped": self.swapped,
        }
        return {f"{name}GiB": round(kib / 2**20, 2) for name, kib in size.items()}

    def disk(self, sdk):
        """The installed SDK, and what the trial needed next to it at most."""
        command = ["du", "-s", "--block-size=1", sdk]
        du = subprocess.run(command, check=False, capture_output=True, text=True)
        size = {
            "sdk": int((du.stdout.split() or [0])[0]),
            "mostUsed": self.empty - self.free,
            "leftBehind": self.empty - shutil.disk_usage(self.work).free,
        }
        return {f"{name}GB": round(count / 1e9, 2) for name, count in size.items()}


def listening():
    with socket.socket() as probe:
        probe.settimeout(2)
        return probe.connect_ex(("127.0.0.1", PORT)) == 0


def ask(method, path, body=None):
    link = http.client.HTTPConnection("127.0.0.1", PORT, timeout=5)
    try:
        head = {"Connection": "close"}
        if body is not None:
            head["Content-Type"] = "application/json"
            body = json.dumps(body)
        link.request(method, path, body, head)
        answer = link.getresponse()
        return answer.status, json.loads(answer.read())
    except (OSError, ValueError, http.client.HTTPException) as error:
        return None, repr(error)
    finally:
        link.close()


def until(expected, *request, limit=10):
    """Poll as a waiting client does. Report the first correct answer."""
    end = time.monotonic() + limit * PATIENCE
    while True:
        seen = ask(*request)
        if seen == expected or time.monotonic() > end:
            return time.monotonic(), seen
        time.sleep(0.02)


def save(app, changes):
    """Replace whole files one after another, as an editor does."""
    for name, text in changes.items():
        target = app / name
        target.parent.mkdir(exist_ok=True)
        scratch = target.with_name(target.name + ".new")
        scratch.write_text(text)
        os.replace(scratch, target)
    return time.monotonic()


def edited(app, edits):
    result = {}
    for name, (old, new) in edits.items():
        text = (app / name).read_text()
        assert text.count(old) == 1, (name, old)
        result[name] = text.replace(old, new)
    return result


def preview(trial, session, name, saved, position, expected, *request, reviewed=False):
    at, event = session.wait(position, 120, "PREVIEW_UNVERIFIED", "PREVIEW_FAILED")
    answered, seen = until(expected, *request)
    trial.note(
        name,
        event["result"] == "PREVIEW_UNVERIFIED" and seen == expected,
        event=event["result"],
        eventSeconds=at and round(at - saved, 3),
        answerSeconds=round(answered - saved, 3),
        answer=seen,
        stages=event.get("data", {}).get("previewMs"),
        label=(event.get("limitations") or [""])[0][:90],
        issues=[[d["code"], d["message"][:200]] for d in event.get("diagnostics", [])][
            :3
        ],
    )
    if not reviewed:
        _, verdict = session.wait(
            position, 30, "UNREVIEWED", "RELOAD_FAILED", "RELOADED"
        )
        trial.note(
            f"{name}-unreviewed",
            verdict["result"] == "UNREVIEWED",
            event=verdict["result"],
        )


def started(trial):
    """A new project with a running session that shows its first preview."""
    trial.run("new", "new", "hello", "--json", cwd=trial.work)
    app = trial.work / "hello"
    dev = Session(trial, "dev", app)
    preview(
        trial,
        dev,
        "first-preview",
        dev.began,
        0,
        GREETING,
        "GET",
        "/hello",
        reviewed=True,
    )
    return app, dev


def health(trial, app, dev):
    mark = len(dev.events)
    saved = save(app, edited(app, HEALTH))
    up = (200, {"status": "up"})
    preview(trial, dev, "constant", saved, mark, up, "GET", "/health")
    status, document = ask("GET", "/openapi.json")
    trial.note("constant-openapi", status == 200 and "/health" in document["paths"])


def edits(trial):
    """Follow the guide, make a mistake, repair it and return to Hello."""
    app, dev = started(trial)
    original = {name: (app / name).read_text() for name in HEALTH}
    trial.run("describe", "describe", "--json", cwd=app)
    health(trial, app, dev)

    guide = blocks("Your file")
    mark = len(dev.events)
    saved = save(app, guide)
    answer = (200, {"sum": 42})
    terms = {"left": 2, "right": 40}
    preview(trial, dev, "guide", saved, mark, answer, "POST", "/add", terms)
    up = ask("GET", "/health")
    trial.note("guide-health", up == (200, {"status": "up"}), answer=up)

    # What Vim keeps beside an open file is no edit.
    mark = len(dev.events)
    swap = app / "bodies/.add.rt.swp"
    swap.write_bytes(b"unsaved")
    time.sleep(1.5)
    trial.note(
        "editor-file",
        len(dev.events) == mark and ask("GET", "/health") == up,
        events=dev.names(mark),
    )

    body = guide["bodies/add.rt"]
    mark = len(dev.events)
    saved = save(app, {"bodies/add.rt": body.replace("left + right", 'left + "right"')})
    at, event = dev.wait(mark, 30, "PREVIEW_FAILED", "PREVIEW_UNVERIFIED")
    issue = (event.get("diagnostics") or [{}])[0]
    span = issue.get("sourceSpan") or {}
    trial.note(
        "mistake",
        event["result"] == "PREVIEW_FAILED"
        and span.get("path") == "bodies/add.rt"
        and not listening(),
        event=event["result"],
        seconds=at and round(at - saved, 3),
        span=span,
        message=issue.get("message"),
    )

    mark = len(dev.events)
    saved = save(app, {"bodies/add.rt": body.replace("left + right", "left - right")})
    answer = (200, {"sum": -38})
    preview(trial, dev, "repair", saved, mark, answer, "POST", "/add", terms)

    # The empty directory of the deleted body stays behind.
    mark = len(dev.events)
    swap.unlink()
    (app / "bodies/add.rt").unlink()
    saved = save(app, original)
    preview(
        trial, dev, "restored", saved, mark, GREETING, "GET", "/hello", reviewed=True
    )
    dev.stop()
    save(app, edited(app, HEALTH))
    trial.run("own-build", "build", "--json", cwd=app, expected=3)
    trial.run("own-check", "check", "--json", cwd=app, expected=3)


def running(trial):
    """Command lines of the tools that work for this trial right now."""
    roots = (str(trial.program.parents[1]), str(trial.work))
    rows = []
    for entry in Path("/proc").glob("[0-9]*"):
        try:
            line = (entry / "cmdline").read_bytes().replace(b"\0", b" ").decode()
            state = (entry / "stat").read_text().rsplit(")", 1)[1].split()[0]
        except (OSError, ValueError):
            continue
        if (
            state not in "ZX"
            and int(entry.name) != os.getpid()
            and any(root in line for root in roots)
        ):
            rows.append(line[:160])
    return rows


def interrupted(trial, app):
    """Press Ctrl-C while a build compiles. None of its tools may stay."""
    process = subprocess.Popen(
        [trial.program, "build", "--json"],
        cwd=app,
        env=trial.env,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        start_new_session=True,
    )
    end = time.monotonic() + 180 * PATIENCE
    tools = []
    while process.poll() is None and time.monotonic() < end:
        # An action, not only the command itself or Bazel.
        tools = [
            row
            for row in running(trial)
            if "bazel" not in row.split()[0] and "/bin/proven " not in row
        ]
        if tools:
            break
        time.sleep(0.2)
    time.sleep(3)
    pressed = time.monotonic()
    os.killpg(process.pid, signal.SIGINT)
    try:
        code = process.wait(60)
    except subprocess.TimeoutExpired:
        os.killpg(process.pid, signal.SIGKILL)
        code = None
    ended = time.monotonic()
    time.sleep(1)
    left = running(trial)
    trial.note(
        "interrupted-build",
        bool(tools) and code == -signal.SIGINT and not left,
        exit=code,
        seconds=round(ended - pressed, 2),
        tools=len(tools),
        left=left[:5],
    )


def sandboxes(app):
    """How Bazel separated the actions of the builds in this project."""
    names = set()
    for log in app.glob("out/*/build/link/program/spawns.json"):
        names.update(re.findall(r'"runner":\s*"([^"]+)"', log.read_text()))
    return sorted(names)


def proof(trial):
    """Leave the reviewed source, return to it and wait for its full proof."""
    app, dev = started(trial)
    original = {name: (app / name).read_text() for name in HEALTH}
    health(trial, app, dev)
    mark = len(dev.events)
    saved = save(app, original)
    preview(
        trial, dev, "restored", saved, mark, GREETING, "GET", "/hello", reviewed=True
    )
    at, event = dev.wait(mark, 900, "RELOADED", "RELOAD_FAILED", "UNREVIEWED")
    _, seen = until(GREETING, "GET", "/hello")
    trial.note(
        "proof",
        event["result"] == "RELOADED"
        and event.get("proof") == "PROVED"
        and seen == GREETING,
        event=event["result"],
        seconds=at and round(at - saved, 1),
        limitations=event.get("limitations"),
        issues=[[d["code"], d["message"][:200]] for d in event.get("diagnostics", [])][
            :3
        ],
    )
    dev.stop()
    interrupted(trial, app)
    built = trial.run("build", "build", "--json", cwd=app)
    trial.note("sandbox", True, runners=sandboxes(app))
    state = app / "out" / str(built.get("runId")) / "state.json"
    stored = state.exists() and json.loads(state.read_text()).get("networked")
    trial.note("network-recorded", stored is True)
    if built.get("elf"):
        program = subprocess.Popen(
            [app / built["elf"]], cwd=app, env={}, stdout=subprocess.DEVNULL
        )
        try:
            _, seen = until(GREETING, "GET", "/hello")
            trial.note("published-program", seen == GREETING, answer=seen)
        finally:
            program.kill()
            program.wait()


def stops(trial):
    """End a session at different moments of the proof behind a preview."""
    app, dev = started(trial)
    original = {name: (app / name).read_text() for name in HEALTH}
    health(trial, app, dev)
    mark = len(dev.events)
    saved = save(app, original)
    preview(
        trial, dev, "restored", saved, mark, GREETING, "GET", "/hello", reviewed=True
    )
    dev.stop()
    for moment in (0, 12, 30, 80):
        for name, behind, kind in (
            ("ctrl-c", False, signal.SIGINT),
            ("kill", True, signal.SIGTERM),
        ):
            dev = Session(trial, f"{name}-{moment}", app, behind)
            dev.wait(0, 120, "PREVIEW_UNVERIFIED")
            time.sleep(moment)
            dev.stop(kind)
    storage = trial.work / "home/.cache/proven"
    trial.note("left-behind", True, trees=[p.name for p in storage.glob("*/*")])


def commands(trial):
    """Check, prove, test and report one unchanged revision."""
    trial.run("new", "new", "hello", "--json", cwd=trial.work)
    app = trial.work / "hello"
    trial.run("check", "check", "--json", cwd=app)
    trial.run("openapi", "openapi", "--check", "--json", cwd=app)
    proved = trial.run("prove", "prove", "--strict", "--json", cwd=app)
    run = ("--run-id", str(proved.get("runId")), "--json")
    trial.run("test", "test", *run, cwd=app)
    answer = trial.run("mutate", "mutate", *run, cwd=app)
    rows = (answer.get("data") or {}).get("mutations") or {}
    trial.note(
        "mutations",
        rows and all(row["passed"] for row in rows.values()),
        statuses={name: row["detail"].get("status") for name, row in rows.items()},
    )
    answer = trial.run("report", "report", "--strict", *run, cwd=app)
    report = (answer.get("data") or {}).get("report") or {}
    limits = report.get("checks", {}).get("limitations", [])
    trial.note(
        "report-names-the-network",
        report.get("run", {}).get("status") == "PASS"
        and any("other network interfaces" in line for line in limits),
        limitations=limits,
    )


def panel(trial):
    """The complete example of the user guide, which no review covers."""
    app = trial.work / "panel"
    app.mkdir()
    files = blocks("Project source")
    trial.note("panel-files", len(files) == 13, files=list(files))
    save(app, files)
    dev = Session(trial, "panel", app)
    preview(
        trial,
        dev,
        "panel-preview",
        dev.began,
        0,
        (200, {"lamp": True}),
        "POST",
        "/sound",
        {"quiet": True},
    )
    refused = ask("POST", "/sound", {"quiet": True})
    trial.note(
        "panel-refusal", refused == (409, {"error": "same_setting"}), answer=refused
    )
    invalid = ask("POST", "/sound", {"quiet": "false"})
    trial.note(
        "panel-invalid", invalid == (422, {"error": "invalid_input"}), answer=invalid
    )

    mark = len(dev.events)
    text = (app / "bodies/tune.rt").read_text()
    saved = save(app, {"bodies/tune.rt": text.replace("lamp: b }),", "lamp: !b }),")})
    preview(
        trial,
        dev,
        "panel-edit",
        saved,
        mark,
        (200, {"lamp": False}),
        "POST",
        "/sound",
        {"quiet": True},
    )

    # A preview needs none of the files that only a proof or a test reads.
    mark = len(dev.events)
    began = time.monotonic()
    for name in PROOFS:
        path = app / name
        path.unlink() if path.is_file() else shutil.rmtree(path)
    lamp = (200, {"lamp": False})
    quiet = {"quiet": True}
    preview(trial, dev, "panel-bare", began, mark, lamp, "POST", "/sound", quiet)
    dev.stop()


def occupied(trial, app):
    """Another program already serves the address."""
    with socket.socket() as other:
        other.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        other.bind(("127.0.0.1", PORT))
        other.listen()
        doc = trial.run("busy-port", "dev", "--json", cwd=app, expected=6)
    codes = [d["code"] for d in doc.get("diagnostics", [])]
    trial.note("busy-port-reason", codes == ["PORT_IN_USE"], codes=codes)


def main():
    parser = argparse.ArgumentParser()
    for name in ("sdk", "work", "out"):
        parser.add_argument(f"--{name}", type=Path, required=True)
    parts = ["edits", "proof", "stops", "commands"]
    parser.add_argument("--part", choices=parts, required=True)
    parser.add_argument("--patience", type=int, default=1)
    args = parser.parse_args()
    globals()["PATIENCE"] = args.patience
    devices = [
        line.split(":")[0].strip()
        for line in Path("/proc/net/dev").read_text().splitlines()[2:]
    ]
    trial = Trial(args.sdk.resolve(), args.work.resolve(), args.out.resolve())
    # Ubuntu denies namespaces to ordinary programs unless this is 0.
    rule = Path("/proc/sys/kernel/apparmor_restrict_unprivileged_userns")
    trial.note(
        "machine",
        set(devices) != {"lo"},
        interfaces=devices,
        processors=os.cpu_count(),
        namespacesRestricted=rule.read_text().strip() if rule.exists() else None,
    )
    usage = Usage(trial.work)
    usage.start()
    try:
        if args.part == "proof":
            proof(trial)
        elif args.part == "stops":
            stops(trial)
        elif args.part == "commands":
            commands(trial)
        else:
            edits(trial)
            panel(trial)
            occupied(trial, trial.work / "panel")
    finally:
        usage.over.set()
        trial.note("memory", True, **usage.memory())
        trial.note("disk", True, **usage.disk(args.sdk.resolve()))
        (args.out / "result.json").write_text(
            json.dumps({"failures": trial.failures, "steps": trial.steps}, indent=1)
            + "\n"
        )
    print("Failures", trial.failures, flush=True)
    return 5 if trial.failures else 0


if __name__ == "__main__":
    sys.exit(main())
