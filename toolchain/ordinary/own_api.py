"""Use an SDK the way a person does, on a machine with an ordinary network.

Start from Hello, add endpoints that nobody reviewed, make a mistake, repair
it, return to the reviewed source and wait for its full proof. Then start the
audio panel of the user guide as a project of one's own. Answers over HTTP are
observations. This grants no release credit and reads no formal claim.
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
ADD = {
    "api.toml": (
        "[route.hello]",
        (
            '[model.Terms]\nleft = "i32"\nright = "i32"\n\n[model.Sum]\nsum = "i64"\n\n'
            '[route.add]\npost = "/add"\nbody = "Terms"\nok = "Sum"\naccess = "none"\n\n[route.hello]'
        ),
    ),
    "policy/catalogue.json": ('"hello": [', '"add": ["ExactSum"], "hello": ['),
    "policy/bindings.json": (
        '"hello": {',
        (
            '"add": {"kind": "handler", "decision": "Addition", "success": "Added", '
            '"clauses": [{"id": "sum", "predicate": "AddsBoth", "args": ["a", "result"], '
            '"properties": ["ExactSum"]}], "tests": ["response"], "assumptions": ["A01"]},\n    "hello": {'
        ),
    ),
}
BODY = """{
    let left = a.r.left as i64;
    let right = a.r.right as i64;
    Addition::Added(Sum { sum: left + right })
}
"""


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
            timeout=limit,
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


class Session:
    """One running `proven dev` with the arrival time of every event."""

    def __init__(self, trial, name, app):
        self.trial = trial
        self.name = name
        self.began = time.monotonic()
        self.errors = (trial.out / f"{name}.stderr").open("xb")
        self.log = (trial.out / f"{name}.jsonl").open("x")
        self.process = subprocess.Popen(
            [trial.program, "dev", "--json"],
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
        end = time.monotonic() + limit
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

    def stop(self):
        self.process.send_signal(signal.SIGINT)
        try:
            code = self.process.wait(60)
        except subprocess.TimeoutExpired:
            os.killpg(self.process.pid, signal.SIGKILL)
            code = None
        self.reader.join(10)
        self.log.close()
        self.errors.close()
        left = subprocess.run(
            ["pgrep", "-s", str(self.process.pid), "-l"],
            check=False,
            capture_output=True,
            text=True,
        ).stdout
        self.trial.note(
            f"{self.name}-stop",
            code == -signal.SIGINT and not left and not listening(),
            exit=code,
            left=left,
            events=self.names(),
        )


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
    end = time.monotonic() + limit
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
    at, event = session.wait(position, 60, "PREVIEW_UNVERIFIED", "PREVIEW_FAILED")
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


def hello(trial):
    trial.run("new", "new", "hello", "--json", cwd=trial.work)
    app = trial.work / "hello"
    original = {name: (app / name).read_text() for name in HEALTH}
    trial.run("describe", "describe", "--json", cwd=app)
    dev = Session(trial, "dev", app)
    greeting = (200, {"message": "Hello, world!"})
    preview(
        trial,
        dev,
        "first-preview",
        dev.began,
        0,
        greeting,
        "GET",
        "/hello",
        reviewed=True,
    )

    mark = len(dev.events)
    saved = save(app, edited(app, HEALTH))
    preview(
        trial, dev, "constant", saved, mark, (200, {"status": "up"}), "GET", "/health"
    )
    status, document = ask("GET", "/openapi.json")
    trial.note("constant-openapi", status == 200 and "/health" in document["paths"])

    mark = len(dev.events)
    saved = save(app, {"bodies/add.rt": BODY, **edited(app, ADD)})
    terms = {"left": 2000000000, "right": 2000000000}
    preview(
        trial,
        dev,
        "handler",
        saved,
        mark,
        (200, {"sum": 4000000000}),
        "POST",
        "/add",
        terms,
    )

    mark = len(dev.events)
    saved = save(app, {"bodies/add.rt": BODY.replace("left + right", 'left + "right"')})
    at, event = dev.wait(mark, 30, "PREVIEW_FAILED", "PREVIEW_UNVERIFIED")
    span = (event.get("diagnostics") or [{}])[0].get("sourceSpan") or {}
    trial.note(
        "mistake",
        event["result"] == "PREVIEW_FAILED"
        and span.get("path") == "bodies/add.rt"
        and not listening(),
        event=event["result"],
        seconds=at and round(at - saved, 3),
        span=span,
        message=(event.get("diagnostics") or [{}])[0].get("message"),
    )

    mark = len(dev.events)
    saved = save(app, {"bodies/add.rt": BODY.replace("left + right", "left - right")})
    preview(trial, dev, "repair", saved, mark, (200, {"sum": 0}), "POST", "/add", terms)

    # The reviewed source again. Its proof runs with the network present.
    mark = len(dev.events)
    shutil.rmtree(app / "bodies")
    saved = save(app, original)
    preview(
        trial, dev, "restored", saved, mark, greeting, "GET", "/hello", reviewed=True
    )
    at, event = dev.wait(mark, 900, "RELOADED", "RELOAD_FAILED", "UNREVIEWED")
    _, seen = until(greeting, "GET", "/hello")
    trial.note(
        "proof",
        event["result"] == "RELOADED"
        and event.get("proof") == "PROVED"
        and seen == greeting,
        event=event["result"],
        seconds=at and round(at - saved, 1),
        limitations=event.get("limitations"),
        issues=[[d["code"], d["message"][:200]] for d in event.get("diagnostics", [])][
            :3
        ],
    )
    dev.stop()

    trial.run("check", "check", "--json", cwd=app)
    built = trial.run("build", "build", "--json", cwd=app)
    if built.get("elf"):
        program = subprocess.Popen(
            [app / built["elf"]], cwd=app, env={}, stdout=subprocess.DEVNULL
        )
        try:
            _, seen = until(greeting, "GET", "/hello")
            trial.note("published-program", seen == greeting, answer=seen)
        finally:
            program.kill()
            program.wait()
    return app


def panel(trial):
    """The complete example of the user guide, which no review covers."""
    app = trial.work / "panel"
    app.mkdir()
    blocks = re.findall(
        r"^\*\*Project source\*\* · `([^`]+)`\n\n```\w*\n(.*?)^```$",
        GUIDE.read_text(),
        re.MULTILINE | re.DOTALL,
    )
    trial.note("guide", len(blocks) == 13, files=[name for name, _ in blocks])
    save(app, dict(blocks))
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
    dev.stop()
    trial.run("panel-build", "build", "--json", cwd=app, expected=3)


def occupied(trial, app):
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
    args = parser.parse_args()
    devices = [
        line.split(":")[0].strip()
        for line in Path("/proc/net/dev").read_text().splitlines()[2:]
    ]
    trial = Trial(args.sdk.resolve(), args.work.resolve(), args.out.resolve())
    trial.note(
        "machine", set(devices) != {"lo"}, interfaces=devices, processors=os.cpu_count()
    )
    try:
        app = hello(trial)
        panel(trial)
        occupied(trial, trial.work / "panel")
    finally:
        (args.out / "result.json").write_text(
            json.dumps({"failures": trial.failures, "steps": trial.steps}, indent=1)
            + "\n"
        )
    print("Observed on", app, "failures", trial.failures, flush=True)
    return 5 if trial.failures else 0


if __name__ == "__main__":
    sys.exit(main())
