"""Disposable, measured operator state for one group of native decision controls."""

import json
import os
import shutil
import signal
import socket
import subprocess
import time
from contextlib import contextmanager, nullcontext
from pathlib import Path

from tests.decision.loss import MARKER, PIN, Loss, header
from toolchain.cli.prepare import WORK, prepare, put, read, require, sha, snapshot


def save(path, doc):
    put(path, (json.dumps(doc, sort_keys=True, separators=(",", ":")) + "\n").encode())


def files(root, pattern):
    return {
        str(p.relative_to(root)): sha(p)
        for p in sorted(root.glob(pattern))
        if p.is_file()
    }


def effect(app, private):
    """Files which would confer a new grant, result, public document or binary."""
    published = {}
    for pattern in (
        "out/openapi.json",
        "out/*/bin/*",
        "out/*/tests/*/result.json",
        "out/*/mutations/*/result.json",
        "out/*/build/link/products/*",
    ):
        published.update(files(app, pattern))
    return {
        "created": app.exists(),
        "published": published,
        "activated": files(private, "latest/*"),
        "generated": files(app, "out/*/bindings.json"),
    }


def unchanged(before, after, phase, ordinal):
    """A private build may finish before the checker gates exposure of its ELF."""
    require(before["created"] == after["created"], "unapproved project creation")
    require(before["activated"] == after["activated"], "unapproved activation")

    def public(section):
        return {
            k: v
            for k, v in section["published"].items()
            if "/build/link/products/" not in k
        }

    require(public(before) == public(after), "unapproved output")
    if phase in ("missing", "swapped", "display") or (
        phase == "authorize" and ordinal == 1
    ):
        require(before == after, "effect before the required checker gate")


def state(path):
    if not path.exists():
        return {}
    return {p.name: sha(p / "final.json") for p in sorted(path.iterdir())}


def verify_call(folder):
    info, final = read(folder / "session.json"), read(folder / "final.json")
    require(
        info["checker"]["elf"] == PIN["elf"]
        and final["challenge"] == info["challenge"]
        and str(info["challenge"]["request"]) == folder.name
        and final["status"] == "consumed"
        and final["failure"] is None
        and (folder / "stdout").read_bytes() == header(info) + b"0\n"
        and not (folder / "stderr").read_bytes(),
        "no freshly consumed affirmative checker record",
    )
    for name, digest in final["files"].items():
        require(sha(folder / name) == digest, "changed positive transcript")
    proc = read(folder / "process.json")
    require(
        proc["exit"] == 0 and proc["signal"] is None and proc["failure"] is None,
        "bad checker process",
    )
    return info["stage"]


class Subject:
    def __init__(self, path, slot, project="hello"):
        self.path = path
        path.mkdir(mode=0o700)
        identity = prepare(project, slot="decision-" + slot)
        self.cli = Path(identity["executable"])
        self.app = Path(identity["application"])
        self.grant = Path(identity["authority"])
        plan = read(self.grant)
        self.plan = plan
        self.private = Path(plan["private"])
        self.bundle = Path(plan["bundle"])
        self.program = self.bundle / "checker/program"
        self.checker = self.private / "checker"
        self.requests = self.checker / "requests"
        self.checker.mkdir(mode=0o700)
        self.seq = 0
        self.env = {
            "PATH": "/usr/bin:/bin",
            "HOME": str(WORK / "home"),
            "LANG": "C.UTF-8",
            "TZ": "UTC",
            "PROVEN_AUTHORITY": str(self.grant),
            "PROVEN_AUTHORITY_SHA256": identity["sha256"],
        }
        put(self.private / ".proven-negative-loss", MARKER)
        save(path / "subject.json", identity)
        require(
            self.app.parent.name == "work"
            and self.app.name == "project"
            and snapshot(self.app) == plan["reviewed"]
            and sha(self.program) == PIN["elf"],
            "bad fixture",
        )
        self.authenticate()

    def authenticate(self):
        require(
            sha(self.cli) == self.plan["cliSha256"]
            and sha(self.grant) == self.env["PROVEN_AUTHORITY_SHA256"]
            and snapshot(self.bundle) == self.plan["bundleFiles"],
            "changed command or protected input",
        )

    @contextmanager
    def damage(self, folder, kind):
        """One external removal or one real non-checker ELF. Never alter the grant."""
        self.authenticate()
        original = self.program.read_bytes()
        mode = self.program.stat().st_mode & 0o777
        substitute = Path("/usr/bin/true")
        replacement = substitute.read_bytes()
        require(
            replacement[:4] == b"\x7fELF" and sha(substitute) != PIN["elf"],
            "wrong substitute",
        )
        self.program.parent.chmod(0o700)
        try:
            self.program.unlink()
            if kind == "swapped":
                put(self.program, replacement, mode)
            self.program.parent.chmod(0o500)
            expected = self.plan["bundleFiles"].copy()
            key = "checker/program"
            del expected[key]
            if kind == "swapped":
                expected[key] = sha(substitute)
            require(snapshot(self.bundle) == expected, "non-isolated damage")
            save(
                folder / "damage.json",
                {
                    "original": PIN["elf"],
                    "observed": expected.get(key),
                    "file": key,
                    "mode": mode,
                    "kind": kind,
                },
            )
            yield
            require(snapshot(self.bundle) == expected, "damage changed during call")
        finally:
            self.program.parent.chmod(0o700)
            if self.program.exists():
                self.program.unlink()
            put(self.program, original, mode)
            self.program.parent.chmod(0o500)
            self.authenticate()

    def live(self, root, proc):
        deadline = time.monotonic() + 1800
        exe = Path(f"/proc/{proc.pid}/exe")
        while proc.poll() is None and time.monotonic() < deadline:
            try:
                target = exe.resolve(strict=True)
                if target != self.cli:
                    reply = read(root / "stdout")
                    binary = self.app / reply["elf"]
                    require(
                        reply["result"] == "STARTING"
                        and reply["exit"] == 0
                        and reply["address"] == "127.0.0.1:8080"
                        and target == binary
                        and target.is_relative_to(
                            self.app / "out" / reply["runId"] / "bin"
                        )
                        and os.path.samefile(exe, binary)
                        and sha(binary) == reply["sha256"],
                        "unrelated development server",
                    )
                    with socket.create_connection(
                        ("127.0.0.1", 8080), timeout=1
                    ) as peer:
                        peer.sendall(b"GET /hello HTTP/1.1\r\nHost: localhost\r\n\r\n")
                        raw = b"".join(iter(lambda: peer.recv(16384), b""))
                    put(root / "response.raw", raw)
                    require(
                        raw.startswith(b"HTTP/1.1 200 ")
                        and raw.split(b"\r\n\r\n", 1)[1]
                        == b'{"message":"Hello, world!"}'
                        and os.path.samefile(exe, binary),
                        "bad greeting or process",
                    )
                    save(
                        root / "live.json",
                        {
                            "pid": proc.pid,
                            "elf": str(binary),
                            "sha256": sha(binary),
                            "response": sha(root / "response.raw"),
                            "timeNs": time.monotonic_ns(),
                        },
                    )
                    proc.send_signal(signal.SIGINT)
                    return
            except (FileNotFoundError, ConnectionRefusedError):
                pass
            time.sleep(0.1)
        raise ValueError("no verified dev exec")

    def cli_call(self, root, op, run, expected, setup):
        args = {
            "new": ["new", "project"],
            "strict": ["report", "--strict"],
            "export": ["openapi", "--check"],
            "certify": ["prove", "--strict"],
        }.get(op, [op])
        if run:
            args += ["--run-id", run]
        cwd = self.app.parent if op == "new" else self.app
        command = [str(self.cli), *args, "--json"]
        if self.seq % 2:
            command.extend(["--app", str(cwd)])
        if expected == "CHECKER_REJECTED":
            # Negative-only scheduling margin for the external loss observer.
            # No child tracking, no syscall substitution and no changed returns.
            command = [
                "/usr/bin/strace",
                "-qq",
                "-e",
                "trace=fsync,fdatasync",
                "-e",
                "inject=fsync:delay_exit=5000",
                "-e",
                "inject=fdatasync:delay_exit=5000",
                "-o",
                str(root / "sync.trace"),
                *command,
            ]
        save(
            root / "command.json",
            {
                "argv": command,
                "cwd": str(cwd),
                "grant": self.env["PROVEN_AUTHORITY_SHA256"],
            },
        )
        with (root / "stdout").open("xb") as out, (root / "stderr").open("xb") as err:
            proc = subprocess.Popen(
                command,
                cwd=cwd,
                env=self.env,
                stdout=out,
                stderr=err,
                stdin=subprocess.DEVNULL,
                start_new_session=True,
            )
            try:
                if op == "dev" and not expected:
                    self.live(root, proc)
                code = proc.wait(timeout=45 if op == "dev" and not expected else 2300)
            finally:
                if proc.poll() is None:
                    os.killpg(proc.pid, signal.SIGKILL)
                    proc.wait()
                save(root / "process.json", {"pid": proc.pid, "code": proc.returncode})
        doc = read(root / "stdout")
        if op == "dev" and not expected:
            require(code == -signal.SIGINT, "dev shutdown")
            code = 0
        log = b""
        if op == "check" and not expected:
            rules = read(self.bundle / self.plan["rules"])
            line = (
                f"INFO: Running command line: bazel-bin/app/{rules['publication']}.dev"
            )
            for attempt in doc["data"]["development"]["attempts"]:
                path = (
                    self.app / "out" / doc["runId"] / "check/link" / attempt["logRef"]
                )
                if line.encode() in path.read_bytes().splitlines():
                    log += (line + "\n").encode()
        require(
            doc["exit"] == code and (root / "stderr").read_bytes() == log,
            "command output",
        )
        codes = [item["code"] for item in doc["diagnostics"]]
        require(
            (not expected and not setup and not codes)
            or (expected and expected in codes)
            or (setup and "OPEN_GOAL" in codes),
            f"unexpected CLI diagnostics {codes}",
        )
        if expected:
            require(
                doc["address"] is None
                and doc["decision"] != "PASS"
                and doc["result"] == "REJECTED"
                and doc["complete"] is not True,
                "fault accepted",
            )
        elif not setup:
            if op == "strict":
                require(doc["decision"] == "PASS" and doc["complete"], "strict refusal")
            if op in ("prove", "build", "certify", "dev"):
                require(
                    doc["sha256"] == sha(self.app / doc["elf"])
                    and doc["elf"].startswith("out/" + doc["runId"] + "/bin/"),
                    "missing public ELF",
                )
        return {
            "code": code,
            "runId": doc["runId"],
            "result": doc["result"],
            "diagnostic": codes[0] if codes else None,
        }

    def call(
        self, op, run=None, *, phase="positive", ordinal=1, transport="cli", setup=False
    ):
        self.seq += 1
        root = self.path / f"{self.seq:03d}-{transport}-{op}-{phase}-{ordinal}"
        root.mkdir(mode=0o700)
        print("starting", root.name, flush=True)
        self.authenticate()
        positive = phase == "positive"
        expected = None
        context = nullcontext()
        if phase in ("missing", "swapped"):
            expected = "TRUSTED_INPUT"
            context = self.damage(root, phase)
        elif not positive:
            expected = "CHECKER_REJECTED"
            context = Loss(self.checker, self.program, PIN["elf"], phase, ordinal)
        before = effect(self.app, self.private)
        previous = state(self.requests)
        start = time.monotonic_ns()
        save(
            root / "before.json",
            {"artifacts": before, "previous": previous, "startNs": start},
        )
        with context as observer:
            if transport == "cli":
                result = self.cli_call(root, op, run, expected, setup)
            else:
                from tests.decision.mcp_call import invoke

                client = root / "client"
                client.mkdir(mode=0o700)
                result = invoke(
                    self.cli, self.app, self.env, client, op, run, transport, expected
                )
            if observer is not None:
                loss = observer.finish()
                save(root / "lost.json", loss)
        end = time.monotonic_ns()
        self.authenticate()
        now = state(self.requests)
        after = effect(self.app, self.private)
        save(root / "after.json", {"artifacts": after, "current": now, "endNs": end})
        require(previous.items() <= now.items(), "previous checker record changed")
        fresh = now.keys() - previous.keys()
        if not positive:
            unchanged(before, after, phase, ordinal)
        if expected == "TRUSTED_INPUT":
            require(
                not fresh and result["code"] == 3,
                "missing or substituted checker accepted",
            )
        elif expected == "CHECKER_REJECTED":
            require(
                result["code"] == 6
                and loss["request"] in fresh
                and loss["stage"] == phase,
                "loss of accepted affirmative answer did not block the operation",
            )
            fresh.remove(loss["request"])
            require(
                sum(
                    read(self.requests / req / "session.json")["stage"] == phase
                    for req in fresh
                )
                == ordinal - 1,
                "wrong lost step or retry",
            )
        else:
            require(
                fresh and result["code"] == (4 if setup else 0),
                "positive control failed",
            )
            if run:
                require(result["runId"] == run, "wrong prior run")
        consumed = {req: verify_call(self.requests / req) for req in sorted(fresh)}
        if positive:
            required = {
                "openapi": {"authorize"},
                "export": {"authorize"},
                "new": {"authorize"},
                "prove": {"authorize", "prove"},
                "build": {"authorize", "prove"},
                "certify": {"authorize", "prove"},
                "dev": {"prove"},
                "strict": {"prove", "strict"},
                "check": {"authorize"},
                "mutate": {"prove", "authorize"},
                "test": {"prove", "authorize"},
            }.get(op, {"display"})
            require(
                required <= set(consumed.values()), "missing required checker phase"
            )
        save(
            root / "record.json",
            {
                "transport": transport,
                "op": op,
                "phase": phase,
                "ordinal": ordinal,
                "requested": run,
                "result": result,
                "consumed": consumed,
                "startNs": start,
                "stopNs": end,
            },
        )
        print("observed", root.name, result["code"], len(consumed), flush=True)
        return result["runId"]

    def faults(self, op, run=None, *, transport="cli"):
        for damage in ("missing", "swapped"):
            self.call(op, run, phase=damage, transport=transport)

    def save_capture(self):
        target = self.path / "retained"
        target.mkdir(mode=0o700)
        shutil.copyfile(self.grant, target / "operator.json")
        state_dir = self.checker
        shutil.copytree(state_dir, target / "checker", symlinks=True)
        if (self.app / "out").is_dir():
            # CLI publishes its own immutable raw evidence and command log
            # here. The private Bazel workspace is never a checker input.
            shutil.copytree(self.app / "out", target / "out", symlinks=True)
        save(self.path / "retained.json", snapshot(target))
