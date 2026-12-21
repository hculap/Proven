"""Isolated guest observations. Replay calls the same assertions, no live callbacks."""

import json
import os
import time
from pathlib import Path

from capture import MAX_REPLY, Process, Tape, now, save
from loss import FILES, MARKER, PIN, RETAINED, Loss, previous
from probes import native, require, sha, tracer
from subjects import (
    APP,
    BINARY,
    GUEST,
    SDK,
    Subjects,
    checksum,
    digest,
    direct,
    encode,
    files,
    identity,
    local,
    read,
    token,
    write,
)

PROGRAM = SDK / "share/checker/program"
OWNER = identity([str(APP), "hello", "general-v1"])
LOCK = "9614b2f378023469669489542c706e5e0651ef54e629821d5331d250dea98abc"
CLI = "601b547a3cb25206b047aea46044703c44a0d9ca82488e9ebd066c383337a11a"
REV = "eb28db19e760a4a5729c2cd87b154959b521aa1c"
SUITES = ("dev", "background", "strict")
CPU = {
    "avx",
    "avx2",
    "bmi1",
    "bmi2",
    "f16c",
    "fma",
    "movbe",
    "abm",
    "sse4_2",
    "popcnt",
    "cx16",
    "lahf_lm",
}


class Signed(Subjects):
    def __init__(self, controls, pin, lock, documents):
        super().__init__(controls, pin, lock, documents)
        require(
            self.revision == REV
            and self.cli == CLI
            and sha(lock) == LOCK
            and self.bundle["checker/program"] == PIN["elf"]
            and self.bundle["checker/binding.json"] == PIN["binding"],
            "not the nominated R9 release",
        )

        registry = read(
            direct(documents, "projects.json"), self.bundle["projects.json"]
        )
        self.settings = {}
        # The installed rule is a struct rather than a key-sorted map.
        fields = [
            "project",
            "profile",
            "baseline",
            "parents",
            "added",
            "publication",
            "reference",
            "writable",
            "approvedEdits",
            "required",
            "b15",
            "tests",
            "mutations",
            "claims",
            "operator",
        ]
        for view, name in (("starter", "hello"), ("restored", "hello-edited")):
            key = "reviews/" + name + ".json"
            rule = {
                "parents": [],
                "added": [],
                "approvedEdits": [],
                "operator": None,
                **read(direct(documents, key), self.bundle[key]),
            }
            require(set(rule) == set(fields), "unknown review fields")
            args = [registry["image"], REV, {k: rule[k] for k in fields}, [], 10800]
            self.settings[view] = digest(
                json.dumps(args, separators=(",", ":"), ensure_ascii=False).encode()
            )

    def inputs(self, view, generated=None):
        # Original toolchain/library.lock.json and toolchain/cycle/acceptance.lock.json
        # at eb28db1. The image, policy, starter and generated files are measured.
        return {
            "toolchain/cli": CLI,
            "toolchain/sdk.lock.json": LOCK,
            "toolchain/library.lock.json": "ce882f01c0de1c5a14152b1fe9c1e98f30bb862b573390d63184b3c73b95d504",
            "toolchain/acceptance.lock.json": "711fd07cdca7728ef0a4a22dc0e2ade390f0312594322a5cddd950e1a700df78",
            "toolchain/settings": self.settings[view],
            **{"project/" + k: v for k, v in self.sources[view].items()},
            **{"authority/" + k: v for k, v in self.bundle.items()},
            **(
                {"generated/" + k: v for k, v in generated.items()}
                if generated
                else {"scope/generated-absent": digest(b"source only")}
            ),
        }

    def transition(self, before, after):
        if (before, after) == ("restored", "starter"):
            # Tape.edit takes these bytes from the signed, read-only template.
            return dict.fromkeys(self.fixture["edit"])
        require((before, after) == ("starter", "restored"), "unapproved edit")
        return super().transition(before, after)


def closed(folder):
    """No worker challenge or nonterminal session is copied into the capture."""
    record = read(direct(folder, "final.json"))
    require(
        record.keys() == {"challenge", "status", "files", "failure"}
        and record["status"] in ("consumed", "refused")
        and str(record["challenge"]["request"]) == folder.name
        and record["files"].keys() == FILES,
        "unexpected checker record",
    )
    pins = files(folder)
    table = pins.copy()
    table.pop("final.json")
    if RETAINED in table:
        require("stdout" not in table, "duplicate checker response")
        table["stdout"] = table.pop(RETAINED)
    require(table == record["files"], "incomplete or changed terminal request")
    return pins


def retained(path, dest):
    # Re-check earlier bytes every time. Never overwrite evidence.
    dest.parent.mkdir(parents=True, exist_ok=True)
    data = direct(path.parent, path.name).read_bytes()
    if not dest.exists():
        save(dest, data)
    require(
        direct(dest.parent, dest.name).read_bytes() == data, "older receipt changed"
    )
    return sha(dest)


def pointer(folder, name):
    raw = direct(folder, name).read_bytes()
    result = token(json.loads(raw))
    require(raw == encode(result) + b"\n", "noncanonical pointer")
    return result


def jobs(private, journal):
    root = private / "background"
    pins = {}
    if not root.exists() or not list(root.iterdir()):
        return None, pins
    members = files(root)
    head = "head-" + OWNER + ".json"
    require(
        members.pop("state.lock") == digest(b"")
        and members.pop(head) == sha(root / head),
        "unexpected ledger control record",
    )
    for name in members:
        key = token(name.removesuffix(".json"))
        row = read(direct(root, name))
        require(
            name == key + ".json"
            and row["jobId"] == key
            and row["owner"] == OWNER
            and row["phase"] == "DONE"
            and row["challenge"] is None,
            "nonterminal background record",
        )
        pins[key] = retained(root / name, journal / "background" / name)
    return pointer(root, head), pins


class RefusedStartup(Process):
    """The CLI must exit on its own. Never send the healthy watcher's SIGINT."""

    def _finish(self):
        code = self.child.wait(timeout=30)
        stop = now()
        os.set_blocking(self.child.stdout.fileno(), False)
        try:
            tail = os.read(self.child.stdout.fileno(), MAX_REPLY)
            if self.buffer or tail:
                save(self.folder / "unexpected", self.buffer + (tail or b""))
            require(
                not self.buffer and tail == b"",
                "refused startup retained a child or stream",
            )
        finally:
            self.child.stdout.close()
        return {
            "exit": code,
            "atNs": stop,
            "elapsedNs": stop - self.start,
            "utcEndNs": time.time_ns(),
            "files": files(self.folder),
        }


def latest(private):
    root = private / "latest"
    if not root.exists():
        return {}, {}
    values = {}
    signatures = {}
    for name in files(root):
        key = checksum(name.removesuffix(".json"))
        require(name == key + ".json", "unexpected activation")
        values[key] = pointer(root, name)
        meta = direct(root, name).stat()
        signatures[key] = [meta.st_ino, meta.st_ctime_ns, meta.st_mtime_ns]
    return values, signatures


def run_pins(app):
    out = local(app, "out")
    if not out.exists():
        return {}
    return {token(p.name): identity(files(p)) for p in out.iterdir()}


class Control(Tape):
    def __init__(self, path, subjects, manager=None):
        super().__init__(path, subjects, live=manager is not None)
        self.manager = manager
        self.private = GUEST / "cache/proven" / identity([str(APP), LOCK])
        self.checker = self.private / "checker"
        self.journal = local(path, "journal")
        self.turn = 0
        self.history = set()

    def mount(self, wanted):
        phases = ("intact", "missing", "intact", "swapped", "intact")
        require(wanted == phases[self.turn], "different mount sequence")

        def measure():
            sock, pid = self.manager
            if self.turn:
                sock.sendall(b"+")
                require(sock.recv(2) == b"+", "mount transition failed")
            if self.turn == len(phases) - 1:
                sock.close()
                require(os.waitpid(pid, 0) == (pid, 0), "mount helper failed")
            path = PROGRAM.parent
            require(os.statvfs(path).f_flag & os.ST_RDONLY, "writable checker")
            return {
                "atNs": now(),
                "sdkLock": sha(SDK / "sdk.lock.json"),
                "checker": files(path),
                "cli": native(BINARY),
                "readOnly": True,
                "executable": native(PROGRAM) if PROGRAM.exists() else None,
            }

        item = self.event({"kind": "mount", "view": wanted}, measure)
        program = {"missing": None, "swapped": CLI, "intact": PIN["elf"]}[wanted]
        table = {"binding.json": PIN["binding"]}
        if program is not None:
            table["program"] = program
        require(
            item["checker"] == table
            and item["readOnly"] is True
            and item["sdkLock"] == LOCK
            and item["cli"] == CLI
            and item["executable"] == program,
            "wrong checker mount or damaged trust root",
        )
        self.turn += 1

    def version(self, run, name, pin):
        """Only two files change in place. All other bytes remain in the final tree."""
        folder = local(self.root, "history/" + name)

        def capture():
            folder.mkdir(parents=True)
            pins = files(run)
            write(folder / "manifest.json", pins)
            for key in ("state.json", "diagnostics.jsonl"):
                save(folder / key, direct(run, key).read_bytes())
            return {"atNs": now(), "files": files(folder)}

        row = self.event({"kind": "version", "name": name, "run": run.name}, capture)
        manifest = read(direct(folder, "manifest.json"))
        require(
            name not in self.history
            and set(row["files"])
            == {"manifest.json", "state.json", "diagnostics.jsonl"}
            and files(folder) == row["files"]
            and identity(manifest) == pin
            and all(
                manifest[k] == row["files"][k]
                for k in ("state.json", "diagnostics.jsonl")
            ),
            "different historical run",
        )
        self.history.add(name)
        return folder, manifest

    def preserve(self, request):
        require(request.isascii() and request.isdigit(), "invalid request ID")
        path = local(self.checker, "requests/" + request)
        pins = closed(path)
        dest = self.journal / "requests" / request
        for file, pin in pins.items():
            require(retained(path / file, dest / file) == pin, "request drift")
        return identity(pins)

    def observe(self, name):
        """Stable boundary only. The worker has exited or the watcher is idle."""

        def inspect():
            table = {}
            root = self.checker / "requests"
            names = set(os.listdir(root))
            prior = previous(self.checker, names)
            for request in sorted(names):
                table[request] = self.preserve(request)
            head, ledger = jobs(self.private, self.journal)
            active, signatures = latest(self.private)
            return {
                "atNs": now(),
                "utcUs": time.time_ns() // 1000,
                "runs": run_pins(APP),
                "latest": active,
                "activation": signatures,
                "head": head,
                "jobs": ledger,
                "requests": table,
                "previousSha256": prior,
            }

        return self.event({"kind": "boundary", "name": name}, inspect)

    def loss(self, stage, ordinal):
        if self.live:
            marker = self.private / ".proven-negative-loss"
            if not marker.exists():
                save(marker, MARKER)
                marker.chmod(0o400)
            return Loss(self.checker, PROGRAM, PIN["elf"], stage, ordinal)
        from contextlib import nullcontext

        return nullcontext()

    def lost(self, label, observer, stage, ordinal):
        def finish():
            result = observer.finish()
            # Preserve the closed denial even if the CLI reports the wrong cause.
            self.preserve(result["request"])
            return {"atNs": now(), "receipt": result}

        return self.event(
            {"kind": "loss", "name": label, "stage": stage, "ordinal": ordinal},
            finish,
        )["receipt"]

    def worker(self, key, pid):
        require(type(pid) is int and pid > 1, "invalid worker PID")
        argv = [str(BINARY), "prove", "--worker", token(key), "--json", ""]

        def inspect():
            path = Path("/proc", str(pid))
            return {
                "atNs": now(),
                "binary": os.readlink(path / "exe"),
                "sha256": native(path / "exe"),
                "tracer": tracer(path),
                "args": (path / "cmdline").read_text().split("\0"),
                "parent": int((path / "stat").read_text().split(") ", 1)[1].split()[1]),
            }

        spec = {"pid": pid, "run": key}
        obs = self.event({"kind": "worker", **spec}, inspect)
        require(
            obs["binary"] == str(BINARY)
            and obs["sha256"] == CLI
            and obs["args"] == argv
            and obs["tracer"] == 0
            and obs["parent"] == 1,
            "wrong detached worker",
        )

        def reap():
            end = time.monotonic() + 3610
            while time.monotonic() < end:
                got, status = os.waitpid(pid, os.WNOHANG)
                if got:
                    require(got == pid and os.WIFEXITED(status), "worker crashed")
                    return {"atNs": now(), "exit": os.waitstatus_to_exitcode(status)}
                time.sleep(0.1)
            raise TimeoutError("background worker did not terminate")

        return self.event({"kind": "reaped", **spec}, reap)["exit"]
