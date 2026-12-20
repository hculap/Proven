"""One test-only loss of a *recorded* checker response in an offline guest.

Use an exclusive, disposable controller root for one negative exercise.
Before entering Loss create the root (0700) and its sibling marker
.proven-negative-loss (0400, MARKER). Keep both outside trusted inputs.

    with Loss(root, checker, digest, "prove") as observer:
        # Run the ordinary CLI or MCP caller to completion here.
        evidence = observer.finish()

The parent remains responsible for authenticating the process and checking
its diagnostics and absence of the prohibited effect. No process attachment,
interception of IPC or modification of the executable is needed. A missed
window is a failed test. Never use this on a live or shared evidence store.
"""

import ctypes
import hashlib
import json
import os
import re
import select
import socket
import stat
import sys
import threading
import time
from contextlib import contextmanager
from pathlib import Path

MARKER = b"proven.checker-loss.test.v1\n"
RETAINED = "lost-stdout"
STAGES = ("authorize", "display", "prove", "strict", "nativeRelease", "publicRelease")
# Authenticated build gh-50557174663-1, binding.json and executed action keys.
PIN = {
    "binding": "1170982cdc6e0d8db52655896fd5e1d144de6f658aa8c07fe70d566b0569eb67",
    "compiler": "f33002fbf311d44a0c1d4df229dbcbed5bdb06e401a992fb12f615fdc35747e0",
    "verdictAction": "b09ee8b3a982420f33e34f14d1800fe471075d61d027858b593af581e1c95943",
    "publishAction": "69e167c7e6e3cd49a8ff912f09518c4d47229d636643aadc52beb9af77bc4bdb",
    "elf": "c03208a2e5f3e77d53b816fb546c696f21be060dbebe512fa7d1609ead449a5d",
}
FILES = {
    "session.json",
    "invocation.json",
    "identities.json",
    "stdin",
    "stdout",
    "stderr",
    "process.json",
}


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def parse(data):
    def unique(items):
        require(len(items) == len(dict(items)), "duplicate record key")
        return dict(items)

    return json.loads(data, object_pairs_hook=unique)


def private(path):
    require(
        path.is_absolute() and path.resolve(strict=True) == path, "indirect directory"
    )
    meta = path.lstat()
    require(
        stat.S_ISDIR(meta.st_mode)
        and meta.st_uid == os.getuid()
        and stat.S_IMODE(meta.st_mode) == 0o700,
        "expected private controller directory",
    )
    return meta.st_dev, meta.st_ino


def record(path, limit=16 << 20):
    meta = path.lstat()
    require(
        stat.S_ISREG(meta.st_mode)
        and meta.st_uid == os.getuid()
        and meta.st_nlink == 1
        and stat.S_IMODE(meta.st_mode) == 0o400
        and meta.st_size <= limit,
        "unsafe trace record",
    )
    with path.open("rb") as file:
        require(os.path.samestat(meta, os.fstat(file.fileno())), "exchanged trace")
        return file.read(limit + 1)


def guard(root, checker, digest):
    require(
        sys.platform == "linux"
        and os.getuid() != 0
        and os.getuid() == os.geteuid()
        and [name for _, name in socket.if_nameindex()] == ["lo"],
        "requires an offline non-root Linux test guest",
    )
    require(
        not any(
            re.search(
                "TOKEN|SECRET|PASSWORD|CREDENTIAL|API_KEY|PRIVATE_KEY|SSH_", k.upper()
            )
            for k in os.environ
        ),
        "clear test environment first",
    )
    identity = private(root)
    require(
        record(root.parent / ".proven-negative-loss", 64) == MARKER,
        "negative-test marker required",
    )
    require(
        digest == PIN["elf"]
        and checker.is_absolute()
        and checker.resolve(strict=True) == checker
        and checker.is_file()
        and not checker.is_relative_to(root)
        and os.access(checker, os.X_OK)
        and checker.stat().st_mode & 0o6022 == 0,
        "expected direct pinned test checker",
    )
    with checker.open("rb") as program:
        require(
            hashlib.file_digest(program, "sha256").hexdigest() == digest,
            "wrong checker",
        )
    return identity


def previous(root, names):
    """Include every retained file and the two reservations of each old call."""
    inventory = {}
    if names:
        private(root / "requests")
        private(root / "ids")
    for name in sorted(names):
        folder = root / "requests" / name
        private(folder)
        private(folder / "work")
        require(not any((folder / "work").iterdir()), "unexpected checker work files")
        final = parse(record(folder / "final.json"))
        require(
            final["status"] in ("consumed", "refused")
            and str(final["challenge"]["request"]) == name,
            "unfinished previous call",
        )
        for item in folder.iterdir():
            if item.name != "work":
                inventory[str(item.relative_to(root))] = sha(record(item))
        for key in ("nonce", "request"):
            word = final["challenge"][key]
            require(
                type(word) is int and 0 < word < 2**64, "invalid previous challenge"
            )
            reservation = root / "ids" / str(word)
            data = record(reservation, 256)
            require(parse(data) == final["challenge"], "previous reservation mismatch")
            inventory[str(reservation.relative_to(root))] = sha(data)
    return sha(json.dumps(inventory, sort_keys=True, separators=(",", ":")).encode())


@contextmanager
def changes(directory):
    """Wake only for immediate children of an owned, private test directory."""
    private(directory)
    libc = ctypes.CDLL(None, use_errno=True)
    fd = libc.inotify_init1(os.O_CLOEXEC | os.O_NONBLOCK)
    if fd < 0:
        raise OSError(ctypes.get_errno(), "inotify_init1")
    try:
        # Keep a single descriptor until the observation ends. Closing each
        # watch can block long enough to miss the next serialized request.
        def watch(child):
            private(child)
            # IN_CREATE | IN_CLOSE_WRITE. Recheck actual bytes after a wakeup.
            if libc.inotify_add_watch(fd, os.fsencode(child), 0x100 | 0x8) < 0:
                raise OSError(ctypes.get_errno(), "inotify_add_watch")

        def wait():
            if select.select([fd], [], [], 0.05)[0]:
                os.read(fd, 65536)

        watch(directory)
        yield watch, wait
    finally:
        os.close(fd)


def session(folder):
    data = record(folder / "session.json", 2048)
    require(data.endswith(b"\n"), "incomplete checker session")
    info = parse(data)
    ids = info["challenge"]
    require(
        info["version"] == 1
        and info["checker"] == PIN
        and info["stage"] in STAGES
        and set(ids) == {"nonce", "request"}
        and str(ids["request"]) == folder.name
        and all(type(n) is int and 0 < n < 2**64 for n in ids.values())
        and ids["nonce"] != ids["request"],
        "wrong checker, stage or request",
    )
    return info


def header(info):
    ids = info["challenge"]
    return (
        f"1 {STAGES.index(info['stage']) + 1} {ids['nonce']} {ids['request']} ".encode()
    )


class Loss:
    """Observe exactly one new matching ordinal on a serialized test controller."""

    def __init__(
        self, root: Path, checker: Path, digest: str, stage: str, ordinal: int = 1
    ):
        require(
            stage in STAGES and type(ordinal) is int and ordinal > 0,
            "invalid loss target",
        )
        self.root, self.checker, self.digest = root, checker, digest
        self.stage, self.ordinal = stage, ordinal
        self.requests = root / "requests"
        self.stop = threading.Event()
        self.ready = threading.Event()
        self.thread = threading.Thread(target=self._watch, daemon=True)
        self.error = self.hit = self.receipt = None

    def __enter__(self):
        require(self.thread.ident is None, "observer is single use")
        self.identity = guard(self.root, self.checker, self.digest)
        self.old = set()
        if any(self.root.iterdir()):
            require(
                record(self.root / "format.json") == b'"proven.checker.v1"\n',
                "bad format",
            )
            private(self.requests)
            self.old = set(os.listdir(self.requests))
        self.prior = previous(self.root, self.old)
        self.start = time.monotonic_ns()
        self.thread.start()
        if not self.ready.wait(2):
            self._join()
            raise RuntimeError("checker loss observer initialization timed out")
        if self.error is not None:
            self._join()
            raise self.error
        return self

    def _watch(self):
        try:
            with changes(self.root) as (watch, wait):
                self.ready.set()
                while not self.requests.exists() and not self.stop.is_set():
                    wait()
                if self.stop.is_set():
                    return
                watch(self.requests)
                seen = set(self.old)
                matched = 0
                while not self.stop.is_set():
                    fresh = set(os.listdir(self.requests)) - seen
                    if not fresh:
                        wait()
                        continue
                    require(len(fresh) == 1, "concurrent or missed controller calls")
                    name = fresh.pop()
                    seen.add(name)
                    folder = self.requests / name
                    watch(folder)
                    path = folder / "session.json"
                    while not path.exists() or path.stat().st_size == 0:
                        if self.stop.is_set():
                            return
                        wait()
                    info = session(folder)
                    if info["stage"] != self.stage:
                        continue
                    matched += 1
                    if matched == self.ordinal:
                        self._lose(folder, info, wait)
                        return
        except (
            OSError,
            ValueError,
            TypeError,
            KeyError,
            AttributeError,
            RuntimeError,
        ) as error:
            self.error = error
            self.ready.set()

    def _lose(self, folder, info, wait):
        require(private(self.root) == self.identity, "changed controller root")
        private(folder / "work")
        require(
            record(self.root / "format.json") == b'"proven.checker.v1"\n', "bad format"
        )
        private(self.root / "ids")
        for n in info["challenge"].values():
            require(
                parse(record(self.root / "ids" / str(n), 256)) == info["challenge"],
                "challenge reservation mismatch",
            )
        expected = header(info) + b"0\n"
        # The real controller has closed and retained stdout before it creates
        # stderr. Its next evidence check must discover the unavailable result.
        descriptor = os.open(folder, os.O_DIRECTORY | os.O_NOFOLLOW | os.O_RDONLY)
        try:
            require(
                os.path.samestat(os.fstat(descriptor), folder.lstat()), "moved request"
            )
            move = ctypes.CDLL(None, use_errno=True).renameat2
            while "stderr" not in os.listdir(descriptor):
                if self.stop.is_set():
                    return
                wait()
            output = os.open(
                "stdout", os.O_NOFOLLOW | os.O_RDONLY | os.O_NONBLOCK, dir_fd=descriptor
            )
            try:
                meta = os.fstat(output)
                require(
                    stat.S_ISREG(meta.st_mode)
                    and meta.st_nlink == 1
                    and meta.st_uid == os.getuid()
                    and stat.S_IMODE(meta.st_mode) == 0o400
                    and os.read(output, 65) == expected,
                    "no genuine positive response",
                )
            finally:
                os.close(output)
            require(
                "final.json" not in os.listdir(descriptor), "result already finalized"
            )
            # RENAME_NOREPLACE. Both names are fixed, in the same private
            # request directory. Preserve the bytes and original permissions.
            if move(descriptor, b"stdout", descriptor, b"lost-stdout", 1) != 0:
                raise OSError(ctypes.get_errno(), "could not retain checker response")
            self.hit = (folder, info, time.monotonic_ns())
        finally:
            os.close(descriptor)

    def _join(self):
        self.stop.set()
        self.thread.join(2)
        require(not self.thread.is_alive(), "observer did not finish")

    def finish(self):
        if self.receipt is not None:
            return self.receipt
        self._join()
        if self.error is not None:
            raise self.error
        require(self.hit is not None, "lost-result control did not reach its target")
        folder, info, lost = self.hit
        require(
            guard(self.root, self.checker, self.digest) == self.identity,
            "changed test root",
        )
        require(previous(self.root, self.old) == self.prior, "previous request changed")
        require(session(folder) == info, "changed loss target")
        final = parse(record(folder / "final.json"))
        failure = {
            "kind": {"cause": "storage"},
            "message": "missing checker trace file",
            "request": info["challenge"]["request"],
        }
        require(
            final["status"] == "refused"
            and final["challenge"] == info["challenge"]
            and final["failure"] == failure
            and set(final["files"]) == FILES
            and not os.path.lexists(folder / "stdout"),
            "expected missing checker trace refusal",
        )
        for name, digest in final["files"].items():
            path = folder / (RETAINED if name == "stdout" else name)
            require(sha(record(path)) == digest, "changed process evidence")
        stdin = record(folder / "stdin")
        process = parse(record(folder / "process.json"))
        require(
            process["sent"] == len(stdin)
            and stdin.startswith(header(info))
            and process["exit"] == 0
            and process["signal"] is None
            and process["failure"] is None
            and not record(folder / "stderr")
            and record(folder / RETAINED, 64) == header(info) + b"0\n",
            "missing clean checker exchange",
        )
        self.receipt = {
            "version": 1,
            "event": "archive-result-loss",
            "stage": self.stage,
            "ordinal": self.ordinal,
            "request": folder.name,
            "checkerSha256": self.digest,
            "previousSha256": self.prior,
            "previousCount": len(self.old),
            "stdoutSha256": final["files"]["stdout"],
            "retained": str((folder / RETAINED).relative_to(self.root)),
            "finalSha256": sha(record(folder / "final.json")),
            "failure": failure,
            "startNs": self.start,
            "lostNs": lost,
            "stopNs": time.monotonic_ns(),
        }
        return self.receipt

    def __exit__(self, exc_type, exc_value, traceback):
        if exc_type is None:
            self.finish()
        else:
            self._join()
