"""Guest-only driver. Never import from or execute code supplied by the project."""

import os
import shutil
import socket
import subprocess
import sys
import time
import traceback
from pathlib import Path

HERE = Path(__file__).absolute().parent
sys.path.insert(0, str(HERE))

from capture import save
from cases import Exercise
from control import CPU, SUITES, Control, Signed
from probes import host, native, require, sha
from subjects import (
    APP,
    BINARY,
    CONTROLS,
    DOCUMENTS,
    ENV,
    GUEST,
    RAW,
    SDK,
    checksum,
    direct,
    files,
    identity,
    write,
)


def main(suite, pin, fd, manager_pid):
    require(
        os.getpid() == 1
        and os.getuid() > 0
        and os.getgid() > 0
        and HERE == Path("/operator/tools")
        and suite in SUITES
        and checksum(pin)
        and not Path("/.git").exists()
        and not Path("/usr/bin/python3").exists()
        and not any(
            shutil.which(x, path=ENV["PATH"])
            for x in ("python", "python3", "cargo", "rustc")
        )
        and "NoNewPrivs:\t1" in Path("/proc/self/status").read_text(),
        "only in the disposable, unprivileged x86-64 developer guest",
    )
    os.umask(0o077)
    require(not list(RAW.iterdir()), "nonempty evidence directory")
    obs = {
        "format": "proven.decision.development.capture.v1",
        "suite": suite,
        "planSha256": pin,
        "startedUtcNs": time.time_ns(),
        "status": "FAILED",
    }
    try:
        private = Path("/work/controller")
        require(
            set(Path("/work").iterdir()) == {Path("/work/tmp")}
            and not list(Path("/tmp").iterdir()),
            "unexpected prior work",
        )
        for path in (GUEST, GUEST / "cache", GUEST / "tmp", GUEST / "home", private):
            path.mkdir()
        require(
            all(os.statvfs(p).f_flag & os.ST_RDONLY for p in (SDK, CONTROLS)),
            "mutable release or controls",
        )
        facts = host()
        require(CPU <= set(facts["flags"].split()), "unsupported CPU")
        sock = socket.socket(fileno=int(fd))
        sock.set_inheritable(False)
        sock.settimeout(30)
        require(
            int(manager_pid) > 1
            and sock.family == socket.AF_UNIX
            and sock.type == socket.SOCK_SEQPACKET,
            "unexpected mount helper",
        )
        subjects = Signed(CONTROLS, pin, SDK / "sdk.lock.json", SDK / "share")
        require(
            native(BINARY) == subjects.cli
            and native(SDK / "lib/upstream/rattle/build/rattle") == subjects.compiler
            and not files(GUEST)
            and not files(private),
            "different installed binaries or nonempty profile",
        )
        for name in (*DOCUMENTS, "reviews/hello.json"):
            dest = RAW / "documents" / name
            dest.parent.mkdir(parents=True, exist_ok=True)
            save(dest, direct(SDK / "share", name).read_bytes())
        obs.update(
            session=subjects.plan["session"],
            release=subjects.release,
            host=facts,
            compilerSha256=subjects.compiler,
            grants=subjects.grants,
            cacheSha256=subjects.plan["cacheSha256"],
            upstreamCacheFilesSha256=identity(subjects.plan["cacheContents"]),
            initial={"guest": files(GUEST), "private": files(private)},
            operatorFiles=files(HERE),
        )
        tape = Control(RAW, subjects, (sock, int(manager_pid)))
        measured = Exercise(tape, APP).run(suite)
        write(RAW / "measured.json", measured)
        obs.update(
            status="OBSERVED",
            measuredSha256=sha(RAW / "measured.json"),
            eventsSha256=measured["eventsSha256"],
        )
        return 0
    except (
        OSError,
        AssertionError,
        ValueError,
        TypeError,
        IndexError,
        KeyError,
        RuntimeError,
        AttributeError,
        subprocess.SubprocessError,
    ) as exc:
        with (RAW / "failure.log").open("x") as stream:
            traceback.print_exc(file=stream)
        print(f"Developer observation failed in {suite}. {exc}", file=sys.stderr)
        return 6
    finally:
        obs["finishedUtcNs"] = time.time_ns()
        write(RAW / "observation.json", obs)


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:]))
