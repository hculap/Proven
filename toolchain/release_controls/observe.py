"""PID-namespace observer, usable only at its read-only guest path."""

import contextlib
import json
import os
import stat
import subprocess
import sys
import time
from pathlib import Path


def main(pin, phase):
    os.umask(0o077)
    if Path(__file__) != Path("/observe.py") or os.getuid() == 0:
        raise RuntimeError("requires isolated test guest")
    sys.path.insert(0, "/")
    import invoke
    import loss

    request = Path("/operator/request.json")
    root = Path("/result")
    checker = Path("/operator/checker/program")
    if (
        invoke.sha(request) != pin
        or (root / ".proven-negative-loss").read_bytes() != loss.MARKER
    ):
        raise RuntimeError("wrong or unmarked test request")
    plan = json.loads(request.read_bytes())
    facts = invoke.environment()
    if not (
        plan["purpose"] == "DISPOSABLE_NON_RELEASE_ONLY"
        and plan["exercise"] == phase
        and plan["mode"] in ("native", "public")
        and plan["stage"] == plan["mode"] + "Release"
        and phase in ("opening", "missing", "swapped", "lost", "restored")
        and not any((root / "out").iterdir())
        and not any((root / "log").iterdir())
    ):
        raise RuntimeError("unapproved scope or previous output")

    def snapshot():
        files = (
            invoke.PROGRAM,
            str(checker),
            "/operator/checker/binding.json",
            "/invoke.py",
            "/observe.py",
            "/loss.py",
            "/usr/bin/python3.12",
        )
        result = {k: (invoke.sha(k) if os.path.lexists(k) else None) for k in files}
        if (
            result != plan["programs"]
            or result["/operator/checker/binding.json"] != loss.PIN["binding"]
        ):
            raise RuntimeError("changed operator or guest")
        observed = result[str(checker)]
        if phase == "missing":
            if observed is not None:
                raise RuntimeError("checker remains present")
        else:
            if not (
                stat.S_ISREG(checker.lstat().st_mode)
                and checker.resolve() == checker
                and stat.S_IMODE(checker.stat().st_mode) == 0o500
            ):
                raise RuntimeError("unsafe checker or substitution")
            with checker.open("rb") as f:
                header = f.read(20)
            if (
                header[:7] != b"\x7fELF\x02\x01\x01"
                or header[18:] != b"\x3e\0"
                or (observed == loss.PIN["elf"]) != (phase != "swapped")
            ):
                raise RuntimeError("unrecognized checker exercise")
        return result

    programs = snapshot()
    invoke.store(
        "guest.json", {"requestSha256": pin, "environment": facts, "programs": programs}
    )
    [(name, argv)] = list(invoke.commands(plan))
    if name != "release":
        raise RuntimeError("wrong operator call")
    observer = (
        loss.Loss(root / "state", checker, loss.PIN["elf"], plan["stage"])
        if phase == "lost"
        else contextlib.nullcontext()
    )
    start = time.monotonic_ns()
    log = root / "log"
    out, err = log / "stdout", log / "stderr"
    with observer as control, out.open("xb") as stdout, err.open("xb") as stderr:
        with subprocess.Popen(
            argv,
            cwd=root,
            env={},
            close_fds=True,
            stdin=subprocess.DEVNULL,
            stdout=stdout,
            stderr=stderr,
        ) as child:
            try:
                code = child.wait(timeout=4200)
            except subprocess.TimeoutExpired:
                child.kill()
                raise
            invoke.store(
                "process.json",
                {
                    "argv": argv,
                    "pid": child.pid,
                    "startNs": start,
                    "stopNs": time.monotonic_ns(),
                    "exit": code,
                    "stdoutSha256": invoke.sha(out),
                    "stderrSha256": invoke.sha(err),
                },
            )
        if control is not None:
            invoke.store("loss.json", control.finish())
    if (
        snapshot() != programs
        or invoke.environment() != facts
        or invoke.sha(request) != pin
    ):
        raise RuntimeError("changed isolation or sealed request")
    invoke.store("end.json", {"requestSha256": pin, "endNs": time.monotonic_ns()})


if __name__ == "__main__":
    main(*sys.argv[1:])
