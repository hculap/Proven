"""Measured local process invocations in the isolated build module.

Logs are append-free. Timeout kills the measured session's process group.
GNU time's maximum RSS is per process. Report the independently sampled
session sum as well, including its limitations (RSS counts shared pages).
"""

from __future__ import annotations

import hashlib
import json
import os
import signal
import subprocess
import time
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path


def now():
    return datetime.now(UTC).isoformat()


def sha(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def write(path, obj):
    with path.open("x", encoding="utf-8") as file:
        json.dump(obj, file, sort_keys=True, indent=2, allow_nan=False)
        file.write("\n")


def sample_kib(session):
    pages = 0
    members = 0
    for member in Path("/proc").glob("[0-9]*/stat"):
        try:
            # comm can contain spaces and closing parentheses. Fields 6 and
            # 24 of proc_pid_stat(5) are session and resident page count.
            fields = member.read_text(errors="replace").rsplit(")", 1)[1].split()
            if int(fields[3]) == session:
                pages += int(fields[21])
                members += 1
        except (FileNotFoundError, ProcessLookupError, PermissionError):
            continue
    return pages * os.sysconf("SC_PAGE_SIZE") // 1024, members


@dataclass(frozen=True)
class Result:
    code: int
    timed_out: bool
    elapsed: float


def run(root, folder, name, args, *, seconds=5400, stdin=None, stdout=None, env=None):
    """Run one argv and retain raw stdout/stderr. Never turn a timeout into success."""
    folder.mkdir(exist_ok=True, parents=True)
    log = folder / (name + ".log")
    peak_kib = 0
    peak_count = 0
    samples = 0
    timed_out = False
    argv = [os.fspath(word) for word in args]
    print(f"{now()} {name} {argv}", flush=True)
    write(
        folder / (name + ".command.json"),
        {
            "argv": argv,
            "cwd": str(root.resolve()),
            "timeoutSeconds": seconds,
            "stdinSha256": sha(stdin) if stdin else None,
        },
    )
    with log.open("xb") as err:
        inp = stdin.open("rb") if stdin else None
        out = stdout.open("xb") if stdout else None
        try:
            start = now()
            before = time.monotonic()
            with subprocess.Popen(
                ["/usr/bin/time", "-v", "-o", folder / (name + ".time"), "--", *argv],
                stdin=inp if inp else subprocess.DEVNULL,
                stdout=out or err,
                stderr=err,
                start_new_session=True,
                cwd=root,
                env=env,
            ) as child:
                try:
                    while child.poll() is None:
                        left = seconds - (time.monotonic() - before)
                        if left <= 0:
                            timed_out = True
                            break
                        rss, count = sample_kib(child.pid)
                        peak_kib = max(peak_kib, rss)
                        peak_count = max(peak_count, count)
                        samples += 1
                        try:
                            child.wait(timeout=min(0.20, left))
                        except subprocess.TimeoutExpired:
                            continue
                finally:
                    if child.poll() is None or timed_out:
                        try:
                            os.killpg(child.pid, signal.SIGKILL)
                        except ProcessLookupError:
                            pass
                        child.wait()
                code = 124 if timed_out else child.returncode
            elapsed = time.monotonic() - before
        finally:
            if inp:
                inp.close()
            if out:
                out.close()
    with (folder / (name + ".exit")).open("x") as f:
        print(code, file=f)
    write(
        folder / (name + ".metrics.json"),
        {
            "start": start,
            "end": now(),
            "elapsedSeconds": elapsed,
            "sessionSamplePeakKiB": peak_kib,
            "maxProcesses": peak_count,
            "samples": samples,
            "samplingPeriodSeconds": 0.2,
            "timeout": timed_out,
            "exitCode": code,
            "logSha256": sha(log),
            "stdoutSha256": sha(stdout) if stdout else None,
        },
    )
    print(f"{name} exited {code} after {elapsed:.3f}s", flush=True)
    if code:
        with log.open("rb") as f:
            f.seek(max(0, log.stat().st_size - 4096))
            print(f.read().decode("utf-8", "replace"), flush=True)
    return Result(code, timed_out, elapsed)
