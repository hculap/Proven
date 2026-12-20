"""Machine-only diagnostics for the outer hosted runner.

The workflow starts this observer with a cleared environment, an empty
pipe and a fixed phase. It runs outside every guest and trial channel.
No process enumeration, arguments, logs, network requests or application
files. The records never participate in a proof, grade, timeout or retry.
"""

import json
import os
import select
import stat
import sys
import time
from pathlib import Path

ROOT = Path(__file__).absolute().parents[2]
PERIOD = 20
MAX_ROWS = 2 + 345 * 60 // PERIOD
MAX_BYTES = 2048
PHASES = ("fetch", "run")


def text(path):
    try:
        with path.open("rb") as stream:
            return stream.read(16384).decode("ascii", "replace")
    except OSError:
        return ""


def integer(token):
    if token == "max":
        return -1
    if 0 < len(token) <= 20 and token.isascii() and token.isdecimal():
        return int(token)
    return None


def fields(path, keys):
    result = dict.fromkeys(keys)
    for line in text(path).splitlines():
        pieces = line.split()
        if len(pieces) > 1 and (name := pieces[0].rstrip(":")) in result:
            result[name] = integer(pieces[1])
    return result


def cgroup(proc, hierarchy):
    # Only the current runner's cgroup, never a path supplied by a caller.
    relative = text(proc / "self/cgroup").strip()
    if not relative.startswith("0::/") or "\n" in relative:
        return None
    suffix = Path(relative[4:])
    if suffix.is_absolute() or ".." in suffix.parts:
        return None
    base = hierarchy / suffix
    counters = (
        "memory.current",
        "memory.peak",
        "memory.high",
        "memory.max",
        "memory.swap.current",
        "memory.swap.max",
        "pids.current",
        "pids.max",
    )
    result = {key: integer(text(base / key).strip()) for key in counters}
    result["events"] = fields(
        base / "memory.events", ("high", "max", "oom", "oom_kill", "oom_group_kill")
    )
    result["cpu"] = fields(
        base / "cpu.stat", ("usage_usec", "nr_throttled", "throttled_usec")
    )
    quota = text(base / "cpu.max").split()
    result["cpuMax"] = [integer(item) for item in quota] if len(quota) == 2 else None
    return result


def stalls(path):
    result = {"some": None, "full": None}
    for line in text(path).splitlines():
        kind, _, _ = line.partition(" ")
        if kind in result:
            result[kind] = integer(line.partition("total=")[2])
    return result


def network(proc):
    # Non-loopback error and drop counters only. No addresses, interfaces
    # or traffic volumes leave this function.
    totals = [0] * 4
    rows = text(proc / "net/dev").splitlines()
    if len(rows) < 2:
        return None
    for line in rows[2:]:
        name, _, data = line.partition(":")
        if name.strip() == "lo":
            continue
        columns = data.split()
        if len(columns) != 16:
            return None
        for index, col in enumerate((2, 3, 10, 11)):
            value = integer(columns[col])
            if value is None or value < 0:
                return None
            totals[index] += value
    return totals


def capacity(path):
    try:
        usage = os.statvfs(path)
        return {"bytes": usage.f_bavail * usage.f_frsize, "inodes": usage.f_favail}
    except OSError:
        return None


def sample(proc=Path("/proc"), system=Path("/sys")):
    cpu = text(proc / "stat").partition("\n")[0].split()
    vendor = text(system / "class/dmi/id/sys_vendor").strip()
    return {
        "unixNs": time.time_ns(),
        "uptimeNs": time.clock_gettime_ns(time.CLOCK_BOOTTIME),
        "vendor": {"Microsoft Corporation": 1, "Amazon EC2": 2}.get(vendor, 0),
        "cpus": len(os.sched_getaffinity(0)),
        "cpuTicks": [integer(v) for v in cpu[1:9]]
        if len(cpu) >= 9 and cpu[0] == "cpu"
        else None,
        "memKiB": fields(
            proc / "meminfo",
            ("MemTotal", "MemAvailable", "SwapTotal", "SwapFree", "Dirty", "Writeback"),
        ),
        "vm": fields(proc / "vmstat", ("oom_kill", "pswpin", "pswpout", "pgmajfault")),
        "psiUs": {k: stalls(proc / "pressure" / k) for k in ("cpu", "memory", "io")},
        "netErrorsDrops": network(proc),
        "workspaceFree": capacity(ROOT),
        "tmpFree": capacity("/tmp"),
        "cgroup": cgroup(proc, system / "fs/cgroup"),
    }


def observe(phase, evidence, pipe, output):
    if phase not in PHASES or evidence.resolve(strict=True) != evidence:
        raise ValueError("invalid observer inputs")
    if not stat.S_ISFIFO(os.fstat(pipe).st_mode):
        raise ValueError("expected lifecycle pipe")
    path = evidence / ("host-" + phase + ".jsonl")
    with path.open("xb", buffering=0) as archive:
        for index in range(MAX_ROWS):
            done = bool(index and select.select([pipe], [], [], PERIOD)[0])
            event = {"format": 1, "phase": phase, "seq": index, "end": done, **sample()}
            raw = (
                json.dumps(event, sort_keys=True, separators=(",", ":")) + "\n"
            ).encode()
            if len(raw) > MAX_BYTES:
                raise ValueError("oversized host record")
            # A lost VM cannot reach the normal artifact preservation step.
            output.write(b"PROVEN_HOST " + raw)
            output.flush()
            if archive.write(raw) != len(raw):
                raise OSError("short observation write")
            if done:
                return
    raise TimeoutError("host observation cap reached")


def main():
    if (
        len(sys.argv) != 2
        or set(os.environ) - {"PATH", "LC_ALL", "LC_CTYPE"}
        or not sys.flags.isolated
        or not sys.flags.no_site
    ):
        return 2
    os.umask(0o077)
    try:
        observe(sys.argv[1], ROOT / "out/study/evidence", 0, sys.stdout.buffer)
    except (OSError, ValueError):
        return 6
    return 0


if __name__ == "__main__":
    sys.exit(main())
