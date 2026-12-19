"""Observable parts of PRD A04. Neither /proc snapshots nor tests certify a kernel."""

import os
import signal
import stat
from pathlib import Path


def inherited_mask() -> list[int]:
    # Popen inherits the caller's signal mask across execve. restore_signals
    # resets dispositions, not this mask. Query the actual launching thread.
    blocked = sorted(map(int, signal.pthread_sigmask(signal.SIG_BLOCK, [])))
    if signal.SIGPIPE in blocked:
        raise OSError("A04 requires SIGPIPE unblocked at launch")
    return blocked


def observed(pid: int) -> dict:
    proc = Path("/proc") / str(pid)
    keys = (
        "TracerPid", "Threads", "Seccomp", "NoNewPrivs",
        "SigPnd", "ShdPnd", "SigBlk", "SigIgn", "SigCgt",
    )
    fields = dict(line.split(":", 1) for line in (proc / "status").read_text().splitlines())
    status = {name: fields[name].strip() for name in keys}
    fds = []
    for fd in ("0", "1", "2"):
        entry = proc / "fd" / fd
        info = entry.stat()
        fds.append({
            "fd": int(fd),
            "mode": stat.filemode(info.st_mode),
            "target": os.readlink(entry),
        })
    return {
        "kernel": os.uname().release,
        "process": status,
        "scheduler": os.sched_getscheduler(pid),
        "limits": (proc / "limits").read_text().splitlines(),
        "fds": fds,
    }


def check(snapshot: dict) -> None:
    status = snapshot["process"]
    if int(status["TracerPid"]) != 0:
        raise OSError("A04 does not cover traced processes")
    if int(status["Threads"]) != 1:
        raise OSError("expected a single server thread")
    if snapshot["scheduler"] in (os.SCHED_RR, os.SCHED_FIFO, 6):  # Linux SCHED_DEADLINE
        raise OSError("real-time scheduling requires separate fairness review")
    pipe = 1 << (signal.SIGPIPE - 1)
    if int(status["SigBlk"], 16) & pipe or not int(status["SigIgn"], 16) & pipe:
        raise OSError("expected the pinned Rattle runtime to ignore unblocked SIGPIPE")
    stdin, stdout, stderr = snapshot["fds"]
    if stdin["target"] != "/dev/null" or any(
        fd["mode"][0] not in ("-", "p") for fd in (stdout, stderr)
    ):
        raise OSError("unexpected standard file descriptors in isolated test")
