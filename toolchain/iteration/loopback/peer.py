"""Fixed command schedule for one offline engineering workspace.

No client-controlled path, option, argument list or environment crosses the
channel. Each frame carries one opcode and an invocation UUID. The observer
independently checks the resulting commands and all BEP identities.
"""

import os
import socket
import sys
import uuid
from pathlib import Path

sys.path.insert(0, str(Path(__file__).absolute().parent))
import probe as p
from probes import require

SCHEDULE = ("cold-graph", "cold", "changed-graph", "changed", "shutdown")
CHAIN = (
    "baseline-graph",
    "upstream",
    "baseline",
    "edited-graph",
    "edited",
    "broken-graph",
    "broken",
    "repair-graph",
    "repair",
    "shutdown",
)
START = ["/sdk/bin/bazel", "--nosystem_rc", "--nohome_rc"]
PILOT = ("cold-graph", "cold", "changed-graph", "changed", "broken-graph",
         "broken", "repair-graph", "repair", "control-graph", "control", "shutdown")


def take(channel, count):
    data = bytearray()
    while len(data) < count:
        block = channel.recv(count - len(data))
        require(block, "incomplete frame")
        data.extend(block)
    return bytes(data)


def command(index, invocation, schedule=SCHEDULE):
    require(schedule in (SCHEDULE, CHAIN, PILOT), "unknown workload")
    require(type(index) is int and 0 <= index < len(schedule), "wrong command")
    phase = schedule[index]
    if phase == "shutdown":
        require(invocation.int == 0, "unexpected shutdown payload")
        return [*START, "shutdown"]
    require(
        invocation.version == 4 and invocation.variant == uuid.RFC_4122,
        "wrong invocation",
    )
    base = p.RESULT / phase
    graph = phase.endswith("-graph")
    if schedule == PILOT:
        # Fixed fresh dependency universe. No paths or flags from the caller.
        return [
            *START, "aquery" if graph else "build", "--define", "checked=off",
            "--lockfile_mode=error", "--jobs=4", "--disk_cache=",
            "--spawn_strategy=sandboxed",
            "--@rattle//bazel:rattle=//trusted:driver",
            "--invocation_id=" + str(invocation),
            f"--build_event_json_file={base}/events.jsonl",
            *(
                ["--include_commandline", "--include_param_files", "--output=jsonproto",
                 f"--output_file={base}/program.json", "deps(//app:hello)"]
                if graph else
                ["--noexecution_log_sort", f"--execution_log_json_file={base}/spawns.json",
                 "//app:hello"]
            ),
        ]
    argv = [
        *START,
        "aquery" if graph else "build",
        "--define",
        "checked=off",
        "--lockfile_mode=error",
        "--jobs=4",
        "--spawn_strategy=sandboxed",
        "--invocation_id=" + str(invocation),
        f"--build_event_json_file={base}/events.jsonl",
        "--disk_cache=/work/cache",
    ]
    if graph:
        return [
            *argv,
            "--include_commandline",
            "--include_param_files",
            "--output=jsonproto",
            f"--output_file={base}/program.json",
            "deps(//app:hello)",
        ]
    targets = (
        ["@rattle//library/std", "@rattle//bazel:checked_linux_logic"]
        if phase == "upstream"
        else ["//app:hello"]
    )
    return [
        *argv,
        f"--execution_log_json_file={base}/spawns.json",
        "--noexecution_log_sort",
        *targets,
    ]


def serve(channel, execute, schedule=SCHEDULE):
    require(schedule in (SCHEDULE, CHAIN, PILOT), "unknown workload")
    channel.sendall(b"R")
    seen = set()
    for i, phase in enumerate(schedule):
        frame = take(channel, 17)
        key = uuid.UUID(bytes=frame[1:])
        require(
            frame[0] == i and key not in seen, "wrong sequence or duplicate invocation"
        )
        seen.add(key)
        argv = command(i, key, schedule)
        expected = 1 if phase == "broken" else 0
        code = execute(
            phase,
            argv,
            p.MODULE,
            timeout=2400 if schedule == PILOT and phase == "cold"
            else 960 if phase in ("cold", "upstream", "baseline") else 360,
            strict=not expected,
        )
        require(
            type(code) is int and code == expected, "Bazel did not complete as expected"
        )
        channel.sendall(frame)
    require(channel.recv(1) == b"", "unexpected trailing data")


if __name__ == "__main__":
    os.umask(0o077)
    require(
        sys.argv == ["/operator/tools/peer.py"]
        and os.getpid() > 1
        and os.getppid() == 0
        and os.getuid()
        and os.getgid()
        and [d for _, d in socket.if_nameindex()] == ["lo"],
        "wrong peer or namespace",
    )
    with socket.socket(fileno=0) as connection:
        connection.set_inheritable(False)
        connection.settimeout(1800)
        require(
            connection.family == socket.AF_UNIX
            and connection.type == socket.SOCK_STREAM,
            "wrong channel",
        )
        marker = (p.INPUT / "experiment.txt").read_bytes()
        schedules = {b"loopback-01\n": SCHEDULE, b"loopback-02\n": CHAIN,
                     b"action-01\n": PILOT, b"ticket-02\n": PILOT}
        require(marker in schedules, "unknown experiment")
        serve(connection, p.run, schedules[marker])
