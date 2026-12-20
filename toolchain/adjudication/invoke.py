"""Complete standalone guest wrapper. No imports from the operator, SDK or run data."""

import hashlib
import json
import os
import socket
import subprocess
import sys
import time
from pathlib import Path

PROGRAM = "/operator/adjudicate"
ROLES = ("base", "extension", "reproduction", "replay")


def commands(plan):
    mode = plan["mode"]

    def args(role):
        row = plan["roles"][role]
        return ["/sealed/runs/" + role, row["reportSha256"], row["recordSha256"]]

    if mode == "audit":
        for role in ROLES:
            yield "inventory-" + role, [PROGRAM, "inventory", args(role)[0]]
            yield "inspect-" + role, [PROGRAM, "inspect", *args(role)]
        for old, new in (("base", "reproduction"), ("extension", "replay")):
            yield "compare-" + new, [PROGRAM, "compare", *args(old), *args(new)]
    elif mode in ("native", "public"):
        yield (
            "release",
            [
                PROGRAM,
                "release",
                mode,
                "/sealed",
                plan["docketSha256"],
                "/operator/checker/program",
                "/operator/checker/binding.json",
                "/result/state",
                "/result/out/" + plan["roles"]["base"]["runId"],
            ],
        )
    else:
        raise ValueError("unapproved mode")


def sha(p):
    with Path(p).open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def store(name, obj):
    data = (
        json.dumps(
            obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False
        ).encode()
        + b"\n"
    )
    with (Path("/result/log") / name).open("xb") as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())


def environment():
    flags = {
        k: os.statvfs(k).f_flag
        for k in ("/", "/operator", "/proc", "/sealed", "/result")
    }
    status = dict(
        line.split(":", 1)
        for line in Path("/proc/self/status").read_text().splitlines()
    )
    if not (
        os.getuid() == os.geteuid() != 0
        and os.getgid() == os.getegid() != 0
        and os.uname().machine == "x86_64"
        and socket.if_nameindex() == [(1, "lo")]
        and int(status["NoNewPrivs"]) == 1
        and int(status["TracerPid"]) == int(status["CapEff"], 16) == 0
        and all(bool(v & os.ST_RDONLY) == (k != "/result") for k, v in flags.items())
        and all(
            flags[k] & os.ST_NOEXEC
            and flags[k] & os.ST_NODEV
            and flags[k] & os.ST_NOSUID
            for k in ("/sealed", "/result")
        )
        and not flags["/operator"] & os.ST_NOEXEC
        and not Path("/bin/sh").exists()
    ):
        raise RuntimeError("guest isolation failed")
    return {
        "uid": os.getuid(),
        "gid": os.getgid(),
        "kernel": os.uname().release,
        "flags": flags,
        "interfaces": socket.if_nameindex(),
        "tracer": 0,
        "capabilities": 0,
        "noNewPrivileges": True,
    }


def main(pin):
    os.umask(0o077)
    request = Path("/operator/request.json")
    if sha(request) != pin:
        raise RuntimeError("wrong launch")
    plan = json.loads(request.read_bytes())
    launch = {
        k: sha(k)
        for k in (
            PROGRAM,
            "/operator/checker/program",
            "/operator/checker/binding.json",
            "/invoke.py",
            "/usr/bin/python3.12",
        )
    }
    if launch != plan["programs"]:
        raise RuntimeError("changed operator or host runtime")
    facts = environment()
    store(
        "guest.json", {"requestSha256": pin, "programs": launch, "environment": facts}
    )
    failures = 0
    for name, argv in commands(plan):
        prefix = Path("/result/log") / name
        start = time.monotonic_ns()
        with (
            prefix.with_suffix(".stdout").open("xb") as out,
            prefix.with_suffix(".stderr").open("xb") as err,
        ):
            proc = subprocess.run(
                argv,
                check=False,
                env={},
                stdin=subprocess.DEVNULL,
                stdout=out,
                stderr=err,
                cwd="/result",
                close_fds=True,
                timeout=4200,
            )
        record = {
            "argv": argv,
            "startNs": start,
            "endNs": time.monotonic_ns(),
            "exit": proc.returncode,
            "stdoutSha256": sha(prefix.with_suffix(".stdout")),
            "stderrSha256": sha(prefix.with_suffix(".stderr")),
        }
        store(name + ".json", record)
        failures += int(proc.returncode != 0)
    if environment() != facts:
        raise RuntimeError("changed guest isolation")
    return 3 if failures else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
