"""Unprivileged SDK writer and independent post-chroot guard for the operator."""

import os
import re
import sys
import time
from pathlib import Path

HERE = Path(__file__).absolute().parent
sys.path.insert(0, str(HERE))
from inventory import CLI, checksum, decode, encode, inventory, require

SUITES = ("endpoint", "domain", "prove", "build", "background")
TASK = Path("/proc/thread-self")
PLAN = Path("operator/controls/plan.json")
PYTHON = "/operator/python/bin/python3.12"
ZERO = "0000000000000000"
CAPS = ("CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb")


def command(suite, pin, *tail):
    checksum(pin)
    if suite == "admission":
        mode, manifest, lock = tail
        require(mode in ("engineering", "installed"), "unknown admission mode")
        return [
            "/operator/tools/admission_guest.py",
            mode,
            pin,
            checksum(manifest),
            checksum(lock),
        ]
    require(suite in SUITES and not tail, "unknown iteration suite")
    return ["/operator/tools/run.py", suite, pin]


def process(status, uid, gid):
    lines = status.splitlines()
    fields = dict(line.split(":", 1) for line in lines)
    values = {k: fields[k].strip() for k in (*CAPS, "NoNewPrivs", "TracerPid")}
    require(
        len(fields) == len(lines)
        and uid > 0
        and gid > 0
        and fields["Uid"].split() == [str(uid)] * 4
        and fields["Gid"].split() == [str(gid)] * 4
        and values["NoNewPrivs"] == "1"
        and values["TracerPid"] == "0"
        and all(values[k] == ZERO for k in CAPS),
        "unexpected guest privileges or tracing",
    )
    return {**values, "uid": uid, "gid": gid}


def identity(uid, gid):
    require(os.getgroups() == [gid], "unexpected supplementary groups")
    return process((TASK / "status").read_text(), uid, gid)


def exclusive():
    require(
        os.getpid() == 1 and [p for p in os.listdir("/proc") if p.isdecimal()] == ["1"],
        "unexpected process in operator namespace",
    )


def mount_id(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        info = (TASK / "fdinfo" / str(fd)).read_text()
        (value,) = re.findall(r"^mnt_id:\s+(\d+)$", info, re.MULTILINE)
        return int(value)
    finally:
        os.close(fd)


def mount_row(table, root, number, *, sealed):
    """Compare the held mount to all visible rows, including aliases."""
    rows = [line.split(" ") for line in table.splitlines()]
    (row,) = [fields for fields in rows if fields[0] == str(number)]
    flags = row[5].split(",")
    fs = row.index("-")
    propagation = ["unbindable"] if sealed else []
    access = "ro" if sealed else "rw"
    require(
        number > 0
        and row[3:5] == ["/", str(root)]
        and row[6:fs] == propagation
        and row[fs + 1 : fs + 3] == ["tmpfs", "tmpfs"]
        and len(row) == fs + 4
        and {"nodev", "nosuid"} <= set(flags)
        and "noexec" not in flags
        and all(
            opts[0] == access and set(opts) & {"ro", "rw"} == {access}
            for opts in (flags, row[-1].split(","))
        )
        and sum(other[2] == row[2] for other in rows) == 1
        # A hosted runner may have a separate disk below the fresh /mnt
        # tmpfs. For /sdk itself there must be no stacks or child mounts.
        and (
            root == Path("/mnt")
            and not sealed
            or all(other is row or not Path(other[4]).is_relative_to(root) for other in rows)
        ),
        "not a private dedicated SDK mount",
    )
    return " ".join(row)


def custody(root):
    number = mount_id(root)
    require(
        number == mount_id(root / CLI) and os.statvfs(root).f_flag & os.ST_RDONLY,
        "mutable SDK or separate executable",
    )
    return {
        "namespace": os.readlink(TASK / "ns/mnt"),
        "mount": mount_row((TASK / "mountinfo").read_text(), root, number, sealed=True),
    }


def guest(status, suite, pin, *tail):
    call = command(suite, pin, *tail)
    root = Path("/sdk")
    exclusive()
    require(
        HERE == Path("/operator/appliance")
        and os.readlink(TASK / "exe") == PYTHON
        and os.statvfs("/operator/controls").f_flag & os.ST_RDONLY,
        "unexpected observer launch",
    )
    record = decode((HERE / "setup.json").read_bytes())
    before = custody(root)
    sealed = inventory(root, Path("/") / PLAN, pin)
    exclusive()
    require(
        sealed == record["inventory"]
        and before == custody(root)
        and status == identity(status["uid"], status["gid"])
        and (suite != "admission" or sealed["sdkLockSha256"] == tail[-1]),
        "different mounted SDK",
    )
    record.update(
        format="proven.iteration.appliance.v1",
        releaseCredit=False,
        suite=suite,
        planSha256=pin,
        observer=call,
        process=status,
        **before,
        finishedNs=time.monotonic_ns(),
    )
    # Keep /result, /work and the authenticated /operator/tools roster untouched.
    sys.stdout.buffer.write(encode(record) + b"\n")
    sys.stdout.buffer.flush()
    os.execv(PYTHON, [PYTHON, "-IBS", *call])


def main(action, uid, gid, *args):
    status = identity(int(uid), int(gid))
    if action == "guest":
        return guest(status, *args)
    source, pin = args
    require(
        os.getppid() == 1
        and action in ("size", "copy")
        and not Path(source).is_relative_to("/mnt")
        and os.statvfs("/mnt/operator/controls").f_flag & os.ST_RDONLY,
        "unexpected staging operation",
    )
    options = {"measure_only": True} if action == "size" else {"copy_to": Path("/mnt/sdk")}
    summary = inventory(Path(source), Path("/mnt") / PLAN, pin, **options)
    sys.stdout.buffer.write(encode(summary) + b"\n")


if __name__ == "__main__":
    os.umask(0o077)
    main(*sys.argv[1:])
