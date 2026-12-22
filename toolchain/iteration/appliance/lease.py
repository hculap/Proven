"""One fixed enrollment inside the authenticated unsigned hosted operator.

The launcher calls enroll only after the dropped observer completes the complete
guard and sends G. No caller path, argument list, environment or receipt is used.
The parent reaps the actual dropped child before installing the measurement.
"""

import os
import stat
import subprocess
from pathlib import Path

import handoff as h
from guard import custody, mount_id
from inventory import decode, direct, encode, pinned, require

ROOT = Path("/mnt")
SDK = ROOT / "sdk"
DIRECTORY = ROOT / "operator/lease"
RECORD = DIRECTORY / "measurement.json"
PROFILE = "proven.sealed-sdk.v1"
COLD = ["/sdk/bin/proven", "--operator-measure-sealed-sdk"]


def selected(plan, leased):
    require(
        type(leased) is bool
        and ("sealedSdk" in plan) is leased
        and plan["format"] == "proven.iteration.v1"
        and plan["signed"] is False
        and plan["releaseCredit"] is False,
        "different requested engineering profile",
    )
    if leased:
        item = plan["sealedSdk"]
        require(
            type(item) is dict
            and set(item) == {"format", "releaseCredit"}
            and item["format"] == PROFILE
            and item["releaseCredit"] is False
            and plan["loopbackProbe"]["format"] == h.PROBE
            and plan["loopbackProbe"]["releaseCredit"] is False,
            "wrong sealed engineering policy",
        )


def prepare_proc():
    # The only removable object is the launcher-created RO guest bind,
    # before the new PID namespace has its own procfs.
    target = ROOT / "proc"
    require(
        os.getpid() == 1
        and os.getppid() == 0
        and os.getresuid() == os.getresgid() == (0, 0, 0)
        and direct(target) == target
        and os.path.samefile(target, "/proc")
        and os.statvfs(target).f_flag & os.ST_RDONLY
        and mount_id(target) != mount_id(Path("/proc")),
        "not the original guest proc bind",
    )
    subprocess.run(
        ["/usr/bin/umount", "-n", "/mnt/proc"],
        env=h.ENV,
        check=True,
        stdin=subprocess.DEVNULL,
        close_fds=True,
    )


def as_guest(row, path):
    fields = row.split(" ")
    require(fields[4] == str(path), "unexpected outer mount")
    fields[4] = "/" + path.relative_to(ROOT).as_posix()
    return " ".join(fields)


def sealed_row(table, number):
    rows = [line.split(" ") for line in table.splitlines()]
    (item,) = [row for row in rows if row[0] == str(number)]
    require(
        number > 0
        and len(item) == 11
        and item[3:5] == ["/", str(DIRECTORY)]
        and item[6:10] == ["unbindable", "-", "tmpfs", "tmpfs"]
        and {"ro", "nosuid", "nodev", "noexec"} <= set(item[5].split(","))
        and all(
            opts.split(",")[0] == "ro" and "rw" not in opts.split(",")
            for opts in (item[5], item[-1])
        )
        and sum(row[2] == item[2] for row in rows) == 1
        and all(row is item or not Path(row[4]).is_relative_to(DIRECTORY) for row in rows),
        "invalid measurement mount",
    )
    return as_guest(" ".join(item), DIRECTORY)


def check_launch_file(path, uid, gid, mode, pin, mount):
    meta = path.lstat()
    require(
        stat.S_ISREG(meta.st_mode)
        and meta.st_nlink == 1
        and path.resolve(strict=True) == path
        and (meta.st_uid, meta.st_gid, stat.S_IMODE(meta.st_mode)) == (uid, gid, mode)
        and mount_id(path) == mount
        and h.sha(path) == pin,
        "untrusted sealed CLI or manifest",
    )


def live(uid, gid, suite, pin, init):
    require(
        h.HERE == Path(__file__).absolute().parent
        and os.getpid() == 1
        and os.getppid() == 0
        and os.getresuid() == os.getresgid() == (0, 0, 0)
        and os.uname().machine == "x86_64"
        and "NoNewPrivs:\t1" in Path("/proc/thread-self/status").read_text().splitlines()
        and "TracerPid:\t0" in Path("/proc/thread-self/status").read_text().splitlines()
        and suite in ("endpoint", "domain")
        and uid > 0
        and gid > 0
        and init > 1
        and h.roster() == [1, init],
        "wrong outer enrollment context",
    )
    for name in ("uid_map", "gid_map"):
        require(
            Path("/proc/thread-self", name).read_text().split() == ["0", "0", "4294967295"],
            "nested user namespace",
        )
    controls = direct(ROOT / "operator/controls")
    plan = pinned(controls / "plan.json", pin)
    selected(plan, True)
    reviewed = h.profile(ROOT, pin)
    actor = h.task(init, uid, gid)
    task = Path("/proc", str(init))
    supervisor_ns = Path("/proc/thread-self/ns")
    require(
        actor["ids"] == [init, 1]
        and actor["parent"] == 1
        and actor["network"] == os.readlink(supervisor_ns / "net")
        and actor["mount"] == os.readlink(supervisor_ns / "mnt")
        and actor["pidNamespace"] != os.readlink(supervisor_ns / "pid")
        and os.path.samefile(task / "ns/user", supervisor_ns / "user")
        and os.path.samefile(task / "exe", ROOT / h.PY[1:])
        and (task / "cmdline").read_bytes()
        == f"{h.PY}\x00-IBS\x00/operator/tools/run.py\x00{suite}\x00{pin}\x00".encode()
        and h.controlled(ROOT / "operator/appliance/lease.py") == h.sha(h.HERE / "lease.py")
        and h.controlled(ROOT / "operator/appliance/setpriv") == h.sha(Path("/usr/bin/setpriv")),
        "observer or helper changed",
    )
    setup = decode((ROOT / "operator/appliance/setup.json").read_bytes())
    inventory = setup["inventory"]
    mount = custody(SDK)
    number = mount_id(SDK)
    for path, mode, key in (
        ("bin/proven", 0o555, "cliSha256"),
        ("sdk.lock.json", 0o444, "sdkLockSha256"),
    ):
        require(inventory[key] == plan[key], "inconsistent SDK claim")
        check_launch_file(SDK / path, uid, gid, mode, plan[key], number)
    return {
        "format": PROFILE,
        "releaseCredit": False,
        "suite": suite,
        "planSha256": pin,
        "sdkLockSha256": plan["sdkLockSha256"],
        "cliSha256": plan["cliSha256"],
        "entries": inventory["members"] - 2,
        "uid": uid,
        "gid": gid,
        "sdkMount": as_guest(mount["mount"], SDK),
        "sdkDevice": SDK.stat().st_dev,
        "sdkInode": SDK.stat().st_ino,
        "mountNamespace": actor["mount"],
        "pidNamespace": actor["pidNamespace"],
        "network": actor["network"],
        "userNamespace": os.readlink(supervisor_ns / "user"),
        "observerStart": actor["start"],
        "pythonSha256": reviewed["pythonSha256"],
    }


def evidence(result, expected):
    require(
        type(result.returncode) is int
        and result.returncode == 0
        and result.stderr == b""
        and len(result.stdout) <= 4096
        and result.stdout == encode(expected) + b"\n",
        "cold SDK verification failed or returned unrelated evidence",
    )
    return result.stdout


def snapshot():
    info = DIRECTORY.lstat()
    marker = RECORD.lstat()
    require(
        direct(DIRECTORY) == DIRECTORY
        and set(DIRECTORY.iterdir()) == {RECORD}
        and info.st_uid == info.st_gid == marker.st_uid == marker.st_gid == 0
        and stat.S_IMODE(info.st_mode) == 0o555
        and stat.S_ISREG(marker.st_mode)
        and marker.st_nlink == 1
        and stat.S_IMODE(marker.st_mode) == 0o444
        and 0 < marker.st_size <= 4096
        and os.statvfs(DIRECTORY).f_flag & os.ST_RDONLY
        and mount_id(DIRECTORY) == mount_id(RECORD),
        "unprotected measurement",
    )
    row = sealed_row(Path("/proc/thread-self/mountinfo").read_text(), mount_id(DIRECTORY))
    return row, h.controlled(RECORD)


def enroll(uid, gid, suite, pin, init, *, restored=False):
    from enter import drop
    from inventory import digest

    args = (uid, gid, suite, pin, init)
    expected = live(*args)
    require(not os.path.lexists(DIRECTORY), "reused enrollment")
    # All arguments and descriptors are fixed. The kernel enters the chroot
    # and setpriv drops authority before the independently checked CLI runs.
    command = [
        "/usr/sbin/chroot",
        str(ROOT),
        "/operator/appliance/setpriv",
        *drop(str(uid), str(gid)),
        *COLD,
    ]
    start = h.timestamp()
    result = subprocess.run(
        command,
        env=h.ENV,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        timeout=600 if restored else 90,
        close_fds=True,
        check=True,
    )
    stop = h.timestamp()
    raw = evidence(result, expected)
    require(
        expected == live(*args) and start < stop, "SDK or observer changed during cold measurement"
    )
    DIRECTORY.mkdir(mode=0o755)
    for flags in (
        ["-t", "tmpfs", "-o", "size=16k,nr_inodes=8,mode=0755,nosuid,nodev,noexec", "tmpfs"],
        ["-t", "tmpfs", "-o", "remount,ro,nosuid,nodev,noexec", "tmpfs"],
        ["--make-unbindable"],
    ):
        subprocess.run(
            ["/usr/bin/mount", "-n", *flags, str(DIRECTORY)],
            env=h.ENV,
            stdin=subprocess.DEVNULL,
            close_fds=True,
            check=True,
        )
        if flags[0] == "-t" and flags[3].startswith("size="):
            with RECORD.open("xb") as out:
                out.write(raw)
                os.fchmod(out.fileno(), 0o444)
            DIRECTORY.chmod(0o555)
    row, identity = snapshot()
    require(identity == digest(raw) and expected == live(*args), "post-seal change")
    h.write(
        {
            "format": PROFILE,
            "stage": "leased",
            "releaseCredit": False,
            "planSha256": pin,
            "measurement": expected,
            "sealedMount": row,
            "atNs": h.timestamp(),
            "cold": {
                "argv": COLD,
                "environment": h.ENV,
                "startNs": start,
                "stopNs": stop,
                "exit": 0,
                "stdoutSha256": identity,
                "stderrSha256": digest(result.stderr),
            },
        }
    )
