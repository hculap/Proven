"""Opt in at the final handoff of the existing isolated, hosted guest only."""

import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).absolute().parent
sys.path.insert(0, str(HERE))
from guard import PYTHON, TASK, command, exclusive, mount_id, mount_row
from inventory import decode, digest, direct, encode, require

ROOT = Path("/mnt")
SDK = ROOT / "sdk"
OPERATOR = ROOT / "operator"
PROFILE = OPERATOR / "appliance"
ENV = {"PATH": "/usr/bin:/usr/sbin:/bin:/sbin"}
MIB = 1 << 20
GIB = 1 << 30


def memory():
    """Constrain system availability by each enclosing cgroup v2 limit."""
    data = {}
    for line in Path("/proc/meminfo").read_text().splitlines():
        key, value = line.split(":", 1)
        if key in ("MemAvailable", "SwapFree"):
            amount, unit = value.split()
            require(unit == "kB", "unknown memory units")
            data[key] = int(amount) * 1024
    cgroup = Path("/sys/fs/cgroup")
    (line,) = (TASK / "cgroup").read_text().splitlines()
    require(line.startswith("0::/") and (cgroup / "cgroup.controllers").is_file(), "need cgroup v2")
    return constrained(cgroup, line[4:], data)


def constrained(cgroup, relative, data):
    node = direct(cgroup / relative)
    while True:
        require(node.is_relative_to(cgroup), "invalid cgroup")
        for key, prefix in (("MemAvailable", "memory"), ("SwapFree", "memory.swap")):
            maximum = node / (prefix + ".max")
            if maximum.exists():
                value = maximum.read_text().strip()
                if value != "max":
                    used = int((node / (prefix + ".current")).read_text())
                    data[key] = min(data[key], max(0, int(value) - used))
        if node == cgroup:
            return data["MemAvailable"], data["SwapFree"]
        node = node.parent


def budget(inventory, available, swap, work, result, shared_disk):
    """Bound tmpfs pages and inodes. Never allocate additional swap or disk."""
    size = inventory["pageBytes"] + 64 * MIB
    inodes = inventory["members"] + 4096
    # One extra page per inode for kernel metadata, and working room for the
    # observer, resident CLI, Bazel and compiler. These are admission reserves.
    reserve = 4 * GIB + inodes * os.sysconf("SC_PAGE_SIZE")
    return {
        "sizeBytes": size,
        "inodes": inodes,
        "reserveBytes": reserve,
        "availableBytes": available,
        "swapFreeBytes": swap,
        "workFreeBytes": work,
        "resultFreeBytes": result,
        "sharedDisk": shared_disk,
        "fits": (
            available >= reserve
            and available + swap >= size + reserve
            and work >= 3 * GIB + (512 * MIB if shared_disk else 0)
            and result >= 512 * MIB
        ),
    }


def isolated(uid, gid):
    require(
        os.getpid() == 1
        and os.getppid() == 0
        and os.getresuid() == os.getresgid() == (0, 0, 0)
        and os.uname().machine == "x86_64"
        and 0 < int(uid) < 2**32 - 1
        and 0 < int(gid) < 2**32 - 1
        and uid == str(int(uid))
        and gid == str(int(gid))
        and "NoNewPrivs:\t1" in (TASK / "status").read_text().splitlines()
        and [
            row.split(":")[0].strip() for row in Path("/proc/net/dev").read_text().splitlines()[2:]
        ]
        == ["lo"],
        "only in the private hosted PID, mount and loopback namespaces",
    )
    mount_row((TASK / "mountinfo").read_text(), ROOT, mount_id(ROOT), sealed=False)
    for path in (ROOT, OPERATOR, OPERATOR / "tools"):
        meta = direct(path).stat()
        require(meta.st_uid == 0 and not meta.st_mode & 0o022, "writable guest ancestor")
    require(
        not os.path.lexists(SDK)
        and not os.path.lexists(PROFILE)
        and os.statvfs(direct(OPERATOR / "controls")).f_flag & os.ST_RDONLY
        and os.statvfs(direct(ROOT / "proc")).f_flag & os.ST_RDONLY
        and os.path.samefile(ROOT / "proc/thread-self/ns/mnt", TASK / "ns/mnt"),
        "unexpected guest layout",
    )


def drop(uid, gid):
    return [
        "--no-new-privs",
        "--inh-caps=-all",
        "--ambient-caps=-all",
        "--bounding-set=-all",
        "--reuid=" + uid,
        "--regid=" + gid,
        "--groups=" + gid,
    ]


def mount(*flags):
    subprocess.run(
        ["/usr/bin/mount", "-n", *flags, SDK],
        check=True,
        env=ENV,
        stdin=subprocess.DEVNULL,
    )


def prepare(uid, gid, limit):
    SDK.mkdir()
    flags = (
        f"size={limit['sizeBytes']},nr_inodes={limit['inodes']},"
        f"uid={uid},gid={gid},mode=0755,nosuid,nodev"
    )
    mount("-t", "tmpfs", "-o", flags, "tmpfs")
    mount_row((TASK / "mountinfo").read_text(), SDK, mount_id(SDK), sealed=False)


def seal():
    # The only writer has exited. Change the superblock itself and forbid
    # additional bind aliases before any SDK or application code is launched.
    mount("-t", "tmpfs", "-o", "remount,ro,nosuid,nodev", "tmpfs")
    mount("--make-unbindable")
    mount_row((TASK / "mountinfo").read_text(), SDK, mount_id(SDK), sealed=True)


def enter(uid, gid, source, suite, pin, *tail):
    started = time.monotonic_ns()
    isolated(uid, gid)
    native = tail == ("loopback-probe", "sealed-sdk-v1", "rust-peer-v1")
    leased = native or tail == ("loopback-probe", "sealed-sdk-v1")
    dual = leased or tail == ("loopback-probe",)
    if dual:
        require(suite in ("endpoint", "domain"), "wrong loopback probe suite")
        tail = ()
    command(suite, pin, *tail)
    exclusive()
    os.closerange(3, 1 + max(map(int, os.listdir(TASK / "fd"))))

    def stage(action):
        argv = [
            "/usr/bin/setpriv",
            *drop(uid, gid),
            "/usr/bin/python3",
            "-IBS",
            HERE / "guard.py",
            action,
            uid,
            gid,
            source,
            pin,
        ]
        return decode(subprocess.check_output(argv, env=ENV, stdin=subprocess.DEVNULL))

    inventory = stage("size")
    work = direct(ROOT / "work")
    result = direct(ROOT / "result")
    limit = budget(
        inventory,
        *memory(),
        shutil.disk_usage(work).free,
        shutil.disk_usage(result).free,
        work.stat().st_dev == result.stat().st_dev,
    )
    setup = {"startedNs": started, "inventory": inventory, "budget": limit}
    print(encode(setup).decode(), file=sys.stderr, flush=True)
    require(limit["fits"], "insufficient guest capacity for the entire SDK")
    prepare(uid, gid, limit)
    setup["copyStartedNs"] = time.monotonic_ns()
    require(stage("copy") == inventory, "different installation during staging")
    exclusive()
    seal()
    setup["sealedNs"] = time.monotonic_ns()
    PROFILE.mkdir(mode=0o755)
    setup["applianceFiles"] = {"enter.py": digest((HERE / "enter.py").read_bytes())}
    helpers = (HERE / "guard.py", HERE / "inventory.py", Path("/usr/bin/setpriv"))
    if dual:
        helpers += (HERE / "handoff.py",)
    if leased:
        helpers += (HERE / "lease.py",)
    for path in helpers:
        dest = PROFILE / path.name
        shutil.copyfile(path, dest)
        dest.chmod(0o555 if path.name == "setpriv" else 0o444)
        pin_copy = digest(dest.read_bytes())
        require(pin_copy == digest(path.read_bytes()), "different operator copy")
        setup["applianceFiles"][path.name] = pin_copy
    with (PROFILE / "setup.json").open("xb") as stream:
        stream.write(encode(setup))
        os.fchmod(stream.fileno(), 0o444)
    if dual:
        import handoff

        handoff.launch(uid, gid, suite, pin, drop, leased=leased, native=native)
        raise RuntimeError("unexpected loopback handoff return")
    # Drop the capability bounding set after chroot, which needs SYS_CHROOT.
    # No extra launcher, resident or descriptor survives into the observer.
    argv = [
        "/usr/sbin/chroot",
        ROOT,
        "/operator/appliance/setpriv",
        *drop(uid, gid),
        PYTHON,
        "-IBS",
        "/operator/appliance/guard.py",
        "guest",
        uid,
        gid,
        suite,
        pin,
        *tail,
    ]
    os.execve(argv[0], argv, ENV)


if __name__ == "__main__":
    os.umask(0o022)
    enter(*sys.argv[1:])
