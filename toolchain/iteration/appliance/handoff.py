"""One-shot bootstrap for an explicit, unsigned hosted loopback experiment.

Add beside the reviewed appliance enter.py. Never call this file as root.
Only enter.py can call launch(), after staging, sealing and closing inherited FDs.
"""

import hashlib
import os
import re
import select
import socket
import stat
import struct
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).absolute().parent
ROOT = Path("/mnt")
TOOLS = Path("/operator/tools")
PROFILE = Path("/operator/appliance")
PY = "/operator/python/bin/python3.12"
ENV = {"PATH": "/usr/bin:/usr/sbin:/bin:/sbin"}
PROBE = "proven.loopback-probe.v1"
PEER = str(TOOLS / "peer.py")
NATIVE = ("/sdk/bin/proven", "--operator-bazel-peer")
WAIT = 120
CREDENTIAL = struct.Struct("=iII")


def require(ok, message):
    if not ok:
        raise ValueError(message)


def sha(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def roster():
    return sorted(int(p) for p in os.listdir("/proc") if p.isdecimal())


def controlled(path):
    info = path.lstat()
    require(
        stat.S_ISREG(info.st_mode)
        and info.st_nlink == 1
        and info.st_uid == 0
        and not info.st_mode & 0o022,
        "unprotected operator file",
    )
    return sha(path)


def native_profile(plan):
    if "rustPeer" not in plan:
        return None
    item = plan["rustPeer"]
    require(
        type(item) is dict
        and set(item) == {"format", "releaseCredit", "project"}
        and item["format"] == "proven.rust-peer.v1"
        and item["releaseCredit"] is False
        and type(item["project"]) is str
        and re.fullmatch(r"[a-zA-Z][a-zA-Z0-9_]{0,254}", item["project"])
        and item["project"] != "runtime"
        and plan["signed"] is False
        and plan["releaseCredit"] is False
        and plan["sealedSdk"] == {"format": "proven.sealed-sdk.v1", "releaseCredit": False}
        and plan["sealedSdk"]["releaseCredit"] is False,
        "different unsigned native peer profile",
    )
    return item


def profile_match(config, files, native=False):
    require(
        type(config) is dict
        and set(config) == {"format", "tools", "releaseCredit"}
        and config["format"] == PROBE
        and config["releaseCredit"] is False
        and {"run.py", "handoff_observer.py"} <= files.keys()
        and ("peer.py" in files) is (not native)
        and config["tools"] == files,
        "different unsigned probe or tool roster",
    )


def profile(root, pin):
    from inventory import direct, pinned

    controls = direct(root / "operator/controls")
    require(os.statvfs(controls).f_flag & os.ST_RDONLY, "writable controls")
    plan = pinned(controls / "plan.json", pin)
    require(plan["signed"] is False and plan["releaseCredit"] is False, "unsigned engineering plan required")
    folder = direct(root / "operator/tools")
    files = {f.name: controlled(f) for f in folder.iterdir()}
    native = native_profile(plan)
    profile_match(plan["loopbackProbe"], files, native is not None)
    return {
        "format": PROBE,
        "planSha256": pin,
        "releaseCredit": False,
        "tools": files,
        **({"rustPeer": native} if native is not None else {}),
        "pythonSha256": controlled(root / PY[1:]),
        "handoffSha256": controlled(root / "operator/appliance/handoff.py"),
    }


def credentials(message, attrs, flags, expected, uid, gid):
    require(
        message == expected
        and not flags
        and len(attrs) == 1
        and attrs[0][:2] == (socket.SOL_SOCKET, socket.SCM_CREDENTIALS)
        and len(attrs[0][2]) == CREDENTIAL.size,
        "unsigned or unexpected transition",
    )
    pid, actual_uid, actual_gid = CREDENTIAL.unpack(attrs[0][2])
    require(pid > 0 and (actual_uid, actual_gid) == (uid, gid), "wrong transition sender")
    return pid


def receive(sock, marker, uid, gid, limit=WAIT):
    require(select.select([sock], [], [], limit)[0], "transition timeout")
    body, records, flags, _ = sock.recvmsg(2, socket.CMSG_SPACE(CREDENTIAL.size))
    return credentials(body, records, flags, marker, uid, gid)


def pair():
    left, right = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
    for endpoint in (left, right):
        endpoint.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
    return left, right


def channel(fd):
    stream = socket.socket(fileno=fd)
    require(
        stream.family == socket.AF_UNIX
        and stream.type == socket.SOCK_STREAM
        and not stream.getsockname()
        and not stream.getpeername()
        and stream.getsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED) == 1,
        "invalid bootstrap channel",
    )
    return stream


def network(proc):
    return os.readlink(proc / "ns/net")


def timestamp():
    return time.monotonic_ns()


def write(record):
    from inventory import encode

    sys.stdout.buffer.write(encode(record) + b"\n")
    sys.stdout.buffer.flush()


def descriptors(keep):
    # No other thread runs in a launcher. /proc/self/fd includes listdir's
    # temporary descriptor, which has closed before the range is applied.
    os.closerange(keep, max(keep, 1 + max(map(int, os.listdir("/proc/self/fd")))))


def bootstrap(argv, stream, gate=None):
    os.dup2(stream.fileno(), 0, inheritable=True)
    if gate is not None:
        os.dup2(gate.fileno(), 3, inheritable=True)
        os.dup2(os.open("/dev/null", os.O_WRONLY), 1, inheritable=True)
    descriptors(3 if gate is None else 4)
    os.execve(argv[0], argv, ENV)


def launch(uid, gid, suite, pin, drop, *, leased=False, native=False):
    """Call only in the trusted, private hosted guest after the original seal."""
    from guard import command, custody, exclusive, mount_id, mount_row

    uid, gid = int(uid), int(gid)
    task = Path("/proc/thread-self")
    exclusive()
    require(
        suite in ("endpoint", "domain")
        and command(suite, pin) == [str(TOOLS / "run.py"), suite, pin]
        and os.getppid() == 0
        and os.getresuid() == os.getresgid() == (0, 0, 0)
        and 0 < uid < 2**32 - 1
        and 0 < gid < 2**32 - 1
        and os.uname().machine == "x86_64"
        and [name for _, name in socket.if_nameindex()] == ["lo"]
        and "NoNewPrivs:\t1" in (task / "status").read_text().splitlines()
        and "TracerPid:\t0" in (task / "status").read_text().splitlines()
        and os.statvfs(ROOT / "proc").f_flag & os.ST_RDONLY
        and os.path.samefile(ROOT / "proc/thread-self/ns/pid", task / "ns/pid"),
        "not in a sealed private hosted launcher",
    )
    mount_row((task / "mountinfo").read_text(), ROOT, mount_id(ROOT), sealed=False)
    custody(ROOT / "sdk")
    require(
        controlled(ROOT / "operator/appliance/handoff.py") == sha(HERE / "handoff.py"),
        "different bootstrap",
    )
    # Stage size/copy already validated the external plan while dropped.
    # Check its exact operator roster before executing run.py, then independently
    # repeat the check in all three unprivileged roles.
    reviewed = profile(ROOT, pin)
    require(reviewed["pythonSha256"] == sha(Path("/usr/bin/python3.12")), "different Python")
    from inventory import pinned
    plan = pinned(ROOT / "operator/controls/plan.json", pin)
    require(("sealedSdk" in plan) is leased, "different requested custody profile")
    require(
        ("rustPeer" in reviewed) is native and (not native or leased),
        "different requested peer profile",
    )
    if leased:
        import lease

        lease.selected(plan, True)
    args = [str(uid), str(gid), suite, pin]
    flags = drop(*args[:2])
    chroot = ["/usr/sbin/chroot", str(ROOT), str(PROFILE / "setpriv"), *flags, PY, "-IBS"]
    descriptors(3)
    observer, peer = pair()
    os.unshare(os.CLONE_NEWPID)
    init = os.fork()
    if not init:
        # Outer /proc remains attached to the original namespace. Bind no
        # ancestor procfs into the new chroot. Retain the same mount namespace.
        require(os.getpid() == 1, "unexpected inner init")
        if leased:
            # Remove only the original guest proc bind before mounting the
            # private PID view. The supervisor's /proc remains untouched.
            lease.prepare_proc()
        subprocess.run(
            [
                "/usr/bin/mount",
                "-n",
                "-t",
                "proc",
                "-o",
                "ro,nosuid,nodev,noexec",
                "proc",
                "/mnt/proc",
            ],
            env=ENV,
            check=True,
            stdin=subprocess.DEVNULL,
        )
        bootstrap([*chroot, str(PROFILE / "guard.py"), "guest", *args], observer)
    observer.close()
    # guard.guest has completed both unmodified sole-PID checks, then exec'd
    # run.py. Its first action is the dropped observer's readiness marker.
    require(
        receive(peer, b"G", uid, gid, 900) == init and roster() == [1, init],
        "observer failed exclusive startup",
    )
    if leased:
        # A separately restored SDK also contains all cold library bytes.
        # This is pre-enrollment only, before a peer or an editor exists.
        restored = native and (
            plan.get("workerCommission", {}).get("mode") == "restore" or "workerProgram" in plan
        )
        lease.enroll(uid, gid, suite, pin, init, restored=restored)
    parent, gate = pair()
    child = os.fork()
    if not child:
        os.unshare(os.CLONE_NEWNET)
        subprocess.run(
            ["/usr/sbin/ip", "link", "set", "lo", "up"],
            env=ENV,
            check=True,
            stdin=subprocess.DEVNULL,
        )
        os.setsid()
        bootstrap([*chroot, str(PROFILE / "handoff.py"), "peer", *args], peer, gate)
    peer.close()
    gate.close()
    # The parent relinquishes the workload channel and all privileges. The
    # activation gate is its only nonstandard descriptor, never a namespace FD.
    os.dup2(parent.fileno(), 3, inheritable=True)
    os.set_inheritable(3, True)
    descriptors(4)
    waiter = [
        "/usr/bin/setpriv",
        *flags,
        "/usr/bin/python3",
        "-IBS",
        "/mnt/operator/appliance/handoff.py",
        "sealed-waiter" if leased else "waiter",
        *args,
        str(init),
        str(child),
    ]
    os.execve(waiter[0], waiter, ENV)


def status(path, uid, gid):
    from guard import process

    raw = (path / "status").read_text()
    proof = process(raw, uid, gid)
    fields = dict(line.split(":", 1) for line in raw.splitlines())
    require(fields["Groups"].split() == [str(gid)], "unexpected process groups")
    return fields, proof


def task(pid, uid, gid, *, control=True):
    source = Path("/proc", str(pid))
    fields, proof = status(source, uid, gid)
    stat_fields = (source / "stat").read_text().rsplit(")", 1)[1].split()
    ids = list(map(int, fields["NSpid"].split()))
    require(ids[0] == pid and int(fields["PPid"]) == int(stat_fields[1]), "changed process")
    return {
        "ids": ids,
        "process": proof,
        "groups": [gid],
        "parent": int(fields["PPid"]),
        "start": int(stat_fields[19]),
        "pidNamespace": os.readlink(source / "ns/pid"),
        "mount": os.readlink(source / "ns/mnt"),
        "network": network(source),
        "stdin": os.readlink(source / "fd/0") if control else None,
    }


def topology(outer, observer, peer):
    require(
        outer["ids"] == [1]
        and outer["parent"] == 0
        and len(observer["ids"]) == len(peer["ids"]) == 2
        and observer["ids"][1] == 1
        and peer["ids"][1] > 1
        and len({1, observer["ids"][0], peer["ids"][0]}) == 3
        and observer["parent"] == peer["parent"] == 1
        and outer["pidNamespace"] != observer["pidNamespace"] == peer["pidNamespace"]
        and outer["mount"] == observer["mount"] == peer["mount"]
        and outer["network"] == observer["network"] != peer["network"]
        and observer["stdin"] != peer["stdin"]
        and all(re.fullmatch(r"socket:\[[1-9][0-9]*\]", d["stdin"]) for d in (observer, peer)),
        "different process or namespace topology",
    )


def orderly(first, second, init, child):
    require(first == (child, 0) and second == (init, 0), "unexpected exit or shutdown order")


def waiter(uid, gid, suite, pin, init, child, *, leased=False):
    from guard import identity

    require(
        HERE == ROOT / "operator/appliance" and os.getpid() == 1 and os.getppid() == 0,
        "wrong supervisory root",
    )
    me = identity(uid, gid)
    profile_data = profile(ROOT, pin)
    if leased:
        import lease

        seal = lease.snapshot()
    with channel(3) as gate:
        require(
            receive(gate, b"P", uid, gid) == child and roster() == sorted([1, init, child]),
            "peer not ready",
        )
        facts = [task(pid, uid, gid, control=pid != 1) for pid in (1, init, child)]
        topology(*facts)
        for pid in (init, child):
            require(os.path.samefile(f"/proc/{pid}/exe", ROOT / PY[1:]), "changed interpreter")
        write(
            {
                **profile_data,
                "stage": "armed",
                "suite": suite,
                "process": me,
                "tasks": facts,
                "atNs": timestamp(),
            }
        )
        gate.sendall(b"W")
    # Exit of this namespace init is a fail-closed teardown of all descendants.
    # The surrounding hosted job also retains its original hard deadline.
    watch = [os.pidfd_open(pid) for pid in (init, child)]
    require(select.select(watch, [], [], 6 * 3600)[0] == [watch[1]], "incomplete peer shutdown")
    first = os.waitpid(-1, 0)
    require(first == (child, 0), "peer failed or observer exited early")
    require(select.select(watch[:1], [], [], 300)[0], "incomplete observer shutdown")
    second = os.waitpid(-1, 0)
    for fd in watch:
        os.close(fd)
    orderly(first, second, init, child)
    require(roster() == [1] and identity(uid, gid) == me, "incomplete drain")
    if leased:
        require(lease.snapshot() == seal, "sealed SDK measurement changed")
    write(
        {
            "format": PROBE,
            "releaseCredit": False,
            "stage": "closed",
            "suite": suite,
            "planSha256": pin,
            "atNs": timestamp(),
            "reaped": [list(first), list(second)],
        }
    )


def native_argv(uid, gid, suite, pin, reviewed):
    # The workstation has no transition into this path. This interpreter is
    # already dropped, in the designated sibling namespace, on the private
    # procfs. Validate the installed CLI again before transferring control.
    from guard import custody, identity, mount_id
    from inventory import decode, direct, encode, pinned
    from lease import check_launch_file, selected

    root = Path("/sdk")
    plan = pinned(Path("/operator/controls/plan.json"), pin)
    selected(plan, True)
    identity(uid, gid)
    setup = decode((PROFILE / "setup.json").read_bytes())
    original = setup["inventory"]
    observer = task(1, uid, gid)
    require(
        os.getppid() == 0
        and os.getsid(0) == os.getpid()
        and observer["ids"] == [1]
        and observer["parent"] == 0
        and observer["network"] != network(Path("/proc/self"))
        and os.path.samefile("/proc/1/exe", PY)
        and Path("/proc/1/cmdline").read_bytes()
        == f"{PY}\x00-IBS\x00/operator/tools/run.py\x00{suite}\x00{pin}\x00".encode()
        and profile(Path("/"), pin) == reviewed
        and native_profile(plan) == reviewed["rustPeer"],
        "changed native peer observer",
    )
    number = mount_id(root)
    for name, mode, key in (
        ("bin/proven", 0o555, "cliSha256"),
        ("sdk.lock.json", 0o444, "sdkLockSha256"),
    ):
        require(original[key] == plan[key], "changed native SDK inventory")
        check_launch_file(root / name, uid, gid, mode, plan[key], number)
    mark = direct(Path("/operator/lease"))
    record = mark / "measurement.json"
    expected = {
        "format": "proven.sealed-sdk.v1",
        "releaseCredit": False,
        "suite": suite,
        "planSha256": pin,
        "sdkLockSha256": plan["sdkLockSha256"],
        "cliSha256": plan["cliSha256"],
        "entries": original["members"] - 2,
        "uid": uid,
        "gid": gid,
        "sdkMount": custody(root)["mount"],
        "sdkDevice": root.stat().st_dev,
        "sdkInode": root.stat().st_ino,
        "mountNamespace": observer["mount"],
        "pidNamespace": observer["pidNamespace"],
        "network": observer["network"],
        "userNamespace": os.readlink("/proc/1/ns/user"),
        "observerStart": observer["start"],
        "pythonSha256": reviewed["pythonSha256"],
    }
    info, marker = mark.lstat(), record.lstat()
    require(
        set(mark.iterdir()) == {record}
        and info.st_uid == info.st_gid == marker.st_uid == marker.st_gid == 0
        and stat.S_IMODE(info.st_mode) == 0o555
        and stat.S_ISREG(marker.st_mode)
        and marker.st_nlink == 1
        and stat.S_IMODE(marker.st_mode) == 0o444
        and 0 < marker.st_size <= 4096
        and os.statvfs(mark).f_flag & os.ST_RDONLY
        and mount_id(mark) == mount_id(record)
        and record.read_bytes() == encode(expected) + b"\n",
        "missing or different native SDK enrollment",
    )
    return list(NATIVE)


def ready(uid, gid, suite, pin):
    from guard import custody, identity

    require(
        HERE == PROFILE
        and os.getpid() > 1
        and os.getppid() == 0
        and os.getsid(0) == os.getpid()
        and os.readlink("/proc/self/exe") == PY
        and os.statvfs("/proc").f_flag & os.ST_RDONLY
        and [name for _, name in socket.if_nameindex()] == ["lo"],
        "wrong peer launch",
    )
    identity(uid, gid)
    custody(Path("/sdk"))
    reviewed = profile(Path("/"), pin)
    fd = os.open("/result/peer.stderr", os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
    os.dup2(fd, 2, inheritable=True)
    os.close(fd)
    with channel(3) as gate:
        gate.sendall(b"P")
        gate.settimeout(WAIT)
        require(gate.recv(2) == b"W" and gate.recv(1) == b"", "supervisor did not release peer")
    stream = channel(0)
    stream.sendall(b"B")
    require(receive(stream, b"S", uid, gid) == 1, "unexpected observer")
    stream.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 0)
    argv = (
        native_argv(uid, gid, suite, pin, reviewed)
        if "rustPeer" in reviewed
        else [PY, "-IBS", PEER]
    )
    stream.detach()
    os.set_inheritable(0, True)
    descriptors(3)
    os.execve(argv[0], argv, ENV)


if __name__ == "__main__":
    os.umask(0o077)
    require(
        os.getuid() > 0 and os.getgid() > 0 and HERE in (PROFILE, ROOT / "operator/appliance"),
        "only a dropped operator may enter this stage",
    )
    sys.path.insert(0, str(HERE))
    mode, user, group, name, plan, *tail = sys.argv[1:]
    require(name in ("endpoint", "domain"), "unknown probe")
    if mode in ("waiter", "sealed-waiter") and len(tail) == 2:
        waiter(int(user), int(group), name, plan, *map(int, tail), leased=mode == "sealed-waiter")
    else:
        require(mode == "peer" and not tail, "unknown handoff stage")
        ready(int(user), int(group), name, plan)
