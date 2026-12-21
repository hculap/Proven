"""Fresh unshared namespace only. The guest can only advance a fixed mount sequence."""

import os
import re
import socket
import subprocess
import sys

TARGET = "/mnt/sdk/share/checker"


def serve(sock):
    # No user-supplied path, executable, mount option, or payload is interpreted.
    # Both source directories are under an immutable root-owned parent.
    for view in ("missing", "restore", "swapped", "restore"):
        if sock.recv(2) != b"+":
            raise RuntimeError("interrupted checker mount sequence")
        if view == "restore":
            subprocess.run(["/usr/bin/umount", TARGET], check=True)
        else:
            subprocess.run(
                ["/usr/bin/mount", "--bind", "/mnt/views/" + view, TARGET], check=True
            )
            subprocess.run(
                ["/usr/bin/mount", "-o", "remount,bind,ro,nosuid,nodev", TARGET],
                check=True,
            )
        sock.sendall(b"+")
    # Exit before any loss control, on the last restored mount.
    sock.close()


def main(uid, gid, suite, pin):
    if not (
        os.geteuid() == 0
        and os.getpid() == 1
        and all(re.fullmatch(r"[1-9][0-9]*", value) for value in (uid, gid))
        and suite in ("strict", "dev", "background")
        and re.fullmatch(r"[0-9a-f]{64}", pin)
        and [name for _, name in socket.if_nameindex()] == ["lo"]
        and os.statvfs("/mnt/sdk").f_flag & os.ST_RDONLY
    ):
        raise RuntimeError("only inside the clean hosted namespace")
    manager, guest = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    pid = os.fork()
    if pid == 0:
        guest.close()
        serve(manager)
        os._exit(0)
    manager.close()
    guest.set_inheritable(True)
    # The unprivileged observer remains PID 1 to reap the detached proof worker.
    path = "/usr/bin/setpriv"
    os.execv(
        path,
        [
            path,
            "--no-new-privs",
            "/usr/sbin/chroot",
            "--userspec=" + uid + ":" + gid,
            "--groups=" + gid,
            "/mnt",
            "/operator/python/bin/python3.12",
            "-IBS",
            "/operator/tools/run.py",
            suite,
            pin,
            str(guest.fileno()),
            str(pid),
        ],
    )


if __name__ == "__main__":
    main(*sys.argv[1:])
