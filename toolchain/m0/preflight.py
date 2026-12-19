"""Record OS assumptions and socket permissions before any compiler test."""

import hashlib
import json
import os
import platform
import signal
import socket
import subprocess
import sys
import time
from pathlib import Path


def main():
    report = {
        "meaning": "permission check only, no Rattle result",
        "platform": platform.platform(),
        "clock": vars(time.get_clock_info("monotonic")),
        "network": socket.if_nameindex(),
        "fds": [os.fstat(n).st_mode for n in range(3)],
        "blockedSignals": [
            int(n) for n in signal.pthread_sigmask(signal.SIG_BLOCK, [])
        ],
        "python": sys.version,
        "pythonSha256": hashlib.sha256(Path(sys.executable).read_bytes()).hexdigest(),
        "process": [
            line
            for line in Path("/proc/self/status").read_text().splitlines()
            if line.startswith(("TracerPid:", "NoNewPrivs:", "Seccomp:", "SigBlk:"))
        ],
    }
    if [name for _, name in report["network"]] != ["lo"]:
        raise RuntimeError("expected an isolated loopback namespace")
    if signal.SIGPIPE in report["blockedSignals"]:
        raise RuntimeError("SIGPIPE must be unblocked")
    for family, address in [(socket.AF_INET, "127.0.0.1"), (socket.AF_INET6, "::1")]:
        with (
            socket.socket(family) as listener,
            socket.socket(family, socket.SOCK_DGRAM) as udp,
        ):
            listener.bind((address, 0))
            listener.listen(1)
            listener.settimeout(2)
            udp.bind((address, 0))
            udp.settimeout(2)
            udp.sendto(b"probe", udp.getsockname())
            if udp.recv(10) != b"probe":
                raise RuntimeError("datagram mismatch")
            with socket.create_connection(listener.getsockname()[:2], 2) as client:
                connection, _ = listener.accept()
                with connection:
                    client.sendall(b"x")
                    connection.settimeout(0.1)
                    if connection.recv(1) != b"x":
                        raise RuntimeError("stream mismatch")
                    try:
                        connection.recv(1)
                    except TimeoutError:
                        pass
                    else:
                        raise RuntimeError("no idle timeout")
                    report[address] = subprocess.check_output(
                        ["ss", "-lntup"], text=True
                    )
                    if family == socket.AF_INET:
                        report["tcpOptions"] = {}
                        for option in (44, 45):
                            try:
                                value = client.getsockopt(socket.IPPROTO_TCP, option)
                            except OSError as exc:
                                value = {"errno": exc.errno, "error": exc.strerror}
                            report["tcpOptions"][option] = value
    a, b = socket.socketpair()
    with a, b:
        a.sendall(b"x")
        if b.recv(1) != b"x":
            raise RuntimeError("UNIX socket mismatch")
    print(json.dumps(report, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
