"""B02. Launch the archived verdict and record sequential TCP observations."""

from __future__ import annotations

import hashlib
import json
import re
import selectors
import socket
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))
from wire import launch


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def sha(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def probe(program: Path, expected_digest: str, folder: Path):
    require(sha(program) == expected_digest, "archived TCP ELF digest mismatch")
    blocked = launch.inherited_mask()
    with (
        (folder / "probe.stderr").open("xb") as err,
        subprocess.Popen(
            [program],
            cwd=folder,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=err,
            env={},
            bufsize=0,
        ) as server,
    ):
        try:

            def event(**fields):
                print(
                    json.dumps({"pid": server.pid, "elf": expected_digest, **fields}),
                    flush=True,
                )

            with selectors.DefaultSelector() as selector:
                selector.register(server.stdout, selectors.EVENT_READ)
                require(selector.select(timeout=4), "server did not print its address")
                address = server.stdout.readline(128).decode("ascii").strip()
            require(
                re.fullmatch(r"127\.0\.0\.1:[1-9][0-9]{0,4}", address),
                "not an IPv4 loopback bind",
            )
            port = int(address.split(":")[-1])
            live = Path(f"/proc/{server.pid}/exe")
            require(sha(live) == expected_digest, "running program mismatch")
            observation = launch.observed(server.pid)
            event(machinePremises=observation, blockedAtLaunch=blocked)
            launch.check(observation)
            sockets = subprocess.check_output(["ss", "-Hlnpt"], text=True)
            owned = [
                line for line in sockets.splitlines() if f"pid={server.pid}," in line
            ]
            event(listeners=owned, allListeners=sockets)
            require(
                len(owned) == 1 and owned[0].split()[3] == address,
                "unexpected listener",
            )
            for turn in range(4):
                require(
                    server.poll() is None and sha(live) == expected_digest,
                    "server replacement",
                )
                start = time.monotonic()
                with socket.create_connection(("127.0.0.1", port), timeout=3) as client:
                    if turn != 2:
                        client.sendall(b"p")
                        time.sleep(0.025)
                        client.sendall(b"q")
                    parts = []
                    while sum(map(len, parts)) <= 64:
                        part = client.recv(2)
                        if not part:
                            break
                        parts.append(part)
                    body = b"".join(parts)
                    elapsed = time.monotonic() - start
                    event(
                        turn=turn,
                        payload=body.hex(),
                        elapsed=elapsed,
                        closed=not part,
                        send=[] if turn == 2 else ["70", "71"],
                    )
                    require(not part, "no EOF")
                    if turn == 2:
                        require(
                            not body and 0.45 <= elapsed < 2, "wrong receive timeout"
                        )
                    else:
                        require(
                            body == b"Proven loopback\n", "include_str bytes mismatch"
                        )
            require(server.wait(timeout=3) == 0, "TCP probe failed")
            require(server.stdout.read() == b"idle timeout\n", "timeout marker missing")
            require(sha(program) == expected_digest, "archive changed during execution")
            event(exit=server.returncode)
        finally:
            if server.poll() is None:
                server.kill()


if __name__ == "__main__":
    probe(
        Path(sys.argv[1]).resolve(strict=True),
        sys.argv[2],
        Path(sys.argv[3]).resolve(strict=True),
    )
