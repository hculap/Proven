"""Private, Linux-only raw HTTP observer. No product modules or generated clients."""

import base64
import hashlib
import os
import platform
import re
import socket
import subprocess
import tempfile
import time
from pathlib import Path

from scenarios import sessions
from support import Unavailable, decode, digest, direct, file_hash, need, packed

PORT = 8080


def response(probe, raw):
    head, sep, body = raw.partition(b"\r\n\r\n")
    need(sep and len(head) <= 8192, "response headers missing or excessive")
    status, *lines = head.split(b"\r\n")
    expected = f"HTTP/1.1 {probe.status} ".encode("ascii")
    need(status.startswith(expected) and not re.search(rb"[\x00-\x1f\x7f]", status), "wrong HTTP status")
    headers = {}
    for line in lines:
        key, colon, value = line.partition(b":")
        need(colon and re.fullmatch(rb"[!#$%&'*+.^_`|~0-9A-Za-z-]+", key)
             and not re.search(rb"[\x00-\x08\x0a-\x1f\x7f]", value), "invalid HTTP header")
        key = key.lower()
        if key in (b"allow", b"connection", b"content-length", b"content-type"):
            need(key not in headers, "duplicate framing header")
        headers[key] = value.strip(b" \t")
    need(headers.get(b"connection", b"").lower() == b"close"
         and headers.get(b"content-type", b"").lower() == b"application/json"
         and b"transfer-encoding" not in headers, "wrong response framing")
    if probe.allow:
        need(headers.get(b"allow") == probe.allow.encode(), "missing or different Allow")
    if probe.result is None:
        need(not body and b"content-length" not in headers, "HEAD sent bytes or length")
        return
    length = headers.get(b"content-length", b"")
    need(length.isdigit() and (length.lstrip(b"0") or b"0") == str(len(body)).encode(), "wrong body length")
    if isinstance(probe.result, bytes):
        need(probe.result == body, "technical schema bytes differ")
    else:
        # Exact JSON types are significant, including integers versus booleans.
        need(packed(decode(body)) == packed(probe.result), "wrong response shape, type or value")


def supported(path, pin):
    if (platform.system(), platform.machine()) != ("Linux", "x86_64") or os.geteuid() == 0:
        raise Unavailable("requires a non-root Linux x86-64-v3 guest")
    if {name for _, name in socket.if_nameindex()} != {"lo"}:
        raise Unavailable("requires an isolated loopback network")
    if not any("avx2" in line.split() for line in Path("/proc/cpuinfo").read_text().splitlines()
               if line.startswith("flags")):
        raise Unavailable("required AVX2 missing")
    need(file_hash(path) == pin and os.access(path, os.X_OK), "unverified or nonexecutable program")
    with path.open("rb") as stream:
        elf = stream.read(20)
    need(elf[:7] == b"\x7fELF\x02\x01\x01" and elf[16:20] in (b"\x02\x00>\x00", b"\x03\x00>\x00"),
         "expected a published native x86-64 ELF")


def identity(proc, path, pin):
    need(proc.poll() is None, "published process exited")
    root = Path("/proc") / str(proc.pid)
    active = root / "exe"
    need(os.readlink(active) == str(path) and active.samefile(path), "wrong running executable")
    with active.open("rb") as stream:
        need(hashlib.file_digest(stream, "sha256").hexdigest() == pin, "running digest mismatch")
    fields = dict(line.split(":", 1) for line in (root / "status").read_text().splitlines())
    need(fields["TracerPid"].strip() == "0", "debugged program")
    return root


def listener(proc, path, pin):
    finish = time.monotonic() + 10
    root = identity(proc, path, pin)
    while proc.poll() is None and time.monotonic() < finish:
        sockets = set()
        for fd in (root / "fd").iterdir():
            try:
                match = re.fullmatch(r"socket:\[(\d+)\]", os.readlink(fd))
            except FileNotFoundError:
                continue
            if match:
                sockets.add(match[1])
        addresses = []
        for table in ("tcp", "tcp6"):
            file = root / "net" / table
            if file.exists():
                for row in file.read_text().splitlines()[1:]:
                    fields = row.split()
                    if fields[9] in sockets and fields[3] == "0A":
                        addresses.append((fields[1], fields[9]))
        if addresses:
            need(len(addresses) == 1 and addresses[0][0] == f"0100007F:{PORT:04X}",
                 "expected only a loopback TCP listener")
            return addresses[0][1]
        time.sleep(0.02)
    raise Unavailable("could not identify the published listener")


def exchange(probe, proc, event, ordinal):
    payload = bytearray()
    passed = False
    started = time.monotonic()
    limit = started + 7
    closing = None
    expected = probe.result
    bound = max(65536, 8192 + len(expected) if isinstance(expected, bytes) else 0)
    try:
        need(proc.poll() is None, "service gone before request")
        with socket.create_connection(("127.0.0.1", PORT), timeout=2) as client:
            client.sendall(probe.wire)
            while True:
                left = limit - time.monotonic()
                if left <= 0:
                    raise Unavailable("HTTP deadline elapsed")
                client.settimeout(left)
                try:
                    fragment = client.recv(65536)
                except ConnectionResetError:
                    # An early frame refusal can close with unread request
                    # bytes. Still require the complete correct response.
                    closing = "reset"
                    break
                if not fragment:
                    closing = "eof"
                    break
                payload.extend(fragment)
                need(len(payload) <= bound, "excessive HTTP response")
        need(proc.poll() is None, "service exited during exchange")
        response(probe, bytes(payload))
        passed = True
    finally:
        encode = lambda data: base64.b64encode(data).decode("ascii")
        event("exchange", ordinal=ordinal, label=probe.label, status=probe.status, allow=probe.allow,
              expected={"sha256": digest(expected)} if isinstance(expected, bytes) else expected,
              requestBase64=encode(probe.wire), responseBase64=encode(payload), close=closing,
              matched=passed, elapsedSeconds=time.monotonic() - started)


def observe(task, path, pin, doc, output, log):
    direct(path)
    supported(path, pin)
    count = 0
    pids = []
    for idx, probes in enumerate(sessions(task, doc), 1):
        need(file_hash(path) == pin, "publication drift")
        start = time.monotonic()
        out = output / f"server-{idx}.stdout"
        err = output / f"server-{idx}.stderr"
        with tempfile.TemporaryDirectory() as work, out.open("xb") as stdout, err.open("xb") as stderr:
            proc = subprocess.Popen([str(path)], shell=False, env={}, cwd=work, close_fds=True,
                                    stdin=subprocess.DEVNULL, stdout=stdout, stderr=stderr,
                                    start_new_session=True)

            def event(name, session=idx, pid=proc.pid, **details):
                log(name, session=session, pid=pid, **details)

            try:
                event("launch", executableSha256=pin, port=PORT)
                need(proc.pid not in pids, "unexpected process identity reuse")
                pids.append(proc.pid)
                inode = listener(proc, path, pin)
                event("listener", address="127.0.0.1", inode=inode, executableSha256=pin)
                for n, probe in enumerate(probes, 1):
                    exchange(probe, proc, event, n)
                    count += 1
                identity(proc, path, pin)
                event("verified", executableSha256=pin, exchanges=len(probes))
            finally:
                stopped = proc.poll() is None
                if stopped:
                    proc.terminate()
                forced = False
                try:
                    proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()
                    forced = True
                event("stop", exit=proc.returncode, requested=stopped, forced=forced,
                      stdoutSha256=file_hash(out), stderrSha256=file_hash(err),
                      elapsedSeconds=time.monotonic() - start)
        need(stopped and not forced and file_hash(path) == pin, "unexpected server or image change")
    return {"exchanges": count, "sessions": len(pids), "pids": pids, "http": "TESTED"}
