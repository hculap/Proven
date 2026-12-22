"""Independent Linux file, listener and raw HTTP probes for the SDK rehearsal."""

import hashlib
import json
import os
import platform
import re
import socket
import stat
import tempfile
import time
from pathlib import Path

HELLO = "Hello, world!"
COMMANDS = ("new", "dev", "build", "check", "prove", "test", "mutate", "openapi", "report")


def require(ok, message):
    if not ok:
        raise ValueError(message)


def parse(data):
    def unique(items):
        require(len(items) == len(dict(items)), "duplicate JSON key")
        return dict(items)

    def invalid(value):
        raise ValueError(f"invalid JSON number {value}")

    result = json.loads(data, object_pairs_hook=unique, parse_constant=invalid)
    require(isinstance(result, dict) and result, "expected one nonempty JSON object")
    return result


def pointer(obj, path):
    require(path.startswith("/"), "expected JSON Pointer")
    for key in path[1:].split("/"):
        key = key.replace("~1", "/").replace("~0", "~")
        obj = obj[int(key)] if isinstance(obj, list) else obj[key]
    return obj


def sha(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def digest(values):
    return hashlib.sha256(json.dumps(values, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def local(root, rel):
    require(isinstance(rel, str) and rel and "\\" not in rel, "invalid project path")
    path = root
    for part in rel.split("/"):
        require(part not in ("", ".", ".."), "nonlocal project path")
        path /= part
        require(not path.is_symlink(), f"link in project path {rel}")
    return path


def native(path):
    with path.open("rb") as stream:
        head = stream.read(20)
    require(
        len(head) == 20
        and head[:7] == b"\x7fELF\x02\x01\x01"
        and head[16:18] in (b"\x02\0", b"\x03\0")
        and head[18:20] == b">\0",
        "expected a native Linux x86-64 ELF",
    )
    require(os.access(path, os.X_OK), "file is not executable")
    return sha(path)


def tree(root):
    require(root.is_dir() and not root.is_symlink(), "missing directory")
    entries = {}
    for path in root.rglob("*"):
        require(not path.is_symlink() and (path.is_dir() or path.is_file()), "unexpected link or device")
        entries[path.relative_to(root).as_posix()] = [
            stat.S_IMODE(path.stat().st_mode),
            sha(path) if path.is_file() else None,
        ]
    return entries


def replace(path, data):
    """Replace a private fixture atomically. Never write through an existing inode."""
    require(path.is_file() and not path.is_symlink(), "missing fixture file")
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as tmp:
        tmp.write(data)
        os.fchmod(tmp.fileno(), stat.S_IMODE(path.stat().st_mode))
    os.replace(tmp.name, path)


def edit(root, changes):
    require(isinstance(changes, dict) and changes, "empty edit")
    writes = {}
    for rel, change in changes.items():
        path = local(root, rel)
        require(sha(path) == change["before"], f"wrong edit preimage {rel}")
        data = change["text"].encode()
        require(path.read_bytes() != data, f"unchanged edit {rel}")
        writes[path] = data
    for path, data in writes.items():
        replace(path, data)


def listeners(*, fresh=False):
    result = {}
    for name in ("tcp", "tcp6"):
        path = Path("/proc/net") / name
        if not path.exists():
            continue
        for line in path.read_text().splitlines()[1:]:
            fields = line.split()
            if fields[3] != "0A":
                continue
            require(not fresh, "preexisting TCP listener")
            address, port = fields[1].split(":")
            require(address in ("0100007F", "00000000000000000000000001000000"), "non-loopback listener")
            if name == "tcp":
                result[fields[9]] = int(port, 16)
    return result


def host():
    require(platform.system() == "Linux" and platform.machine() == "x86_64", "requires Linux x86-64")
    flags = next(line for line in Path("/proc/cpuinfo").read_text().splitlines() if line.startswith("flags"))
    require("avx2" in flags.split(), "missing AVX2")
    interfaces = socket.if_nameindex()
    require([name for _, name in interfaces] == ["lo"], "expected a dedicated loopback namespace")
    listeners(fresh=True)
    return {
        "machine": list(os.uname()),
        "flags": flags,
        "interfaces": interfaces,
        "networkNamespace": os.readlink("/proc/self/ns/net"),
        "clock": "CLOCK_MONOTONIC",
        "tracerPid": tracer(Path("/proc/self")),
    }


def tracer(proc):
    value = next(
        line.split()[1]
        for line in (proc / "status").read_text().splitlines()
        if line.startswith("TracerPid:")
    )
    require(value == "0", "tracer attached")
    return int(value)


def owners(session):
    sockets = listeners()
    if not sockets:
        return
    for proc in Path("/proc").glob("[0-9]*"):
        try:
            if os.getsid(int(proc.name)) != session:
                continue
            for fd in (proc / "fd").iterdir():
                match = re.fullmatch(r"socket:\[(\d+)\]", os.readlink(fd))
                if match and match[1] in sockets:
                    yield int(proc.name), sockets[match[1]]
        except (FileNotFoundError, ProcessLookupError, PermissionError):
            continue


def advertised(data, port, elf_sha):
    return (
        re.search(r"(?<![\d.])127\.0\.0\.1(?![\d.])", data)
        and re.search(rf"(?<!\d){port}(?!\d)", data)
        and re.search(rf"(?<![a-f0-9]){elf_sha}(?![a-f0-9])", data.lower())
    )


def previewed(data):
    """Digests that a session announced for programs without a proof."""
    rows = re.findall(r'preview"?:?\s*(\{[^{}]*\})', data)
    return {parse(row).get("sha256") for row in rows}


def await_listener(proc, stdout, deadline, standalone=False):
    while time.monotonic() < deadline:
        require(proc.poll() is None, "server exited before startup")
        text = stdout.read_bytes().decode(errors="replace")
        for pid, port in owners(proc.pid):
            if (standalone and pid != proc.pid) or (not standalone and str(port) not in text):
                continue
            live = Path("/proc") / str(pid)
            try:
                executable = live / "exe"
                checksum = native(executable)
                if standalone or (
                    advertised(text, port, checksum) and checksum not in previewed(text)
                ):
                    return {
                        "pid": pid,
                        "port": port,
                        "path": os.readlink(executable),
                        "sha256": checksum,
                        "tracerPid": tracer(live),
                    }
            except (FileNotFoundError, ProcessLookupError):
                continue
        time.sleep(0.05)
    raise TimeoutError("no matching live listener and startup announcement")


def response(data):
    header, body = data.split(b"\r\n\r\n", 1)
    first, *rows = header.split(b"\r\n")
    require(first.split(b" ")[:2] == [b"HTTP/1.1", b"200"], "expected HTTP 200")
    fields = {}
    for row in rows:
        key, value = row.split(b":", 1)
        fields.setdefault(key.lower(), []).append(value.strip().lower())
    require(
        fields.get(b"content-length") == [str(len(body)).encode()] and b"transfer-encoding" not in fields,
        "incorrect HTTP framing",
    )
    require(fields.get(b"connection") == [b"close"], "missing Connection close")
    require(fields.get(b"content-type") == [b"application/json"], "unexpected media type")
    return parse(body.decode()), body


def exchange(folder, port, target):
    request = f"GET /{target} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n".encode()
    (folder / (target + ".request")).write_bytes(request)
    data = bytearray()
    end = time.monotonic() + 10
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=5) as conn:
            conn.sendall(request)
            while True:
                conn.settimeout(max(0.001, end - time.monotonic()))
                chunk = conn.recv(65536)
                if not chunk:
                    break
                data.extend(chunk)
                require(len(data) <= 8 * 1024 * 1024 and time.monotonic() < end, "response limit")
    finally:
        (folder / (target + ".response")).write_bytes(data)
    return response(bytes(data))


def validate_oas(doc):
    require(doc["openapi"] == "3.1.0" and set(doc["paths"]) == {"/hello"}, "unexpected starter paths")
    route = doc["paths"]["/hello"]
    methods = {"get", "post", "put", "delete", "patch", "options", "trace", "head"}
    require(
        methods.intersection(route) == {"get"} and route["get"]["operationId"] == "hello",
        "expected only GET hello",
    )
    require("200" in route["get"]["responses"], "missing hello response")
