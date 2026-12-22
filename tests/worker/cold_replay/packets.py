"""Read stored GH ZIP members as data. Never extract paths using tarfile or zipfile."""

import contextlib
import hashlib
import struct
import subprocess
import tarfile
import threading

from bound import LIMITS, MIB, need, sha
from origin import manifest

MEMBER = {"kit": "kit.tar.zst", "commission": "iteration.tar.zst", "cold": "library.tar.zst"}
KIT = {"SHA256SUMS": 0o644, "assembly.json": 0o644, "proven": 0o555, "proven-prepare": 0o555,
       "sdk.lock.json": 0o444, "worker-components.json": 0o444}


@contextlib.contextmanager
def archive(records, role, p, helper):
    """Reuse the pinned one-member ZIP checks. Hash raw, compressed and unpacked streams."""
    item = p[role]
    name = MEMBER[role]
    storage = helper.storage
    path = storage.absolute(records / f"worker-{role}.zip")
    with storage.source(path, LIMITS[role]) as (source, size):
        need(storage.transfer(source, size) == item["zipSha256"], "wrong raw ZIP")
        with helper.single_zip(source, size, name) as z:
            member = z.getinfo(name)
            need(member.create_system == 3 and member.flag_bits == 8
                 and member.external_attr >> 16 == (0o100644 if role == "kit" else 0o100600),
                 "different GH ZIP attributes")
            with z.open(name) as packed:
                need(storage.transfer(packed, member.file_size) == item["tarSha256"]
                     and not packed.read(1), "different compressed member")
            with z.open(name) as packed, subprocess.Popen(
                ["/usr/bin/zstd", "-M128MB", "-qdc"], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL, env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"},
            ) as child:
                observed = []

                def pump():
                    try:
                        with child.stdin as sink:
                            observed.append(storage.transfer(packed, member.file_size, sink))
                    except Exception:
                        observed.append(None)

                thread = threading.Thread(target=pump, daemon=True)
                thread.start()
                try:
                    yield child.stdout
                    need(not child.stdout.read(1), "unexpected uncompressed payload")
                    thread.join(30)
                    need(not thread.is_alive() and child.wait(timeout=30) == 0
                         and observed == [item["tarSha256"]], "changed compressed member or failed decode")
                finally:
                    if child.poll() is None:
                        child.kill()
                        child.wait(timeout=30)
                    thread.join(30)
        storage.reread(source, size, item["zipSha256"])


def zeros(stream, n):
    need(stream.read(n) == bytes(n), "truncated archive or unclaimed data")


def suffix(stream, count):
    # Both GNU tar and the Python streaming writer pad to exactly 20 records.
    zeros(stream, 1024 + (-(count + 1024) % tarfile.RECORDSIZE))
    need(not stream.read(1), "unexpected trailing TAR data")


def gnu(header):
    need(len(header) == 512, "short TAR header")
    info = tarfile.TarInfo.frombuf(header, "utf-8", "strict")
    need(not info.linkname and not info.mode & 0o7000 and 0 <= info.size <= 256 * MIB
         and header == info.tobuf(format=tarfile.GNU_FORMAT), "noncanonical GNU TAR record")
    return info


def binary(data, kind, sdk):
    """The CLI and operator are dynamic Linux x86-64 PIE. They remain inert."""
    need(len(data) >= 64 and data[:7] == b"\x7fELF\x02\x01\x01"
         and struct.unpack_from("<HHI", data, 16) == (3, 62, 1), "different kit architecture")
    off = struct.unpack_from("<Q", data, 32)[0]
    width, length = struct.unpack_from("<HH", data, 54)
    need(width == 56 and 0 < length < 128 and off == 64 and off + width * length <= len(data),
         "different kit ELF layout")
    segments = [struct.unpack_from("<IIQQQQQQ", data, off + i * width) for i in range(length)]
    need(all(row[2] + row[5] <= len(data) for row in segments), "truncated kit ELF")
    loaders = [data[t[2]:t[2]+t[5]] for t in segments if t[0] == 3]
    need(loaders == [b"/lib64/ld-linux-x86-64.so.2\0"] and any(t[0] == 2 for t in segments),
         "unexpected kit interpreter")
    need((sdk.encode() in data) is (kind == "proven"), "wrong CLI or operator seal")


def kit(stream, roster, build):
    result = {}
    total = 0
    for name in ("", *KIT):
        info = gnu(stream.read(512))
        total += 512
        if not name:
            need(info.name == "kit" and info.type == tarfile.DIRTYPE and info.size == 0
                 and info.mode == 0o755, "wrong kit directory")
            continue
        need(info.name == "kit/" + name and info.type == tarfile.REGTYPE and info.mode == KIT[name]
             and 0 < info.size <= 64 * MIB and total + info.size <= 160 * MIB, "different kit member")
        data = stream.read(info.size)
        need(len(data) == info.size, "short kit payload")
        zeros(stream, -info.size % 512)
        total += info.size + (-info.size % 512)
        if name == "SHA256SUMS":
            seal = data
            continue
        result[name] = sha(data)
        if name in ("proven", "proven-prepare"):
            binary(data, name, build["sdkLockSha256"])
            expected = build["cliSha256" if name == "proven" else "operatorSha256"]
        else:
            expected = roster[name]
            need(expected == roster["builder/distribution/" + name], "kit differs from original build")
        need(result[name] == expected, "different kit bytes")
    suffix(stream, total)
    need(seal == manifest(result), "different kit manifest")
    return {**result, "SHA256SUMS": sha(seal)}


def audit(stream, dest, inventory, storage):
    """Retain inert inputs to the separate observer. Only hash engineering source and state."""
    previous, long_name = b"", None
    roster, state, checks = {}, {}, {}
    content = hashlib.sha256()
    count = total = 0
    while True:
        info = gnu(stream.read(512))
        total += 512 + info.size + (-info.size % 512)
        need(total <= 1536 * MIB and count < 100000, "oversized audit")
        if info.type == tarfile.GNUTYPE_LONGNAME:
            need(not long_name and info.name == "././@LongLink" and 100 < info.size <= 4096,
                 "invalid GNU LongLink")
            data = stream.read(info.size)
            need(len(data) == info.size and data[-1:] == b"\0" and b"\0" not in data[:-1],
                 "invalid long name")
            long_name = data[:-1]
            zeros(stream, -info.size % 512)
            continue
        need(info.type == tarfile.REGTYPE, "unexpected link or special record")
        short = info.name.encode()
        name = long_name or short
        need(short == name[:100] and (not long_name or len(name) > 100), "ambiguous audit name")
        long_name = None
        if name == b"iteration.sha256":
            need(0 < info.size <= 16 * MIB and count > 0, "missing or excessive inventory")
            data = stream.read(info.size)
            need(len(data) == info.size and sha(data) == content.hexdigest() == inventory,
                 "changed archive inventory")
            zeros(stream, -info.size % 512)
            suffix(stream, total)
            break
        count += 1
        path = name.decode("utf-8")
        need(path.startswith(("iteration/evidence/", "iteration/state/"))
             and path.isprintable() and "\\" not in path and len(path.split("/")) <= 64
             and not set(path.split("/")) & {"", ".", ".."} and previous < name, "unsafe audit path or order")
        previous = name
        key = path.removeprefix("iteration/evidence/")
        if path.startswith("iteration/state/guest/cache/proven/"):
            need(info.size <= 2 * MIB and len(checks) < 24, "unexpected private checker files")
            item = stream.read(info.size)
            need(len(item) == info.size, "short checker record")
            checks[path.removeprefix("iteration/state/")] = item
            value = sha(item)
        elif path.startswith("iteration/state/") or key.startswith("engineering/"):
            value = storage.transfer(stream, info.size)
        else:
            target = dest / path
            target.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
            with storage.output(target, 0o444) as out:
                value = storage.transfer(stream, info.size, out)
        if path.startswith("iteration/evidence/"):
            roster[key] = value
        else:
            state[path.removeprefix("iteration/state/")] = value
        zeros(stream, -info.size % 512)
        content.update(value.encode() + b"  " + name + b"\n")
    return roster, state, checks


def cache(stream, files, helper):
    """Compare every directory, file, digest and padding byte with cache.pack's USTAR format."""
    storage = helper.storage
    root = "library-cache"
    parents = {root}
    need(56 < len(files) <= storage.MAX_MEMBERS, "cache member count")
    for name, value in files.items():
        key = storage.PATH.fullmatch(name)
        need(key and key[2] == key[3][:2] and (key[1] == "ac" or key[3] == value),
             "invalid cache path")
        parents.update({f"{root}/{key[1]}", f"{root}/{key[1]}/{key[2]}"})
    total = payload = 0
    for folder in sorted(parents):
        need(stream.read(512) == helper.cache.header(folder).tobuf(format=tarfile.USTAR_FORMAT),
             "different cache directory")
        total += 512
    for name, value in sorted(files.items()):
        header = stream.read(512)
        need(len(header) == 512, "short cache header")
        item = tarfile.TarInfo.frombuf(header, "ascii", "strict")
        payload += item.size
        need(0 <= item.size <= storage.MEMBER and payload <= storage.UNPACKED
             and header == helper.cache.header(f"{root}/{name}", item.size).tobuf(format=tarfile.USTAR_FORMAT),
             "wrong cache member")
        need(storage.transfer(stream, item.size) == value, "wrong cache object content")
        zeros(stream, -item.size % 512)
        total += 512 + item.size + (-item.size % 512)
    suffix(stream, total)
    return payload
