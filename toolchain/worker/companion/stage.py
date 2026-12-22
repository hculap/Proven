"""Stage a detached, unsigned compiler companion from independently pinned inputs.

Operator build helper only. Never run as an installed application dependency.
It never infers an approved pin, launches a staged executable or changes an SDK.
"""

import argparse
import contextlib
import hashlib
import json
import math
import os
from pathlib import Path
import re
import stat
import struct
import subprocess
import tarfile

MIB = 1 << 20
BINARY = 512 * MIB
MEMBER = 1024 * MIB
RECORD = 64 * MIB
ARCHIVE = 8 * 1024 * MIB
UNPACKED = 16 * 1024 * MIB
MAX_MEMBERS = 65536
MAX_TREE = 100000
COMPILER = "rattle/build/rattle"
# These source and bootstrap pins come from the R9 and R10i SDK locks,
# the detached ticket manifests, and the original reviewed cold ledger.
ENGINE_ID = "2f46b677e431d02d"
CARGO = "5602ec21f40c58a54ff54d258ce322c829044456166d61f39cfbcbb0d1926c99"
ORIGINAL = "f33002fbf311d44a0c1d4df229dbcbed5bdb06e401a992fb12f615fdc35747e0"
REVISION = "3237c1496bb7566637d2bacf51c67d8c984d4e56"
BOOTSTRAP = "69803bd86c528fe7d1ef9f6a730bdc26268891f46a91ae5c5059076a50446ada"
BAZEL = "7f775b54bbec487efaf0f49ccda1d2ed02cd34f582edfdd6aeeec76e39ef585c"
SOURCE = "ab82678031147226bd154adfe38bf514fc37fcb2dca499ba9184640a16ccba2a"
LIBRARY = "ce882f01c0de1c5a14152b1fe9c1e98f30bb862b573390d63184b3c73b95d504"
GENERAL = "50f1d3f8170c68a6d2e3ffa57e85d99d72cf918eaee80e4857ce116872470c97"
DRAINED = "8fa9f6745e5d357fa1ebeb3b7c429869ad6c535b48dd6c5cfa66d640b8b58da3"
PRIOR_ENGINE = "19cf540ab0bdd142737f5bb611b5e2c4ad41b36becc0bf9ee588d8a744fecc7f"
ORIGINAL_CACHE = "73224be9ac00616921adaba4f16662fdeb6af268c43043a68acbc4e3df792ef8"
ORIGINAL_LEDGER = "f408e5de5430c898e86f0a3a9bddf01bd1a41598228252a38edf58126ae1b8aa"
ORIGINAL_LIBRARY = "af77919b7667e45b71a2987840fd7d1bb202857fac5ec61045ee85ad4bbe76b5"
LOGIC_SOURCES = "1f6e866240864d0b71afd33ffea96f541adb879841c04e7cb26f862287c059fd"
PRODUCT_NAMES = "55e6cee56edcace46a906a9ec221604fbfe27a62f1b1d9873a8a01cf0433c6f6"
THEOREM_NAMES = "6667b176e1e01b459210ac12ba44f8bf10e4582e9e8fb636553dca9b9b46841b"
EDGES = "1163b1b330cdf319fff35746504e4c9c4a98e15d9003413192373ccacd8b0ced"
EMPTY = hashlib.sha256(b"").hexdigest()
COMPONENT_LOCK = "share/locks/worker.json"
PATH = re.compile(r"(ac|cas)/([a-f0-9]{2})/([a-f0-9]{64})")


def require(ok, message):
    if not ok:
        raise ValueError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def encode(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def pin(value):
    require(type(value) is str and re.fullmatch("[a-f0-9]{64}", value), "invalid SHA-256")
    return value


def schema(obj, names):
    require(type(obj) is dict and obj.keys() == set(names.split()), "unexpected schema")


def unique(pairs):
    result = dict(pairs)
    require(len(pairs) == len(result), "duplicate JSON key")
    return result


def decode(raw):
    def invalid(_):
        raise ValueError("nonfinite JSON value")

    def finite(token):
        value = float(token)
        require(math.isfinite(value), "nonfinite JSON value")
        return value

    record = json.loads(raw.decode("utf8"), object_pairs_hook=unique,
                        parse_float=finite, parse_constant=invalid)
    require(type(record) is dict and record, "missing JSON object")
    return record


def absolute(path):
    path = Path(path).absolute()
    require(path.resolve(strict=True) == path, "indirect input")
    return path


def directory(path, mode=None):
    path = absolute(path)
    meta = path.lstat()
    require(
        stat.S_ISDIR(meta.st_mode)
        and (mode is None or stat.S_IMODE(meta.st_mode) == mode),
        "invalid directory",
    )
    return path


def stamp(meta):
    return (
        meta.st_dev, meta.st_ino, meta.st_mode, meta.st_uid, meta.st_gid,
        meta.st_nlink, meta.st_size, meta.st_mtime_ns, meta.st_ctime_ns,
    )


@contextlib.contextmanager
def source(path, limit, mode=None):
    before = path.lstat()
    require(
        stat.S_ISREG(before.st_mode) and before.st_nlink == 1
        and before.st_size <= limit
        and stat.S_IMODE(before.st_mode) & 0o7000 == 0
        and (mode is None or stat.S_IMODE(before.st_mode) == mode),
        "invalid regular input",
    )
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
    with os.fdopen(os.open(path, flags), "rb") as stream:
        require(stamp(os.fstat(stream.fileno())) == stamp(before), "input exchanged")
        yield stream, before.st_size
        require(
            stamp(before) == stamp(os.fstat(stream.fileno())) == stamp(path.lstat()),
            "input changed while staging",
        )


def reread(stream, size, expected):
    # A same-size edit can share both timestamps within one filesystem tick.
    # Bypass any buffered reads on this descriptor. Immutable input custody
    # is still a prerequisite for the lifetime of the whole staging operation.
    measured = hashlib.sha256()
    pos = 0
    while pos < size:
        data = os.pread(stream.fileno(), min(size - pos, MIB), pos)
        require(data, "short input during recheck")
        measured.update(data)
        pos += len(data)
    require(not os.pread(stream.fileno(), 1, pos)
            and measured.hexdigest() == expected, "input changed after first read")


def record(path, expected):
    with source(absolute(path), RECORD) as (stream, size):
        raw = stream.read(size + 1)
        require(len(raw) == size and sha(raw) == pin(expected), "unbound input record")
        reread(stream, size, expected)
    return raw, decode(raw)


def fresh(path, mode=0o755):
    path.mkdir(mode=0o700)
    path.chmod(mode)
    return path


@contextlib.contextmanager
def output(path, mode):
    with path.open("xb") as target:
        yield target
        target.flush()
        os.fchmod(target.fileno(), mode)


def write(path, data):
    with output(path, 0o444) as stream:
        require(stream.write(data) == len(data), "short descriptor write")


def transfer(stream, size, target=None):
    h = hashlib.sha256()
    left = size
    while left:
        data = stream.read(min(left, MIB))
        require(data, "truncated input")
        if target is not None:
            require(target.write(data) == len(data), "short output")
        h.update(data)
        left -= len(data)
    return h.hexdigest()


def static_image(stream, size):
    """ELF64, Linux x86-64, no interpreter or dynamic library dependencies."""
    header = stream.read(64)
    require(len(header) == 64, "short ELF header")
    ident, kind, machine, version, entry, offset, _, _, hs, ps, count, *_ = struct.unpack(
        "<16sHHIQQQIHHHHHH", header
    )
    require(
        ident[:7] == b"\x7fELF\x02\x01\x01" and ident[7] in (0, 3)
        and kind in (2, 3) and machine == 62 and version == 1
        and hs == 64 and ps == 56 and 1 <= count <= 128
        and hs <= offset and offset + count * ps <= size,
        "wrong target or ELF table",
    )
    executable = False
    for i in range(count):
        stream.seek(offset + i * ps)
        typ, flags, pos, addr, _, length, memory, _ = struct.unpack("<IIQQQQQQ", stream.read(ps))
        require(typ != 3 and pos + length <= size, "interpreter or ELF range")
        if typ == 1:
            require(length <= memory and flags & 3 != 3, "invalid ELF load segment")
            executable |= (flags & 5 == 5 and addr <= entry < addr + length)
        if typ == 2:
            require(16 <= length <= MIB and length % 16 == 0, "invalid ELF dynamic table")
            stream.seek(pos)
            for tag, _ in struct.iter_unpack("<QQ", stream.read(length)):
                require(tag != 1, "dynamic ELF dependency")
                if tag == 0:
                    break
            else:
                raise ValueError("unterminated ELF dynamic table")
    require(executable, "no executable entry")
    stream.seek(0)


def file(path, mode, destination=None, image=False):
    with source(path, BINARY if image else MEMBER, mode) as (stream, n):
        if image:
            static_image(stream, n)
        if destination is None:
            result = transfer(stream, n)
        else:
            with output(destination, 0o555 if image else mode) as target:
                result = transfer(stream, n, target)
        require(not stream.read(1), "grew while reading")
        reread(stream, n, result)
    return result

PROJECTION = "84d7fa38bca09460885a2b8bd9b8a0bb11580013ac5fb7c25358336f7c599ad5"
COMBINED = "f6b4fbc4cb010665270cb27bc597c95a0d165d8936d8ea0e8f9b94d2aa661eef"


def proposal(plan):
    schema(plan, "format releaseCredit sdkLockSha256 cliSha256 clientSha256 "
           "clientBuildSha256 clientSourceSha256 engineSha256 engineBuildSha256 "
           "engineSourceId engineSourcesSha256 engineRustSourcesSha256 "
           "engineProjectionSha256 engineCombinedSourcesSha256")
    for key, value in plan.items():
        if key.endswith("Sha256"):
            pin(value)
    require(
        plan["format"] == "proven.worker-inputs.v1" and plan["releaseCredit"] is False
        and plan["engineSourcesSha256"] == GENERAL
        and plan["engineRustSourcesSha256"] == DRAINED
        and plan["engineProjectionSha256"] == PROJECTION
        and plan["engineCombinedSourcesSha256"] == COMBINED
        and plan["engineSourceId"] == ENGINE_ID
        and len({plan["engineSha256"], plan["clientSha256"], plan["cliSha256"],
                 ORIGINAL, PRIOR_ENGINE}) == 5
        and plan["clientBuildSha256"] != plan["engineBuildSha256"],
        "invalid worker proposal",
    )


def upstream(lock):
    schema(lock, "format target origin entries")
    origin = lock["origin"]
    schema(origin, "version sourceRevision rattleRevision bootstrapRun bootstrapLockSha256 "
           "compilerSha256 bazelSha256 cargoLockSha256")
    require(
        type(lock["format"]) is int and lock["format"] == 1
        and lock["target"] == "x86_64-linux-v3"
        and origin["version"] == "0.1.8"
        and type(origin["sourceRevision"]) is str
        and re.fullmatch("[a-f0-9]{40}", origin["sourceRevision"])
        and origin["rattleRevision"] == REVISION
        and type(origin["bootstrapRun"]) is int and origin["bootstrapRun"] == 50527820481
        and origin["bootstrapLockSha256"] == BOOTSTRAP
        and origin["compilerSha256"] == ORIGINAL and origin["bazelSha256"] == BAZEL
        and origin["cargoLockSha256"] == CARGO,
        "unapproved SDK origin",
    )
    entries = lock["entries"]
    require(type(entries) is dict, "missing SDK inventory")
    for name, digest, execute in (
        ("lib/upstream/" + COMPILER, ORIGINAL, True),
        ("bin/bazel", BAZEL, True),
        ("share/locks/compiler.lock.json", BOOTSTRAP, False),
        ("share/locks/library.lock.json", LIBRARY, False),
        ("share/locks/Cargo.lock", pin(origin["cargoLockSha256"]), False),
    ):
        require(
            entries.get(name) == {"kind": "file", "sha256": digest, "executable": execute}
            and entries[name]["executable"] is execute,
            "changed bootstrap or base lock",
        )
    require(
        entries.get("lib/upstream") == {"kind": "directory"}
        and not any(k.startswith(("lib/worker", "share/locks/worker")) for k in entries),
        "unexpected prior worker installation",
    )
    records = {k.removeprefix("lib/upstream/"): v for k, v in entries.items()
               if k.startswith("lib/upstream/")}
    require(sha(encode(records)) == SOURCE, "unrecognized upstream inventory")
    links(records)
    return records


def links(records):
    """Reject escapes at intermediate hops, including through other links."""
    for name, row in records.items():
        if row["kind"] != "link":
            continue
        seen = set()
        item = name
        while records[item]["kind"] == "link":
            require(item not in seen and len(seen) < 40, "cyclic or long link chain")
            seen.add(item)
            parts = item.split("/")[:-1]
            target = records[item]["target"]
            require(target and not target.startswith("/") and "\\" not in target, "unsafe link")
            components = target.split("/")
            for i, leaf in enumerate(components):
                if leaf == "..":
                    require(parts, "link escapes upstream")
                    parts.pop()
                elif leaf not in ("", "."):
                    parts.append(leaf)
                    if i + 1 < len(components):
                        directory_row = records.get("/".join(parts))
                        require(directory_row == {"kind": "directory"}, "indirect link traversal")
            item = "/".join(parts)
            require(item in records and item != COMPILER, "missing target or client alias")


def inventory(root, destination=None, replacement=None):
    """Mirror an authenticated pristine tree or measure an already staged mirror."""
    root = directory(root, 0o755)
    rows = {}
    total = 0

    def walk(folder, target, depth):
        nonlocal total
        require(depth <= 32, "deep source tree")
        before = folder.lstat()
        require(stat.S_ISDIR(before.st_mode) and stat.S_IMODE(before.st_mode) == 0o755,
                "unexpected upstream directory")
        with os.scandir(folder) as listing:
            for entry in listing:
                path = Path(entry.path)
                name = str(path.relative_to(root))
                dest = target / entry.name if target else None
                meta = path.lstat()
                require(
                    name not in rows and len(rows) < MAX_TREE and len(name) <= 1024
                    and "\\" not in name and all(ord(c) >= 32 for c in name),
                    "invalid source path",
                )
                if stat.S_ISDIR(meta.st_mode):
                    rows[name] = {"kind": "directory"}
                    walk(path, fresh(dest) if dest else None, depth + 1)
                elif stat.S_ISLNK(meta.st_mode):
                    link = os.readlink(path)
                    rows[name] = {"kind": "link", "target": link}
                    if dest:
                        dest.symlink_to(link)
                    require(stamp(path.lstat()) == stamp(meta), "link changed")
                else:
                    mode = stat.S_IMODE(meta.st_mode)
                    require(mode in (0o444, 0o555), "unexpected upstream file mode")
                    total += meta.st_size
                    require(total <= UNPACKED, "upstream exceeds staging bounds")
                    if name == COMPILER and replacement is not None:
                        digest = file(path, mode)
                        require(digest == ORIGINAL and mode == 0o555, "different pristine compiler")
                        src, client = replacement
                        require(file(src, None, dest, image=True) == client, "different client")
                    else:
                        digest = file(path, mode, dest)
                    rows[name] = {"kind": "file", "executable": mode == 0o555, "sha256": digest}
        require(stamp(folder.lstat()) == stamp(before), "source directory changed")

    walk(root, destination, 0)
    links(rows)
    return rows


def reviewed_components(root, receipt, pending=False):
    # Reject anything outside the detached fragment before inspecting its contents.
    for subdir, names in (("", {"lib", "share"}), ("lib", {"worker"}),
                          ("share", {"locks"}),
                          ("share/locks", set() if pending else {"worker.json"})):
        folder = directory(root / subdir, 0o755 if subdir else None)
        require({child.name for child in folder.iterdir()} == names, "foreign fragment member")
    schema(receipt, "format releaseCredit plan planSha256 upstreamSha256 mirrorSha256 pristineCompilerSha256")
    plan = receipt["plan"]
    proposal(plan)
    require(sha(encode(plan) + b"\n") == pin(receipt["planSha256"]), "changed plan binding")
    require(
        receipt["format"] == "proven.worker-components.v1" and receipt["releaseCredit"] is False
        and receipt["upstreamSha256"] == SOURCE and receipt["pristineCompilerSha256"] == ORIGINAL,
        "different component lock",
    )
    base = directory(root / "lib/worker", 0o755)
    require({p.name for p in base.iterdir()} == {"engine", "upstream"}, "extra worker member")
    require(file(base / "engine", 0o555, image=True) == plan["engineSha256"], "changed engine")
    observed = inventory(base / "upstream")
    require(
        sha(encode(observed)) == receipt["mirrorSha256"]
        and observed.get(COMPILER) == {
            "kind": "file", "sha256": plan["clientSha256"], "executable": True,
        } and file(base / "upstream" / COMPILER, 0o555, image=True) == plan["clientSha256"],
        "altered compiler mirror",
    )
    observed[COMPILER]["sha256"] = ORIGINAL
    require(sha(encode(observed)) == SOURCE, "additional compiler source change")
    return plan


def mirror(sdk, inputs, plan_sha, out):
    original, plan = record(inputs / "plan.json", plan_sha)
    proposal(plan)
    require(original == encode(plan) + b"\n", "noncanonical plan")
    for artifact in ("client", "engine"):
        record(inputs / (artifact + "-build.json"), plan[artifact + "BuildSha256"])
    lock_path = sdk / "sdk.lock.json"
    _, base = record(lock_path, plan["sdkLockSha256"])
    expected = upstream(base)
    cli = absolute(sdk / "bin/proven")
    require(file(cli, 0o555) == plan["cliSha256"], "original CLI changed")
    root = fresh(out / "lib/worker")
    require(file(inputs / "engine", None, root / "engine", image=True) == plan["engineSha256"],
            "different worker engine")
    rows = inventory(
        sdk / "lib/upstream", fresh(root / "upstream"),
        (inputs / "compiler-client", plan["clientSha256"]),
    )
    require(rows == expected and sha(encode(rows)) == SOURCE, "changed upstream source")
    rows[COMPILER]["sha256"] = plan["clientSha256"]
    receipt = {
        "format": "proven.worker-components.v1",
        "releaseCredit": False,
        "pristineCompilerSha256": ORIGINAL,
        "upstreamSha256": SOURCE,
        "mirrorSha256": sha(encode(rows)),
        "plan": plan,
        "planSha256": plan_sha,
    }
    reviewed_components(out, receipt, pending=True)
    require(file(cli, 0o555) == plan["cliSha256"]
            and file(lock_path, 0o444) == plan["sdkLockSha256"], "changed base SDK")
    encoded = encode(receipt) + b"\n"
    write(out / COMPONENT_LOCK, encoded)
    require(file(out / COMPONENT_LOCK, 0o444) == sha(encoded), "changed component descriptor")
    return {"workerSha256": sha(encoded), "mirrorSha256": receipt["mirrorSha256"]}


def library(projection):
    schema(projection, "logic-sources.json logic.json proof-products.json proof-edges.json theorems.json")
    sources = projection["logic-sources.json"]
    logic = projection["logic.json"]
    products = projection["proof-products.json"]
    theorems = projection["theorems.json"]
    edges = projection["proof-edges.json"]
    require(
        sha(encode(sources)) == LOGIC_SOURCES
        and type(logic) is dict and logic.keys() == sources.keys()
        and type(products) is dict and sha(encode(sorted(products))) == PRODUCT_NAMES
        and type(theorems) is dict and sha(encode(sorted(theorems))) == THEOREM_NAMES
        and type(edges) is list and len(edges) == 179,
        "changed protected upstream projection",
    )
    for summary in logic.values():
        schema(summary, "count sha256")
        require(type(summary["count"]) is int and 0 < summary["count"] <= MAX_TREE, "logic count")
        pin(summary["sha256"])
    for path, digest in products.items():
        pin(digest)
        require((digest == EMPTY) == path.endswith(".tests.theorem"), "unexpected empty upstream product")
    for path, digest in theorems.items():
        require(products[path] == digest, "inconsistent theorem digest")
    endpoints = []
    for edge in edges:
        schema(edge, "consumer producer value")
        before, after = edge["producer"], edge["consumer"]
        require(type(before) is str and type(after) is str, "invalid upstream edge")
        expected = products.get(before) or logic.get(before)
        require(expected and encode(expected) == encode(edge["value"]), "altered producer relationship")
        endpoints.append((after, before))
    require(sha(encode(sorted(endpoints))) == EDGES, "changed upstream edge set")
    return set(products.values()) - {EMPTY}


def approved_cache(lock, plan, descriptor):
    schema(lock, "format releaseCredit workerSha256 compilerSha256 engineSha256 "
           "cacheSha256 cacheManifestSha256 upstreamProjectionSha256 coldReceiptSha256 "
           "restoreReceiptSha256 librarySha256 library")
    for name in lock:
        if name.endswith("Sha256"):
            pin(lock[name])
    require(
        lock["format"] == "proven.worker-library.v1" and lock["releaseCredit"] is False
        and lock["compilerSha256"] == plan["clientSha256"]
        and lock["engineSha256"] == plan["engineSha256"]
        and lock["coldReceiptSha256"] != lock["restoreReceiptSha256"]
        and lock["cacheSha256"] != ORIGINAL_CACHE
        and lock["upstreamProjectionSha256"] != ORIGINAL_LEDGER
        and lock["librarySha256"] != ORIGINAL_LIBRARY
        and lock["librarySha256"] == sha(encode(lock["library"])),
        "unapproved or pristine cache lineage",
    )
    needed = library(lock["library"]) | {lock["compilerSha256"]}
    schema(descriptor, "archiveSha256 files")
    files = descriptor["files"]
    require(
        descriptor["archiveSha256"] == lock["cacheSha256"] and type(files) is dict
        and 1 <= len(files) <= MAX_MEMBERS,
        "missing worker cache identity",
    )
    cas = set()
    ac = 0
    for name, digest in files.items():
        parts = PATH.fullmatch(name)
        require(parts and parts[2] == parts[3][:2], "foreign cache member")
        if parts[1] == "cas":
            require(pin(digest) == parts[3], "changed CAS digest")
            cas.add(digest)
        else:
            pin(digest)
            ac += 1
    require(
        ac > 0 and needed <= cas and not {ORIGINAL, PRIOR_ENGINE, plan["engineSha256"]} & cas,
        "missing proof products or unexpected compiler in cache",
    )
    return files


def cache_members(stream, expected, target):
    """Read plain 512-byte tar headers before trusting any variable data length."""
    prefix = "library-cache"
    parents = {prefix}
    members = {}
    for name, digest in expected.items():
        section, shard, _ = name.split("/")
        parents.update({f"{prefix}/{section}", f"{prefix}/{section}/{shard}"})
        members[f"{prefix}/{name}"] = digest
    total = 0
    while True:
        header = stream.read(512)
        require(len(header) == 512, "short cache archive")
        if header == bytes(512):
            require(stream.read(512) == bytes(512), "missing tar terminator")
            break
        item = tarfile.TarInfo.frombuf(header, "utf8", "strict")
        name = item.name
        raw_name = (name + ("/" if item.type == tarfile.DIRTYPE else "")).encode("ascii")
        require(header[:100] == raw_name.ljust(100, b"\0")
                and header[156:157] == item.type and not any(header[157:257])
                and not any(header[345:500]), "noncanonical cache header")
        require(not item.linkname and item.mode & 0o7000 == 0, "linked or privileged archive member")
        if name in parents:
            require(item.type == tarfile.DIRTYPE and item.size == 0, "invalid cache directory")
            parents.remove(name)
            if name != prefix:
                fresh(target / name.removeprefix(prefix + "/"))
        else:
            require(name in members and item.type in (tarfile.REGTYPE, tarfile.AREGTYPE)
                    and 0 <= item.size <= MEMBER, "extra, repeated or nonregular cache file")
            total += item.size
            require(total <= UNPACKED, "large cache archive")
            digest = members.pop(name)
            dest = target / name.removeprefix(prefix + "/")
            with output(dest, 0o444) as copied:
                require(transfer(stream, item.size, copied) == digest, "cache bytes disagree with manifest")
            padding = -item.size % 512
            require(stream.read(padding) == bytes(padding), "nonzero cache padding")
    suffix = stream.read(MIB + 1)
    require(not parents and not members and len(suffix) <= MIB and len(suffix) % 512 == 0
            and not any(suffix), "missing members or invalid archive suffix")


def import_cache(archive, expected_sha, files, dest):
    with source(absolute(archive), ARCHIVE) as (stream, n):
        require(transfer(stream, n) == pin(expected_sha) and not stream.read(1),
                "different compressed cache archive")
        stream.seek(0)
        with subprocess.Popen(
            ["/usr/bin/zstd", "-M128MB", "-qdc"], stdin=stream, stdout=subprocess.PIPE,
            env={"LC_ALL": "C", "PATH": "/usr/bin:/bin"}, close_fds=True,
        ) as process:
            try:
                cache_members(process.stdout, files, dest)
                require(process.wait(timeout=30) == 0, "cache decompression failed")
            finally:
                if process.poll() is None:
                    process.kill()
                    process.wait(timeout=30)
        reread(stream, n, expected_sha)
    for name, digest in files.items():
        require(file(dest / name, 0o444) == digest, "changed installed cache member")


def cache(components, inputs, lock_sha, out):
    lock_raw, lock = record(inputs / "worker-library.json", lock_sha)
    _, worker = record(components / COMPONENT_LOCK, pin(lock["workerSha256"]))
    require(file(components / COMPONENT_LOCK, 0o444) == lock["workerSha256"],
            "changed worker lock")
    plan = reviewed_components(components, worker)
    descriptor_raw, descriptor = record(inputs / "worker-cache.json", pin(lock["cacheManifestSha256"]))
    files = approved_cache(lock, plan, descriptor)
    import_cache(inputs / "library.tar.zst", lock["cacheSha256"], files, fresh(out / "lib/worker-cache"))
    write(out / "share/locks/worker-cache.json", descriptor_raw)
    write(out / "share/locks/worker-library.json", lock_raw)
    require(file(out / "share/locks/worker-library.json", 0o444) == lock_sha
            and file(out / "share/locks/worker-cache.json", 0o444) == lock["cacheManifestSha256"],
            "changed cache descriptors")
    return {
        "workerLibrarySha256": lock_sha,
        "workerCacheSha256": lock["cacheManifestSha256"],
        "archiveSha256": lock["cacheSha256"],
        "files": len(files),
    }


def stage(operation, subject, inputs, approved, fragment):
    require(operation in ("mirror", "cache"), "unknown worker staging operation")
    base = directory(subject)
    sources = directory(inputs)
    dest = Path(fragment).absolute()
    directory(dest.parent)
    require(
        base not in dest.parents and sources not in dest.parents and base != sources
        and not os.path.lexists(dest) and dest.name not in ("", ".", ".."),
        "staging requires an unused, separate output",
    )
    pin(approved)
    root = fresh(dest, 0o700)
    for name in ("lib", "share", "share/locks"):
        fresh(root / name)
    method = mirror if operation == "mirror" else cache
    report = method(base, sources, approved, root)
    return {"releaseCredit": False, "operation": operation, **report}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("operation", choices=("mirror", "cache"))
    parser.add_argument("subject", type=Path)
    parser.add_argument("inputs", type=Path)
    parser.add_argument("approval")
    parser.add_argument("fragment", type=Path)
    options = parser.parse_args()
    print(encode(stage(options.operation, options.subject, options.inputs,
                       options.approval, options.fragment)).decode())


if __name__ == "__main__":
    main()
