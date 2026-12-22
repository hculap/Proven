"""Host-only staging for an externally authorized *restoration experiment*.

No commands from an artifact are run. The controller must verify both GH
artifacts and independently replay the original cold observer before pinning
the exact authorization. This module cannot authorize a production cache.
"""
import contextlib
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import struct
import subprocess
import tarfile
import threading
import zipfile

from toolchain import actions
from toolchain.worker.companion import cache, client, projection, stage as storage
from toolchain.worker.companion.stage import encode, pin, require, schema, sha

PLAN = "4a60658ed1d538bec8b206d508a3174ca138ec7e0506d4e9baa18482df2115be"
BASE = "a1cbcf72a08ede02ea61c5d8c448b4286be343e1d1e29cf276623265ecc567a9"
SOURCE = "adc9bb228432da4aafc8f5c5cf3b06b342866744"
MIRROR = "d3e89413272ad1a6ee8acaf27ee01e58145e4c7ebfcae971e3b9b27d7a13136d"
ENGINE = client.ticket.selection(True)["worker"]
INPUTS = "ba60999043a9f63f81756dd04872c157bb5663548e99c6c255111fa77cc47188"
NAMES = {"commission": "iteration.tar.zst", "cold": "library.tar.zst"}
AUTH = "proven.worker-restore-authorization.v1"
INPUT = "proven.worker-restore-input.v1"
EVIDENCE = "iteration/evidence/"
REQUESTS = "native/broker/requests/"
UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}")
COLD_LINKS = ("workerSha256", "cacheManifestSha256", "projectionSha256",
              "reviewSha256", "dispatchSha256", "commandSha256")
RETAIN = {
    "worker.json", "assembly.json", "worker-components.json", "controls/plan.json",
    "commission-review.json", "commission-cold.json", "worker-cache.json",
    "commission-cache.json", "commission-products.json", "commission-projection/projection.json",
}


def equal(actual, expected, message):
    require(encode(actual) == encode(expected), message)


def fields(actual, expected, message):
    equal({k: actual[k] for k in expected}, expected, message)


def authorization_record(path, approval):
    raw, record = storage.record(path, approval)
    schema(record, "format releaseCredit signed mode repository workflow run attempt revision "
           "commission cold inventorySha256 assessmentSha256 coldReceiptSha256 " + " ".join(COLD_LINKS))
    fields(record, {"format": AUTH, "mode": "restore-only", "signed": False, "releaseCredit": False,
                    "repository": "hculap/Proven", "workflow": ".github/workflows/worker-commission.yml",
                    "attempt": 1}, "wrong restoration grant")
    require(raw == encode(record) + b"\n" and type(record["revision"]) is str
            and re.fullmatch("[a-f0-9]{40}", record["revision"])
            and type(record["run"]) is int and 0 < record["run"] < 2 ** 53, "invalid cold identity")
    pins = [pin(v) for k, v in record.items() if k.endswith("Sha256")]
    for role in NAMES:
        subject = record[role]
        schema(subject, "id name zipSha256 tarSha256")
        require(type(subject["id"]) is int and 0 < subject["id"] < 2 ** 53
                and subject["name"] == f"worker-{role}-1", "unexpected artifact")
        pins.extend([pin(subject["zipSha256"]), pin(subject["tarSha256"])])
    require(record["commission"]["id"] != record["cold"]["id"] and len(set(pins)) == len(pins)
            and not set(pins) & {"0" * 64, storage.EMPTY, storage.ORIGINAL_CACHE},
            "mixed or reused commissioning evidence")
    return record


def single_zip(source, length, name):
    """Bound the central directory before handing a one-member ZIP to zipfile."""
    require(length >= 98, "short input archive")
    source.seek(-22, os.SEEK_END)
    magic, disk, parent, here, count, size, offset, comment = struct.unpack("<4s4H2IH", source.read(22))
    require(magic == b"PK\x05\x06" and disk == parent == comment == 0
            and here == count == 1 and 46 < size <= 4096, "wrong ZIP directory")
    source.seek(-42, os.SEEK_END)
    if source.read(4) == b"PK\x06\x07":
        drive, position, disks = struct.unpack("<IQI", source.read(16))
        require(drive == 0 and disks == 1 and position == length - 98, "unexpected ZIP64 locator")
        source.seek(position)
        header = struct.unpack("<4sQ2H2I4Q", source.read(56))
        require(header[:2] == (b"PK\x06\x06", 44) and header[4:9] == (0, 0, 1, 1, size)
                and header[-1] + size == position and offset in (header[-1], 0xffffffff), "ZIP64 envelope")
    else:
        require(offset + size == length - 22, "extra ZIP content")
    source.seek(0)
    archive = zipfile.ZipFile(source)
    try:
        require(archive.namelist() == [name], "wrong ZIP member")
        item = archive.getinfo(name)
        mode = item.external_attr >> 16
        require(item.orig_filename == name and not item.comment and item.header_offset == 0
                and item.flag_bits & ~0x808 == 0 and item.compress_type == zipfile.ZIP_STORED
                and item.file_size == item.compress_size and 0 < item.file_size <= storage.ARCHIVE
                and stat.S_ISREG(mode) and mode & 0o7111 == 0, "irregular ZIP member")
        source.seek(0)
        header = struct.unpack("<4s5H3I2H", source.read(30))
        require(header[0] == b"PK\x03\x04" and header[2] == item.flag_bits and header[3] == 0
                and header[9] == len(name) and header[10] <= 4096
                and source.read(header[9]) == name.encode(), "invalid ZIP local header")
        end = 30 + header[9] + header[10] + item.file_size
        if item.flag_bits & 8:
            source.seek(end)
            fmt = "<4sIQQ" if archive.start_dir - end == 24 else "<4sIII"
            span = struct.calcsize(fmt)
            require(struct.unpack(fmt, source.read(span))
                    == (b"PK\x07\x08", item.CRC, item.file_size, item.file_size), "inconsistent ZIP trailer")
            end += span
        require(end == archive.start_dir, "unlisted ZIP payload")
        return archive
    except BaseException:
        archive.close()
        raise


@contextlib.contextmanager
def archive_stream(path, role, reference):
    """Stream a hash-checked compressed member through one bounded zstd process."""
    name = NAMES[role]
    with storage.source(storage.absolute(path), storage.ARCHIVE + storage.MIB) as (source, size):
        expected = pin(reference["zipSha256"])
        require(storage.transfer(source, size) == expected, "different ZIP bytes")
        with single_zip(source, size, name) as archive:
            count = archive.getinfo(name).file_size
            with archive.open(name) as packed:
                require(storage.transfer(packed, count) == pin(reference["tarSha256"])
                        and not packed.read(1), "different compressed member")
            with archive.open(name) as packed, subprocess.Popen(
                ["/usr/bin/zstd", "-M128MB", "-qdc"], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                close_fds=True, env={"LC_ALL": "C", "PATH": "/usr/bin:/bin"},
            ) as child:
                observed = []

                def feed():
                    try:
                        with child.stdin as sink:
                            observed.append(storage.transfer(packed, count, sink))
                    except Exception:
                        observed.append(None)

                thread = threading.Thread(target=feed, daemon=True)
                thread.start()
                try:
                    yield child.stdout
                    require(not child.stdout.read(1), "unexpected decompressed suffix")
                    thread.join(30)
                    require(not thread.is_alive() and child.wait(timeout=30) == 0
                            and observed == [reference["tarSha256"]], "archive changed or decompression failed")
                finally:
                    if child.poll() is None:
                        child.kill()
                        child.wait(timeout=30)
                    thread.join(30)
        storage.reread(source, size, expected)


def retain(key):
    if key in RETAIN:
        return storage.RECORD
    if key.startswith(REQUESTS):
        parts = key.removeprefix(REQUESTS).split("/")
        require(len(parts) == 2 and UUID.fullmatch(parts[0]), "invalid broker record path")
        return {"spawns.json": 256 * storage.MIB,
                "dispatch.json": 16 * storage.MIB, "command.json": storage.MIB}.get(parts[1])
    return None


def audit_members(stream, work, approved):
    """Match seal.sh's sorted, file-only, hard-dereferenced inventory.

    Only cold records needed for the data joins are materialized. The complete
    evidence and optional state are checked in order against iteration.sha256.
    """
    files = {}
    seen = 0
    digest = hashlib.sha256()
    previous = b""
    long_name = None
    sealed = False
    consumed = 0
    held = 0
    while True:
        header = stream.read(512)
        require(len(header) == 512, "short audit header")
        if header == bytes(512):
            require(stream.read(512) == bytes(512), "missing audit terminator")
            break
        require(not sealed, "audit file after seal")
        item = tarfile.TarInfo.frombuf(header, "utf-8", "surrogateescape")
        require(not item.linkname and not item.mode & 0o7000 and 0 <= item.size <= storage.MEMBER,
                "linked, privileged or oversized audit record")
        if item.type == tarfile.GNUTYPE_LONGNAME:
            require(item.name == "././@LongLink" and long_name is None and 100 < item.size <= 4096,
                    "invalid GNU long name")
            value = stream.read(item.size)
            require(len(value) == item.size and value[-1:] == b"\0" and b"\0" not in value[:-1],
                    "invalid long-name bytes")
            padding = -item.size % 512
            require(stream.read(padding) == bytes(padding), "long-name padding")
            long_name = value[:-1]
            continue
        require(item.type == tarfile.REGTYPE and header[156:157] == tarfile.REGTYPE,
                "nonregular audit record")
        raw_name = long_name or item.name.encode("utf-8")
        long_name = None
        require(header[:100] == raw_name[:100].ljust(100, b"\0") and not any(header[157:257])
                and not any(header[345:500]), "unexpected audit header")
        name = raw_name.decode("utf-8")
        consumed += item.size
        seen += 1
        require(consumed <= storage.UNPACKED and seen <= storage.MAX_TREE, "excessive audit payload")
        if name == "iteration.sha256":
            require(0 < item.size <= storage.RECORD, "empty or oversized inventory")
            inventory = work / name
            with storage.output(inventory, 0o444) as out:
                actual = storage.transfer(stream, item.size, out)
            require(actual == digest.hexdigest() == approved, "changed audit inventory")
            sealed = True
        else:
            require(name.startswith((EVIDENCE, "iteration/state/"))
                    and not set(name.split("/")) & {"", ".", ".."} and "\\" not in name
                    and all(c.isprintable() for c in name) and previous < raw_name, "invalid audit path")
            previous = raw_name
            key = name.removeprefix(EVIDENCE)
            limit = retain(key) if name.startswith(EVIDENCE) else None
            if limit:
                held += item.size
                require(item.size <= limit and held <= 512 * storage.MIB, "oversized retained record")
                dest = work / name
                dest.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
                with storage.output(dest, 0o444) as out:
                    actual = storage.transfer(stream, item.size, out)
            else:
                actual = storage.transfer(stream, item.size)
            if name.startswith(EVIDENCE):
                files[key] = actual
            digest.update(actual.encode() + b"  " + raw_name + b"\n")
        padding = -item.size % 512
        require(stream.read(padding) == bytes(padding), "nonzero audit padding")
    suffix = stream.read(storage.MIB + 1)
    require(sealed and not long_name and seen > 1 and len(suffix) <= storage.MIB
            and not len(suffix) % 512 and not any(suffix), "missing seal or extra audit data")
    return files


def record(root, manifest, name):
    return storage.record(root / name, manifest[name])[1]


def verified_build(auth, evidence, roster):
    def read(name):
        return record(evidence, roster, name)

    build, worker, plan = read("assembly.json"), read("worker.json"), read("controls/plan.json")
    key = f"gh-{auth['run']}-1"
    revision = auth["revision"]
    identity = build["identity"]
    fields(identity, {"run": auth["run"], "attempt": 1, "revision": revision, "runId": key,
                      "ref": "refs/heads/feat/proven-native",
                      "sourcesSha256": roster["builder/proven.sha256"]}, "wrong cold build")
    fields(worker, {"controller": revision, "runId": key, "job": "commission"}, "wrong cold job")
    fields(build, {"format": "proven.commission-assembly.v1", "mode": "commission",
                   "signed": False, "releaseCredit": False, "baseReceiptSha256": BASE,
                   "baseRevision": SOURCE, "planSha256": PLAN, "componentsSha256": auth["workerSha256"],
                   "compilerSha256": storage.ORIGINAL, "sdkLockSha256": roster["sdk.lock.json"]},
           "unexpected commission assembly")
    require(roster["before.json"] == roster["after.json"] and roster["original/build.json"] == BASE
            and roster["worker-components.json"] == auth["workerSha256"], "changed cold assembly")
    component = read("worker-components.json")
    approved = storage.record(Path(__file__).with_name("proposal.json"), PLAN)[1]
    storage.proposal(approved)
    equal(component, {"format": "proven.worker-components.v1", "releaseCredit": False,
                      "plan": approved, "planSha256": PLAN, "pristineCompilerSha256": storage.ORIGINAL,
                      "upstreamSha256": storage.SOURCE, "mirrorSha256": MIRROR}, "different components")
    settings = plan["workerCommission"]
    equal(settings, {"format": "proven.worker-commission.v1", "releaseCredit": False, "mode": "cold",
                     "inputsSha256": INPUTS, "componentsSha256": auth["workerSha256"],
                     "clientSha256": client.CLIENT, "engineSha256": ENGINE}, "unexpected cold plan")
    common = {"session": key, "controller": revision, "signed": False, "releaseCredit": False,
              "sdkLockSha256": roster["sdk.lock.json"], "cliSha256": pin(build["cliSha256"]),
              "workerCommission": settings}
    fields(plan, {**common, "revision": revision, "format": "proven.iteration.v1"}, "unrelated cold plan")
    review = read("commission-review.json")
    fields(review, {**common, "format": "proven.worker-commission-review.v1", "status": "OBSERVED",
                    "planSha256": roster["controls/plan.json"], "unobservedImages": [], "observedImages": 51,
                    "dispatchSha256": auth["dispatchSha256"]}, "unsuccessful cold review")
    return identity, review


def arguments(graph, key, folder):
    common = ["/sdk/bin/bazel", "--nosystem_rc", "--nohome_rc", "aquery" if graph else "build",
              "--define", "checked=off", "--lockfile_mode=error", "--jobs=4",
              "--spawn_strategy=sandboxed", "--invocation_id=" + key,
              "--build_event_json_file=" + folder + "/events.jsonl", "--disk_cache=/work/cache"]
    if graph:
        return [*common, "--include_commandline", "--include_param_files", "--output=jsonproto",
                "--output_file=" + folder + "/program.json", "deps(//app:hello)"]
    return [*common, "--execution_log_json_file=" + folder + "/spawns.json",
            "--noexecution_log_sort", "@rattle//library/std", "@rattle//bazel:checked_linux_logic"]


def commands(auth, evidence, roster, review):
    receipts = review["receipts"]
    require(type(receipts) is list and len(receipts) == 2, "wrong cold command count")
    expected = {}
    previous = None
    for sequence, (role, pair) in enumerate(zip(("graph", "upstream"), receipts), 1):
        require(type(pair) is list and len(pair) == 2 and UUID.fullmatch(pair[0]), "invalid receipt")
        key, digest = pair
        graph = role == "graph"
        name = "program.json" if graph else "spawns.json"
        files = {"events.jsonl", name, "stderr", "stdout"}
        if not graph:
            files.add("dispatch.json")
        prefix = REQUESTS + key + "/"
        folder = "/work/broker/requests/" + key
        require(prefix + "command.json" not in expected, "repeated invocation")
        meta = record(evidence, roster, prefix + "command.json")
        hashes = {k: roster[prefix + k] for k in files}
        fields(meta, {
            "sequence": sequence, "role": role, "invocation": key, "code": 0, "name": "hello",
            "previousSha256": previous, "planSha256": review["planSha256"], "inputsSha256": INPUTS,
            "cwd": "/work/module", "directory": folder, "output": folder + "/" + name,
            "metadata": folder + "/command.json", "events": folder + "/events.jsonl",
            "stdout": folder + "/stdout", "stderr": folder + "/stderr",
            "environment": {"HOME": "/work/guest/home", "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8",
                            "PATH": "/sdk/bin:/usr/bin:/bin", "TZ": "UTC"},
            "files": hashes, "argv": arguments(graph, key, folder),
        }, "not one graph followed by one cold upstream-only build")
        expected.update({prefix + k: v for k, v in hashes.items()})
        expected[prefix + "command.json"] = previous = pin(digest)
        require(review["graphSha256" if graph else "spawnsSha256"] == hashes[name],
                "different cold evidence")
    equal({k: v for k, v in roster.items() if k.startswith(REQUESTS)}, expected, "request substitution")
    require(previous == auth["commandSha256"] and hashes["dispatch.json"] == auth["dispatchSha256"],
            "unrelated upstream command")
    journal = record(evidence, roster, prefix + "dispatch.json")
    fields(journal, {"format": "proven.compiler-actions.v1", "invocation": key, "idle": {},
                     "approvalSha256": pin(review["approvalSha256"])}, "wrong dispatch session")
    rows = journal["commands"]
    reports = review["commands"]
    require(len(rows) == 51 and rows.keys() == reports.keys(), "wrong compiler census")
    for path, row in rows.items():
        report = reports[path]
        process = row["completion"]["process"]
        digest = sha(json.dumps(row, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode())
        fields(report, {"receiptSha256": digest, "process": process, "refusal": None},
               "unsuccessful dispatch receipt")
        fields(process, {"observedImage": True, "compiler": "/sdk/lib/worker/engine",
                         "compilerSha256": ENGINE}, "unobserved compiler")
        fields(row["grant"], {"project": "hello", "invocation": key, "compilerSha256": ENGINE,
                              "commandSha256": review["approvalSha256"], "planSha256": review["planSha256"],
                              "generation": None, "entered": None},
               "different compiler mode")
        fields(row["completion"], {"exit": 0, "resultSha256": None}, "failed or reused compiler action")
        require(path.startswith(projection.BIN) and path == row["primary"]
                and row["request"]["driverSha256"] == client.CLIENT, "foreign dispatch target")
    return evidence / prefix / "spawns.json"


def verify_cold(auth, work, roster):
    evidence = work / EVIDENCE
    require(RETAIN <= roster.keys(), "incomplete cold archive")
    for name, field in (
        ("worker-cache.json", "cacheManifestSha256"),
        ("commission-review.json", "reviewSha256"),
        ("commission-cold.json", "coldReceiptSha256"),
        ("commission-projection/projection.json", "projectionSha256"),
    ):
        require(roster[name] == auth[field], "cold record outside external authorization")
    identity, review = verified_build(auth, evidence, roster)
    spawns = commands(auth, evidence, roster, review)
    expected = record(evidence, roster, "commission-projection/projection.json")
    fresh = work / "projection"
    ledger = projection.reconstruct(spawns, fresh, client.CLIENT, restored=False)
    equal(ledger, expected, "different cold proof graph")
    fields(ledger, {"format": "proven.commission-ledger.v1", "releaseCredit": False, "restored": False,
                    "spawnsSha256": review["spawnsSha256"], "compilerSha256": client.CLIENT},
           "unexpected restored or foreign proof graph")
    for generated in fresh.iterdir():
        require(storage.file(generated, None) == roster["commission-projection/" + generated.name],
                "changed cold projection bytes")
    equal(ledger["products"], record(evidence, roster, "commission-products.json"),
          "inconsistent cold publication inventory")
    contents = record(evidence, roster, "commission-cache.json")
    archive = auth["cold"]["tarSha256"]
    manifest = storage.record(evidence / "worker-cache.json", auth["cacheManifestSha256"])
    equal(manifest[1], {"archiveSha256": archive, "files": contents}, "different cold cache descriptor")
    joined = cache.join(contents, spawns, ledger["products"], client.CLIENT)
    keys = {row["digest"]["hash"]: {"target": row["targetLabel"], "mnemonic": row["mnemonic"]}
            for row in actions.spawns(spawns)}
    equal(review["cacheActions"], keys, "different observed Bazel action keys")
    equal(review["inventory"], {"ac": joined["actions"], "cas": joined["objects"],
                                "products": len(ledger["products"]), "cacheSha256": sha(encode(contents)),
                                "productsSha256": sha(encode(ledger["products"]))},
          "different cache or product inventory")
    require(f"cas/{storage.ORIGINAL[:2]}/{storage.ORIGINAL}" not in contents, "pristine compiler in cold cache")
    equal(record(evidence, roster, "commission-cold.json"), {
        "format": "proven.commission-cold.v1", "identity": identity, "releaseCredit": False,
        "restored": False, "archiveSha256": archive, **{k: auth[k] for k in COLD_LINKS}, **joined,
    }, "wrong cold receipt")
    return contents, manifest[0], ledger


def stage(authorization: Path, approval: str, inputs: Path, work: Path, fragment: Path) -> dict:
    """Stage two pinned prior artifacts into an empty, detached fragment."""
    authorized = storage.absolute(authorization)
    inputs = storage.directory(inputs)
    work, fragment = Path(work).absolute(), Path(fragment).absolute()
    for path in (work, fragment):
        storage.directory(path.parent)
        require(not os.path.lexists(path) and inputs not in path.parents and path.name not in ("", ".", ".."),
                "expected fresh, detached work and output")
    require(work != fragment and {p.name for p in inputs.iterdir()} == {"worker-commission.zip", "worker-cold.zip"},
            "wrong staging locations or inputs")
    auth = authorization_record(authorized, approval)
    storage.fresh(work, 0o700)
    with archive_stream(inputs / "worker-commission.zip", "commission", auth["commission"]) as stream:
        roster = audit_members(stream, work, auth["inventorySha256"])
    files, descriptor, ledger = verify_cold(auth, work, roster)
    storage.fresh(fragment, 0o700)
    lib = storage.fresh(fragment / "lib")
    dest = storage.fresh(lib / "worker-cache")
    with archive_stream(inputs / "worker-cold.zip", "cold", auth["cold"]) as stream:
        storage.cache_members(stream, files, dest)
    for name, digest in files.items():
        require(storage.file(dest / name, 0o444) == digest, "cache changed after staging")
    require(authorization_record(authorized, approval) == auth, "changed external authorization")
    locks = storage.fresh(storage.fresh(fragment / "share") / "locks")
    common = {
        "releaseCredit": False, "workerSha256": auth["workerSha256"],
        "workerCacheSha256": auth["cacheManifestSha256"], "projectionSha256": auth["projectionSha256"],
        "archiveSha256": auth["cold"]["tarSha256"], "files": len(files),
    }
    receipt = encode({
        "format": INPUT, "mode": "restore-only", "signed": False, "restored": False,
        "authorizationSha256": approval, "authorization": auth, **common,
        "upstreamProjectionSha256": pin(ledger["upstreamProjectionSha256"]),
        "librarySha256": pin(ledger["librarySha256"]),
    }) + b"\n"
    storage.write(locks / "worker-cache.json", descriptor)
    require(storage.file(locks / "worker-cache.json", 0o444) == common["workerCacheSha256"],
            "changed detached manifest")
    storage.write(locks / "worker-restore.json", receipt)
    require(storage.file(locks / "worker-restore.json", 0o444) == sha(receipt), "changed restore input")
    return {"restoreSha256": sha(receipt), **common}
