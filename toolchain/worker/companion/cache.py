"""Archive only a freshly executed library. Cold material has no restoration grant."""

import hashlib
import os
import subprocess
import sys
import tarfile
from pathlib import Path

HERE = Path(__file__).absolute().parent
REPO = HERE.parents[2]
sys.path[:0] = [str(REPO), str(REPO / "toolchain/install-checks")]
from common import direct, fresh, hosted, read, require, sha, tree, write
from toolchain import actions
from toolchain.worker.companion import client, projection, stage

ROOT = REPO / "out/iteration"
PREFIX = "library-cache"


def join(files, log, products, compiler):
    require(type(files) is dict and 56 < len(files) <= stage.MAX_MEMBERS, "cache size")
    ac, cas = set(), set()
    for name, value in files.items():
        key = stage.PATH.fullmatch(name)
        require(key and key[2] == key[3][:2], "foreign cache file")
        stage.pin(value)
        if key[1] == "ac":
            ac.add(key[3])
        else:
            require(key[3] == value, "wrong CAS name")
            cas.add(value)
    keys = set()
    for row in actions.spawns(log):
        key = row["digest"]
        digest = stage.pin(key["hash"])
        require(key["hashFunctionName"] == "SHA256" and digest not in keys,
                "duplicate or invalid Bazel action key")
        keys.add(digest)
    require(len(keys) == 56 and keys == ac and compiler in cas
            and not ({stage.PRIOR_ENGINE, client.ticket.selection(True)["worker"]} & cas)
            and set(products.values()) - {stage.EMPTY} <= cas, "cache and spawn records disagree")
    return {"actions": len(ac), "objects": len(cas), "keysSha256": projection.digest(sorted(ac))}


def header(name, size=None):
    item = tarfile.TarInfo(name)
    if size is None:
        item.type = tarfile.DIRTYPE
        item.mode = 0o755
    else:
        item.mode = 0o444
        item.size = size
    return item


class Verified:
    def __init__(self, stream):
        self.stream = stream
        self.sha = hashlib.sha256()

    def read(self, length):
        block = self.stream.read(length)
        self.sha.update(block)
        return block


def pack(root, files, archive):
    require(not archive.exists() and not archive.is_symlink() and tree(root) == files,
            "cache changed after observer")
    parents = {PREFIX}
    for path in files:
        key = stage.PATH.fullmatch(path)
        require(key and key[2] == key[3][:2], "foreign cache key")
        parents.update({f"{PREFIX}/{key[1]}", f"{PREFIX}/{key[1]}/{key[2]}"})
    total = 0
    with archive.open("xb") as target, subprocess.Popen(
        ["/usr/bin/zstd", "-3", "-T1", "-qc"], stdin=subprocess.PIPE, stdout=target,
        env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"}, close_fds=True,
    ) as process:
        with process.stdin as sink, tarfile.open(
            mode="w|", fileobj=sink, format=tarfile.USTAR_FORMAT, bufsize=stage.MIB,
        ) as writer:
            for folder in sorted(parents):
                writer.addfile(header(folder))
            for path, digest in sorted(files.items()):
                with stage.source(root / path, stage.MEMBER) as (source, size):
                    total += size
                    require(total <= stage.UNPACKED, "cache too large")
                    data = Verified(source)
                    writer.addfile(header(f"{PREFIX}/{path}", size), data)
                    require(data.sha.hexdigest() == digest and not source.read(1),
                            "cache mutated during archival")
        require(process.wait(timeout=120) == 0, "library compression failed")
    require(archive.stat().st_size <= stage.ARCHIVE and tree(root) == files,
            "oversize or modified cache")
    return sha(archive)


def cold(root):
    evidence = direct(root / "evidence", True)
    source = direct(root / "state/cache", True)
    requests = direct(evidence / "native/broker/requests", True)
    commands = {p.name: read(direct(p, True) / "command.json") for p in requests.iterdir()}
    require(len(commands) == 2 and {(v["sequence"], v["role"], v["code"])
            for v in commands.values()} == {(1, "graph", 0), (2, "upstream", 0)},
            "not a single upstream-only build")
    build = next(k for k in commands if commands[k]["role"] == "upstream")
    entry = commands[build]
    require(entry["invocation"] == build and entry["output"] == f"/work/broker/requests/{build}/spawns.json",
            "wrong upstream record")
    path = direct(requests / build / "spawns.json")
    journal = direct(requests / build / "dispatch.json")
    require(sha(path) == entry["files"]["spawns.json"] and sha(journal) == entry["files"]["dispatch.json"],
            "unbound compiler evidence")
    folder = evidence / "commission-projection"
    ledger = projection.reconstruct(path, folder, client.CLIENT, restored=False)
    products = read(evidence / "commission-products.json")
    require(products == ledger["products"], "physical and logged output inventories differ")
    cache = read(evidence / "commission-cache.json")
    joined = join(cache, path, products, client.CLIENT)
    trial = read(evidence / "assembly.json")
    require(trial["identity"]["revision"] == hosted()["controller"]
            and trial["identity"]["runId"] == hosted()["runId"] and trial["signed"] is False
            and trial["releaseCredit"] is False, "wrong cache builder")
    out = fresh(root / "cold")
    archive = out / "library.tar.zst"
    blob = pack(source, cache, archive)
    write(evidence / "worker-cache.json", {"archiveSha256": blob, "files": cache})
    write(evidence / "commission-cold.json", {
        "format": "proven.commission-cold.v1",
        "identity": trial["identity"], "releaseCredit": False, "restored": False,
        "archiveSha256": blob,
        "workerSha256": sha(evidence / "worker-components.json"),
        "cacheManifestSha256": sha(evidence / "worker-cache.json"),
        "projectionSha256": sha(folder / "projection.json"),
        "reviewSha256": sha(evidence / "commission-review.json"),
        "dispatchSha256": sha(journal),
        "commandSha256": sha(requests / build / "command.json"),
        **joined,
    })


if __name__ == "__main__":
    os.umask(0o077)
    require(sys.argv[1:] == ["cold"] and hosted()["job"] == "commission"
            and not {"GH_TOKEN", "GITHUB_TOKEN"} & os.environ.keys(),
            "expected isolated operator run")
    cold(ROOT)
