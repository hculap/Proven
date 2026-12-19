"""Review M0 evidence independently and import only a pinned development cache.

The operator always supplies the source commit separately. The trusted lock
lives outside an application change. Cache material may accelerate upstream
actions only. A program verdict, validation and publication must still run.
"""

import argparse
import hashlib
import json
import shutil
import subprocess
import sys
import tarfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
sys.path.insert(0, str(REPO))
from toolchain import artifacts
from toolchain.actions import audit, require, sha
from toolchain.m0.receipt import manifest

WORK = Path("/home/runner/work/Proven/Proven/out/build")
PROJECTIONS = (
    "logic.json",
    "logic-sources.json",
    "proof-products.json",
    "theorems.json",
    "proof-edges.json",
)
PINS = (
    ".bazelrc",
    ".bazelversion",
    "MODULE.bazel",
    "MODULE.bazel.lock",
    "toolchain/compiler.lock.json",
    "toolchain/pins.env",
    "toolchain/premises.sha256",
    "toolchain/upstream.sha256",
    "toolchain/stdlib.json",
    "toolchain/edges.json",
)


def unpack(file, out, roots):
    """No tar links, device entries, duplicate paths or executable permission."""
    out.mkdir(exist_ok=False)
    seen = set()
    with subprocess.Popen(
        ["zstd", "-dqc", "--", file], stdout=subprocess.PIPE
    ) as decompress:
        try:
            with tarfile.open(fileobj=decompress.stdout, mode="r|") as archive:
                for item in archive:
                    rel = Path(item.name)
                    require(
                        not rel.is_absolute()
                        and ".." not in rel.parts
                        and rel.parts
                        and rel.parts[0] in roots
                        and rel not in seen,
                        "wrong or duplicate archive path",
                    )
                    seen.add(rel)
                    target = out / rel
                    if item.isdir():
                        target.mkdir(exist_ok=True, parents=True)
                    else:
                        require(
                            item.isreg() and not item.issparse(),
                            "nonregular archive entry",
                        )
                        target.parent.mkdir(exist_ok=True, parents=True)
                        with (
                            archive.extractfile(item) as src,
                            target.open("xb") as dest,
                        ):
                            shutil.copyfileobj(src, dest, length=1 << 20)
                        require(
                            target.stat().st_size == item.size,
                            "truncated archive entry",
                        )
            # Consume tar's trailing record padding. A failed zstd integrity
            # check is still a failure even after the last tar entry.
            while chunk := decompress.stdout.read(65536):
                require(not any(chunk), "unexpected data after end of archive")
            require(decompress.wait() == 0, "archive decompression failed")
        finally:
            decompress.stdout.close()
            if decompress.poll() is None:
                decompress.kill()
    require({p.parts[0] for p in seen} == set(roots), "missing archive component")


def checked_files(folder):
    expected = manifest(folder / "evidence")
    found = {}
    for row in (folder / "checksums.txt").read_text().splitlines():
        digest, name = row.split("  ", 1)
        require(
            name.startswith("evidence/") and name not in found, "invalid manifest path"
        )
        found[name] = digest
    require(
        {"evidence/" + p: v for p, v in expected.items()} == found,
        "M0 archive checksum mismatch",
    )
    return expected


def canonical_digest(value):
    return hashlib.sha256(
        json.dumps(value, separators=(",", ":"), sort_keys=True).encode()
    ).hexdigest()


def read(path):
    require(
        not path.is_symlink() and path.is_file(),
        "missing or indirect record " + str(path),
    )
    return json.loads(path.read_bytes())


def controller_inputs():
    return {f: sha(REPO / f) for f in PINS}


def inspect(folder, upstream, info):
    files = checked_files(folder)
    e = folder / "evidence"
    run_id = "gh-{}-{}".format(info["run"], info["attempt"])
    require(
        (e / "runner.txt").read_text().splitlines()[:3]
        == [info["commit"], str(info["run"]), str(info["attempt"])],
        "unexpected source",
    )
    require((e / "run-id").read_text().strip() == run_id, "stale controller ID")
    compiler = read(REPO / "toolchain/compiler.lock.json")
    require(read(e / "compiler.lock.json") == compiler, "compiler lock drift")
    require(compiler["upstream"] == artifacts.UPSTREAM, "upstream drift")
    require((e / "controller-status.log").read_bytes() == b"", "controller changed")
    for filename, digest in controller_inputs().items():
        require(
            artifacts.read_sum(e, "proven.sha256", filename) == digest,
            "controller input drift: " + filename,
        )
    for name in ("tools", "network-tests", "network-probe", "proof"):
        record = read(e / name / "identity.json")
        require(
            record
            == {
                "phase": name,
                "runId": run_id,
                "compiler": compiler["compilerSha256"],
                "toolsReceipt": None if name == "tools" else files["tools.json"],
            },
            "mixed step receipt: " + name,
        )
        expect = "OBSERVED" if name == "proof" else "PASS"
        require(
            (e / name / "status").read_text().strip() == expect,
            "failed M0 step " + name,
        )
    require(
        files["tools.json"]
        == artifacts.read_sum(e, "tools.sha256", "evidence/tools.json"),
        "receipt mismatch",
    )
    receipt = read(e / "tools.json")
    require(
        receipt["runId"] == run_id
        and receipt["compilerSha256"] == compiler["compilerSha256"],
        "unrelated compiler or run",
    )
    require(receipt["tools"] == manifest(e / "tools"), "unsealed tools evidence")
    require(
        all(files[key] == digest for key, digest in receipt["inputs"].items()),
        "stale tools inputs",
    )
    git = subprocess.check_output(
        ["git", "-C", upstream, "rev-parse", "HEAD"], text=True
    ).strip()
    require(git == artifacts.UPSTREAM, "wrong detached checkout")
    subprocess.run(["git", "-C", upstream, "diff", "--exit-code", "HEAD"], check=True)
    require((e / "tools/cat/output").read_bytes() == b"hello\n", "cat did not echo")
    for identity, path, label in [
        ("tools/outside", upstream / "rattle/tests/outside", "//:program"),
        ("network-probe/tcp", HERE, "//tcp:tcp_probe"),
        ("proof/positive", HERE, "//numeric:proof_probe"),
    ]:
        bundle = e / identity
        binding = audit(
            path,
            bundle,
            label,
            compiler["compilerSha256"],
            original=(WORK / "external", WORK / "evidence" / identity),
        )
        require(
            binding == read(bundle / "binding.json"),
            "independent replay mismatch for " + label,
        )
        if label == "//:program":
            require(
                receipt["externalSha256"] == binding["archivedSha256"]
                and receipt["bazelInvocation"] == binding["invocationId"],
                "different external executable",
            )
    projection = {key: read(e / "tools/library" / key) for key in PROJECTIONS}
    return {
        "compilerSha256": compiler["compilerSha256"],
        "provenInputs": controller_inputs(),
        "runId": run_id,
        "receiptSha256": files["tools.json"],
        "checksumsSha256": sha(folder / "checksums.txt"),
        "cacheSha256": artifacts.read_sum(e, "library.sha256", "library.tar.zst"),
        "library": projection,
        "librarySha256": canonical_digest(projection),
    }


def identity(run, commit):
    info = artifacts.run_info(run, commit, "m0")
    require(info["branch"] == "feat/proven-native", "unexpected controller branch")
    return info


def capture(args):
    info = identity(args.run, args.commit)
    target = args.directory
    data = artifacts.lookup(args.run, "m0-" + str(info["attempt"]))
    cache = artifacts.lookup(args.run, "library-" + str(info["attempt"]))
    artifacts.download(data, target / "original")
    archive = target / "original/m0.tar.zst"
    unpack(archive, target / "review", ("evidence", "checksums.txt"))
    result = inspect(target / "review", args.upstream, info)
    print(
        json.dumps(
            {
                **info,
                **result,
                "measurement": data,
                "artifact": cache,
                "evidenceSha256": sha(archive),
            },
            sort_keys=True,
            indent=2,
        )
    )


def fetch(args):
    item = read(args.lock)
    info = identity(item["run"], item["commit"])
    require(
        all(item[key] == value for key, value in info.items()), "different M0 workflow"
    )
    require(controller_inputs() == item["provenInputs"], "stale library lock")
    require(
        read(REPO / "toolchain/compiler.lock.json")["compilerSha256"]
        == item["compilerSha256"],
        "unrelated compiler",
    )
    require(
        canonical_digest(item["library"]) == item["librarySha256"],
        "different proof products",
    )
    artifact = artifacts.lookup(item["run"], "library-" + str(info["attempt"]))
    require(artifact == item["artifact"], "different cache artifact")
    artifacts.download(artifact, args.directory)
    archive = args.directory / "library.tar.zst"
    require(sha(archive) == item["cacheSha256"], "archive differs from M0 measurement")
    unpack(archive, args.directory / "ready", ("library-cache",))
    print("Authenticated upstream-only cache from", item["runId"], item["cacheSha256"])


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    modes = cli.add_subparsers(required=True)
    pin = modes.add_parser("capture")
    pin.add_argument("run", type=int)
    pin.add_argument("commit")
    pin.add_argument("directory", type=Path)
    pin.add_argument("--upstream", type=Path, default=REPO / "out/upstream")
    pin.set_defaults(fn=capture)
    get = modes.add_parser("fetch")
    get.add_argument("lock", type=Path)
    get.add_argument("directory", type=Path)
    get.set_defaults(fn=fetch)
    args = cli.parse_args()
    args.fn(args)
