"""Reconcile the operator's reviewed SDK snapshot and make unsigned release inputs.

Run on the unprivileged builder. Never execute a file from the SDK or infer
the approved CLI and inventory hashes from the candidate itself.
"""

import argparse
import hashlib
import json
import os
import re
import stat
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import sbom

TARGET = "x86_64-linux-v3"
COMPILER = "lib/upstream/rattle/build/rattle"
CLI = "bin/proven"
LOCK = "sdk.lock.json"
REPOSITORY = "hculap/Proven"
WORKFLOW = REPOSITORY + "/.github/workflows/release.yml"
SHA = re.compile("[0-9a-f]{64}")
REV = re.compile("[0-9a-f]{40}")
VERSION = re.compile(r"(?:0|[1-9][0-9]{0,8})(?:\.(?:0|[1-9][0-9]{0,8})){2}")


def require(ok, message):
    if not ok:
        raise ValueError(message)


def unique(items):
    result = dict(items)
    require(len(items) == len(result), "duplicate JSON key")
    return result


def read(path):
    require(path.is_file() and not path.is_symlink(), f"expected regular file {path}")
    return json.loads(path.read_bytes(), object_pairs_hook=unique)


def write(path, data):
    raw = json.dumps(data, sort_keys=True, ensure_ascii=False, separators=(",", ":"), allow_nan=False)
    with path.open("x", encoding="utf-8") as file:
        print(raw, file=file)


def sha(path):
    with path.open("rb") as file:
        return hashlib.file_digest(file, "sha256").hexdigest()


def asset(path):
    return {"file": path.name, "bytes": path.stat().st_size, "sha256": sha(path)}


def safe_name(name):
    parts = name.split("/")
    return (
        all(part not in ("", ".", "..", ".git") for part in parts)
        and not name.startswith("-")
        and "\\" not in name
        and not any(c.isspace() or not c.isprintable() for c in name)
    )


def links(entries):
    """Only direct parents and internal links with leading ../ traversal."""
    paths = {}
    for name, row in entries.items():
        require(safe_name(name), f"nonportable member {name!r}")
        parent = name.rpartition("/")[0]
        if parent:
            require(entries.get(parent, {}).get("kind") == "directory", f"indirect parent {name}")
        kind = row["kind"]
        if kind == "file":
            require(
                set(row) == {"kind", "sha256", "executable"}
                and type(row["executable"]) is bool
                and SHA.fullmatch(row["sha256"]),
                f"invalid file metadata for {name}",
            )
        elif kind == "directory":
            require(set(row) == {"kind"}, f"invalid directory metadata for {name}")
        else:
            require(kind == "link" and set(row) == {"kind", "target"}, f"unexpected type {name}")
            components = name.split("/")[:-1]
            target = row["target"]
            while target.startswith("../"):
                require(components, f"out-of-tree link {name}")
                components.pop()
                target = target[3:]
            require(safe_name(target), f"invalid link target at {name}")
            paths[name] = "/".join(components + [target])
    for name in paths:
        path = name
        visited = set()
        while path in paths:
            require(path not in visited, f"link cycle at {name}")
            visited.add(path)
            path = paths[path]
        require(path in entries, f"unresolved link {name}")


def matching_paths(root, entries):
    require(root.is_dir() and not root.is_symlink(), "invalid staging directory")
    todo, missing = [root], set(entries)
    while todo:
        for path in todo.pop().iterdir():
            name = path.relative_to(root).as_posix()
            require(name in missing, f"unexpected SDK member {name}")
            missing.remove(name)
            row = entries[name]
            mode = path.lstat().st_mode
            require(not (mode & 0o6000), f"privileged SDK member {name}")
            if row["kind"] == "link":
                require(stat.S_ISLNK(mode) and os.readlink(path) == row["target"], f"changed link {name}")
            elif row["kind"] == "file":
                require(
                    stat.S_ISREG(mode) and bool(mode & 0o111) == row["executable"], f"changed mode {name}"
                )
            else:
                require(stat.S_ISDIR(mode), f"expected directory {name}")
                todo.append(path)
    require(not missing, f"missing SDK members {sorted(missing)[:4]}")


def layout(name, row):
    code = {"directory": "d", "link": "l", "file": "x" if row.get("executable") else "f"}[row["kind"]]
    return f"{code}\t{name}\t{row.get('target', '-')}\n".encode()


class MeasuredFile:
    def __init__(self, stream):
        self.stream = stream
        self.digest = hashlib.sha256()

    def read(self, size):
        block = self.stream.read(size)
        self.digest.update(block)
        return block


def add(tar, root, name, row):
    info = tarfile.TarInfo(name)
    # No host paths, timestamps, account names, ACLs or device files.
    if row["kind"] == "directory":
        info.type, info.mode = tarfile.DIRTYPE, 0o755
        tar.addfile(info)
    elif row["kind"] == "link":
        info.type, info.linkname, info.mode = tarfile.SYMTYPE, row["target"], 0o777
        tar.addfile(info)
    else:
        info.mode = 0o555 if row["executable"] else 0o444
        with os.fdopen(os.open(root / name, os.O_RDONLY | os.O_NOFOLLOW), "rb") as stream:
            info.size = os.fstat(stream.fileno()).st_size
            measured = MeasuredFile(stream)
            tar.addfile(info, measured)
            require(
                not stream.read(1) and measured.digest.hexdigest() == row["sha256"],
                f"payload digest mismatch for {name}",
            )


def pack(root, path, entries):
    digest = hashlib.sha256()
    with (
        path.open("xb") as output,
        subprocess.Popen(
            ["/usr/bin/zstd", "-q", "-T1", "-10", "-c"],
            stdin=subprocess.PIPE,
            stdout=output,
            env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"},
        ) as process,
    ):
        with (
            process.stdin as pipeline,
            tarfile.open(
                fileobj=pipeline, mode="w|", format=tarfile.GNU_FORMAT, encoding="utf-8", bufsize=1 << 20
            ) as tar,
        ):
            for name, row in sorted(entries.items()):
                add(tar, root, name, row)
                digest.update(layout(name, row))
        require(process.wait() == 0, "archive compression failed")
    return {**asset(path), "members": len(entries), "layoutSha256": digest.hexdigest()}


def elf(path):
    with path.open("rb") as stream:
        head = stream.read(64)
    require(
        len(head) == 64
        and head[:7] == b"\x7fELF\x02\x01\x01"
        and head[16:20] in (b"\x02\x00>\x00", b"\x03\x00>\x00")
        and head[20:24] == b"\x01\0\0\0",
        f"invalid x86-64 ELF {path}",
    )


def compatibility(root, origin):
    def value(file, pattern):
        matches = re.findall(pattern, (root / "share/locks" / file).read_text(), re.MULTILINE)
        require(len(matches) == 1, f"ambiguous {file} identity")
        return matches[0]

    require(value("pins.env", r"^RATTLE_REV=([0-9a-f]{40})$") == origin["rattleRevision"], "wrong upstream")
    require(value("pins.env", r"^BAZEL_SHA256=([0-9a-f]{64})$") == origin["bazelSha256"], "wrong Bazel")
    return {
        "sdkFormat": 1,
        "target": TARGET,
        "proven": origin["version"],
        "rattleRevision": origin["rattleRevision"],
        "anttRevision": origin["rattleRevision"],
        "bazel": value("pins.env", r"^BAZEL=([0-9.]+)$"),
        "rust": value("pins.env", r"^RUST=(nightly-\d{4}-\d{2}-\d{2})$"),
        "llvm": value("rust.txt", r"^LLVM version: ([0-9.]+)$"),
        "zig": value(
            "zig.env", r"^ZIG_URL=https://ziglang\.org/download/([0-9.]+)/zig-x86_64-linux-[0-9.]+\.tar\.xz$"
        ),
    }


def protected_inputs(root, entries, origin):
    """Reconcile the checker, upstream cache and installed project registry."""
    for path in [
        "share/checker/program", "share/checker/binding.json", "share/projects.json",
        "share/locks/acceptance.lock.json", "share/locks/library.lock.json", "share/locks/cache.json",
        "share/locks/stdlib.json", "share/locks/edges.json", "share/locks/premises.sha256",
        "share/locks/MODULE.bazel.lock", "share/locks/repositories.sha256", "share/locks/notices.sha256",
        "share/notices/ASSUMPTIONS.md", "share/notices/notices.tar.gz",
        "share/framework/runtime-tests.json", "share/framework/specs/Generality.antt",
        "share/runtime/BUILD.bazel", "share/runtime/src/lib.rt", "share/runtime/specs/Lib.antt",
        "share/runtime/proofs/Lib.antt",
    ]:
        require(entries[path]["kind"] == "file", f"missing SDK input {path}")
    checker = read(root / "share/locks/acceptance.lock.json")
    binding = read(root / "share/checker/binding.json")
    require(
        entries["share/checker/program"]["executable"]
        and entries["share/checker/program"]["sha256"] == checker["programSha256"]
        == binding["verdictSha256"] == binding["publishedSha256"] == binding["archivedSha256"]
        and entries["share/checker/binding.json"]["sha256"] == checker["bindingSha256"]
        and binding["status"] == "SUCCESS" and binding["axioms"] == []
        and binding["compilerSha256"] == checker["compilerSha256"] == origin["compilerSha256"],
        "unbound acceptance checker",
    )
    elf(root / "share/checker/program")
    library = read(root / "share/locks/library.lock.json")
    cache = read(root / "share/locks/cache.json")
    expected = {"lib/upstream-cache/" + k: {"kind": "file", "sha256": h, "executable": False}
                for k, h in cache["files"].items()}
    require(
        library["compilerSha256"] == origin["compilerSha256"]
        and library["cacheSha256"] == cache["archiveSha256"]
        and expected and expected == {k: v for k, v in entries.items()
                                     if k.startswith("lib/upstream-cache/") and v["kind"] != "directory"},
        "unbound upstream cache",
    )
    registry = read(root / "share/projects.json")
    require(
        registry["revision"] == origin["sourceRevision"] and registry["starter"] == "examples/hello"
        and registry["policies"] and all(safe_name(k) and entries["share/" + k]["kind"] == "file"
                                        for k in registry["policies"]),
        "unbound project registry",
    )

    def tree(prefix):
        return {k[len(prefix):]: v for k, v in entries.items() if k.startswith(prefix)}

    original = tree("share/" + registry["starter"] + "/")
    require("api.toml" in original and original == tree("share/templates/hello/"), "starter mismatch")


def snapshot(opts):
    root = opts.sdk
    require(root.is_dir() and not root.is_symlink(), "invalid SDK root")
    require(SHA.fullmatch(opts.sdk_lock_sha256) and SHA.fullmatch(opts.cli_sha256), "invalid external pin")
    require(not (root / LOCK).is_symlink() and sha(root / LOCK) == opts.sdk_lock_sha256, "untrusted SDK lock")
    manifest = read(root / LOCK)
    require(manifest["format"] == 1 and manifest["target"] == TARGET, "incompatible SDK")
    origin = manifest["origin"]
    require(
        VERSION.fullmatch(origin["version"])
        and REV.fullmatch(opts.source_revision)
        and origin["sourceRevision"] == opts.source_revision
        and REV.fullmatch(origin["rattleRevision"]),
        "wrong release version or revision",
    )
    entries = manifest["entries"]
    for path, digest, execute in [(LOCK, opts.sdk_lock_sha256, False), (CLI, opts.cli_sha256, True)]:
        require(path not in entries, f"duplicate identity {path}")
        entries[path] = {"kind": "file", "sha256": digest, "executable": execute}
    links(entries)
    matching_paths(root, entries)
    for path, expected, executable in [
        (COMPILER, origin["compilerSha256"], True),
        ("bin/bazel", origin["bazelSha256"], True),
        ("share/locks/compiler.lock.json", origin["bootstrapLockSha256"], False),
        ("share/locks/Cargo.lock", origin["cargoLockSha256"], False),
    ]:
        require(
            entries[path] == {"kind": "file", "sha256": expected, "executable": executable}, f"unbound {path}"
        )
    bootstrap = read(root / "share/locks/compiler.lock.json")
    require(
        bootstrap["run"] == origin["bootstrapRun"]
        and bootstrap["upstream"] == origin["rattleRevision"]
        and bootstrap["compilerSha256"] == origin["compilerSha256"],
        "inconsistent bootstrap provenance",
    )
    for path in (CLI, COMPILER, "bin/proven-prepare", "bin/bazel", "lib/zig/zig", "lib/llvm/bin/llvm-ar"):
        require(entries[path]["kind"] == "file" and entries[path]["executable"], f"missing executable {path}")
        elf(root / path)
    for path in (opts.runtime, opts.starter):
        require(
            entries[path]["kind"] == "directory"
            and any(k.startswith(path + "/") and v["kind"] == "file" for k, v in entries.items()),
            f"missing SDK payload {path}",
        )
    protected_inputs(root, entries, origin)
    return origin, entries


def identity(opts, version):
    preview = opts.preflight
    ids = [opts.run_id, opts.attempt] + ([] if preview else [opts.sequence])
    require(
        (not preview or opts.sequence is None)
        and all(type(i) is int and 0 < i <= 2**53 - 1 for i in ids)
        and re.fullmatch(r"refs/(?:heads|tags)/[A-Za-z0-9_./-]+", opts.source_ref)
        and safe_name(opts.source_ref),
        "invalid release identity",
    )
    if preview:
        return f"proven-{version}+build.{opts.run_id}-{TARGET}"
    require(opts.source_ref == f"refs/tags/sdk-v{version}-r{opts.sequence}", "wrong release tag")
    return f"proven-{version}-r{opts.sequence}-{TARGET}"


def assemble(opts):
    origin, entries = snapshot(opts)
    stem = identity(opts, origin["version"])
    require(
        opts.runtime == "share/runtime" and opts.starter == "share/templates/hello", "unsupported SDK layout"
    )
    profile = compatibility(opts.sdk, origin)
    destination = opts.output
    require(
        not destination.exists()
        and not destination.is_symlink()
        and not destination.resolve().is_relative_to(opts.sdk.resolve()),
        "expected new output outside SDK",
    )
    with tempfile.TemporaryDirectory(dir=destination.parent, prefix=".assemble-") as work:
        stage = Path(work) / "dist"
        stage.mkdir()
        notices, locks = sbom.projections(entries)
        document = sbom.document(opts.sdk, entries, origin, profile, opts.runtime, opts.starter)
        bill = stage / f"{stem}.sbom.json"
        write(bill, document)
        archive = pack(opts.sdk, stage / f"{stem}.tar.zst", entries)
        release = {
            "format": "proven.release.v1",
            "package": stem,
            "sequence": opts.sequence,
            "source": {
                "repository": REPOSITORY,
                "ref": opts.source_ref,
                "revision": opts.source_revision,
                "workflow": WORKFLOW,
                "run": opts.run_id,
                "attempt": opts.attempt,
            },
            "origin": origin,
            "compatibility": profile,
            "cliSha256": opts.cli_sha256,
            "sdkLockSha256": opts.sdk_lock_sha256,
            "runtime": opts.runtime,
            "starter": opts.starter,
            "archive": archive,
            "sbom": asset(bill),
            "notices": notices,
            "locks": locks,
        }
        if opts.preflight:
            release["format"] = "proven.preflight.v1"
            del release["sequence"]
            del release["source"]["workflow"]
        path = stage / f"{stem}.manifest.json"
        write(path, release)
        result = asset(path)
        stage.rename(destination)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("sdk", type=Path)
    parser.add_argument("output", type=Path)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--preflight", action="store_true", help="Build non-release assets without a sequence")
    mode.add_argument("--sequence", type=int)
    for name in ["run-id", "attempt"]:
        parser.add_argument("--" + name, type=int, required=True)
    for name in ["source-ref", "source-revision", "cli-sha256", "sdk-lock-sha256"]:
        parser.add_argument("--" + name, required=True)
    parser.add_argument("--runtime", default="share/runtime", type=lambda s: s.rstrip("/"))
    parser.add_argument("--starter", default="share/templates/hello", type=lambda s: s.rstrip("/"))
    try:
        options = parser.parse_args()
        result = assemble(options)
        label = "preflightManifest" if options.preflight else "unsignedManifest"
        print(json.dumps({label: result}, sort_keys=True))
    except (OSError, ValueError, TypeError, KeyError, tarfile.TarError, subprocess.SubprocessError) as error:
        print(f"Assembly failed. {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
