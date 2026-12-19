"""Local, isolated Rattle diagnostics for a reviewed single crate on this ARM host.

The MIR step checks source and types. The theorem trial mirrors the pinned
bazel/dev.bzl and retains a private, untrusted developer cache. Neither step
links a program, produces a verdict, or supplies evidence to a release gate.
"""

from __future__ import annotations

import argparse
import fcntl
import hashlib
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
UP = ROOT / "out/upstream"
BASE = ROOT / "out/input"
WORK = BASE / "dev-rattle"
PIN = json.loads((ROOT / "toolchain/compiler.lock.json").read_text())
COMPILER = WORK / PIN["compilerSha256"] / "rattle"
MIB = 1024**2

# Pinned //library BUILD files, including implicit core. The interface step
# can emit layouts in the same process, as in bazel/rules.bzl::_compile.
DEPS = {
    "core": (),
    "os": ("core",),
    "access": ("core", "os"),
    "global": ("core",),
    "alloc": ("core", "global"),
    "heap": ("core", "access", "os"),
    "std": ("core", "access", "alloc", "global", "heap", "os"),
}


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def digest(path):
    require(path.is_file() and not path.is_symlink(), f"expected regular file {path}")
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def sandbox(args, mounts=(), *, timeout=180, start_qemu_only=False):
    # AnTT reserves large virtual arenas. Limit actual memory for theorem
    # trials, retaining the tighter address-space cap for frontend checks.
    trial = bool(args) and args[0] == "theorem"
    env = {"PATH": "/usr/bin:/bin"}
    scope = []
    if trial:
        env["XDG_RUNTIME_DIR"] = f"/run/user/{os.getuid()}"
        scope = [
            "/usr/bin/systemd-run",
            "--user",
            "--scope",
            "--quiet",
            "--collect",
            "--property=MemoryMax=2800M",
            "--property=MemorySwapMax=0",
            "--property=CPUQuota=200%",
        ]
    cpus = ",".join(map(str, sorted(os.sched_getaffinity(0))[-2:]))
    job = [
        *scope,
        "/usr/bin/nice",
        "-n",
        "15",
        "/usr/bin/taskset",
        "--cpu-list",
        cpus,
        "/usr/bin/prlimit",
        *([] if trial else [f"--as={2800 * MIB}"]),
        "--core=0",
        f"--fsize={256 * MIB}",
        "--",
        "/usr/bin/bwrap",
        "--unshare-all",
        "--unshare-user",
        "--disable-userns",
        "--cap-drop",
        "ALL",
        "--clearenv",
        "--die-with-parent",
        "--new-session",
        "--ro-bind",
        "/usr/bin/qemu-x86_64",
        "/qemu",
        "--ro-bind",
        "/lib/aarch64-linux-gnu",
        "/lib/aarch64-linux-gnu",
        "--symlink",
        "aarch64-linux-gnu/ld-linux-aarch64.so.1",
        "/lib/ld-linux-aarch64.so.1",
        "--proc",
        "/proc",
        "--dev",
        "/dev",
        "--size",
        str(64 * MIB),
        "--tmpfs",
        "/tmp",
        "--setenv",
        "HOME",
        "/tmp",
        "--setenv",
        "LANG",
        "C.UTF-8",
    ]
    for mode, source, target in mounts:
        job.extend([mode, str(source), target])
    if start_qemu_only:
        job += ["--chdir", "/tmp", "/qemu", "--version"]
    else:
        job += [
            "--ro-bind",
            str(COMPILER),
            "/rattle",
            "--chdir",
            "/tmp",
            "/qemu",
            "-cpu",
            "max",
            "/rattle",
            *args,
        ]
    started = time.monotonic()
    result = subprocess.run(
        job,
        stdin=subprocess.DEVNULL,
        env=env,
        timeout=timeout,
        check=False,
    )
    print(
        f"developer check exited {result.returncode} after {time.monotonic() - started:.2f}s",
        file=sys.stderr,
    )
    if result.returncode:
        raise SystemExit(
            result.returncode if result.returncode > 0 else 128 - result.returncode
        )


def compiler():
    if not COMPILER.exists():
        archive = BASE / str(PIN["run"]) / "handoff/handoff.tar"
        require(digest(archive) == PIN["handoffs"]["finish"], "wrong handoff hash")
        COMPILER.parent.mkdir(mode=0o700, exist_ok=True)
        with (
            tarfile.open(archive, "r:") as tar,
            tempfile.TemporaryDirectory(dir=WORK) as tmp,
        ):
            (member,) = tar.getmembers()
            require(member.name == "./rattle" and member.isreg(), "unexpected handoff")
            staged = Path(tmp) / "rattle"
            with tar.extractfile(member) as stream, staged.open("xb") as file:
                shutil.copyfileobj(stream, file)
            require(digest(staged) == PIN["compilerSha256"], "wrong archived compiler")
            staged.chmod(0o500)
            staged.replace(COMPILER)
    require(digest(COMPILER) == PIN["compilerSha256"], "wrong compiler hash")


def pinned_library(dest):
    """Dereference the pinned library's internal links after checking their target blobs."""
    entries = (
        subprocess.check_output(
            [
                "/usr/bin/git",
                "-C",
                UP,
                "ls-tree",
                "-r",
                "-z",
                PIN["upstream"],
                "--",
                "rattle/library",
            ],
            env={
                "PATH": "/usr/bin:/bin",
                "GIT_NO_REPLACE_OBJECTS": "1",
                "GIT_NO_LAZY_FETCH": "1",
            },
        )
        .decode()
        .split("\0")
    )
    blobs = {}
    for entry in entries[:-1]:
        mode, _, oid, name = entry.split(maxsplit=3)
        if mode == "100644":
            blobs[name] = oid
    library = UP / "rattle/library"
    for entry in entries[:-1]:
        _, _, _, name = entry.split(maxsplit=3)
        path = Path(name).relative_to("rattle/library")
        if path.parts[0] not in DEPS or path.parts[1] != "src":
            continue
        real = (library / path).resolve(strict=True)
        require(real.is_relative_to(library), f"link outside library {path}")
        data = real.read_bytes()
        blob = hashlib.sha1(f"blob {len(data)}\0".encode() + data).hexdigest()
        require(blob == blobs.get(str(real.relative_to(UP))), f"modified source {path}")
        if real != library / path:
            target = os.readlink(library / path).encode()
            require(
                hashlib.sha1(f"blob {len(target)}\0".encode() + target).hexdigest()
                == entry.split()[2],
                f"modified link {path}",
            )
        output = dest / path
        output.parent.mkdir(exist_ok=True, parents=True)
        output.write_bytes(data)


def interfaces(names, root, layouts):
    args = []
    for name in names:
        args += ["--interface", f"{root}/{name}.rti"]
    if layouts:
        for name in names:
            args += ["--codegen-interface", f"{root}/{name}.rtc"]
    return args


def warm(core_only):
    cache = COMPILER.parent / "interfaces"
    cache.mkdir(mode=0o700, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=WORK) as tmp:
        lib = Path(tmp) / "library"
        for name, deps in DEPS.items():
            if core_only and name != "core":
                break
            meta = cache / f"{name}.json"
            outputs = [f"{name}.rti", f"{name}.rtc"]
            if meta.is_file():
                require(
                    {file: digest(cache / file) for file in outputs}
                    == json.loads(meta.read_text()),
                    f"modified local {name} interfaces",
                )
                continue
            if not lib.exists():
                pinned_library(lib)
            print(f"generating {name} interfaces", file=sys.stderr)
            sandbox(
                [
                    "interface",
                    "--crate-name",
                    name,
                    "--library-crates",
                    name,
                    "--threads",
                    "1",
                    "--output",
                    f"/out/{name}.rti",
                    *interfaces(deps, "/out", True),
                    "--codegen-output",
                    f"/out/{name}.rtc",
                    f"/library/{name}/src/lib.rt",
                ],
                [("--ro-bind", lib, "/library"), ("--bind", cache, "/out")],
                timeout=600,
            )
            meta.write_text(
                json.dumps({file: digest(cache / file) for file in outputs})
            )
    return cache


def dev_args(folder):
    """Read only the dependency switches of the pinned //:program.dev launcher."""
    script = folder / "_main/program.dev"
    (line,) = [
        line
        for line in script.read_text().splitlines()
        if " theorem --threads " in line
    ]
    words = shlex.split(line)
    require(
        words[:11]
        == [
            "./../rattle+/rattle",
            "theorem",
            "--threads",
            "$(nproc)",
            "$@",
            "--untracked",
            "--output",
            "$state/theorem",
            "--trial",
            "--crate-name",
            "program",
        ]
        and words[-1] == "src/main.rt",
        "unexpected dev.bzl launcher",
    )
    pairs = words[11:-1]
    options = []
    kinds = (
        "--logic-hashes",
        "--checked-logic",
        "--logic",
        "--interface",
        "--contracts",
        "--records",
    )
    seen = {key: set() for key in kinds}
    for key, value in zip(pairs[::2], pairs[1::2], strict=True):
        require(key in kinds, f"unexpected trial option {key}")
        prefix, _, path = value.rpartition("=")
        if key == "--logic":
            require(re.fullmatch(r"[a-zA-Z0-9_]+", prefix), "unexpected logic name")
        else:
            require(path == value, "unexpected file argument")
        require(
            path.startswith(("../rattle+/", "../rattle++call_table+call_table/"))
            and ".." not in Path(path).parts[1:],
            f"unexpected dependency path {path}",
        )
        rel = path[3:]
        require((folder / rel).exists(), f"missing dependency {path}")
        require(rel not in seen[key], f"duplicate {key} {path}")
        seen[key].add(rel)
        options.extend([key, (prefix + "=" if prefix else "") + "/deps/" + rel])
    require(
        seen["--logic"]
        and seen["--logic-hashes"] == {"rattle+/bazel/logic.hashes"}
        and seen["--checked-logic"] == {"rattle+/bazel/checked_logic"},
        "wrong logic inputs",
    )
    for flag, names, suffix in (
        ("--interface", ("core", "std"), ".rti"),
        ("--contracts", DEPS, ".contracts"),
        ("--records", DEPS, ".contracts.records"),
    ):
        expected = {f"rattle+/library/{name}/{name}{suffix}" for name in names}
        require(seen[flag] == expected, f"incomplete {flag} inputs")
    for contract in seen["--contracts"]:
        require((folder / (contract + ".below")).is_file(), f"missing {contract}.below")
    return options


def import_bundle(archive, sha):
    """Import a trusted, dereferenced runfiles tar without running a generated script."""
    require(digest(archive) == sha, "wrong development bundle hash")
    dest = COMPILER.parent / sha
    with tempfile.TemporaryDirectory(dir=WORK) as tmp:
        folder = Path(tmp) / "runfiles"
        folder.mkdir()
        total = 0
        files = {}
        with tarfile.open(archive, "r|gz") as tar:
            for entry in tar:
                path = Path(entry.name)
                require(
                    not path.is_absolute() and ".." not in path.parts,
                    "unsafe archive path",
                )
                if entry.isdir():
                    continue
                require(
                    entry.isreg() and not entry.issparse(),
                    "expected dereferenced files",
                )
                require(
                    path.parts
                    and (
                        path.parts[0] == "_main" or path.parts[0].startswith("rattle+")
                    ),
                    f"unexpected runfiles repository {path}",
                )
                total += entry.size
                require(
                    total <= 1536 * MIB and len(files) < 30000,
                    "oversize development bundle",
                )
                output = folder / path
                output.parent.mkdir(exist_ok=True, parents=True)
                with tar.extractfile(entry) as stream, output.open("xb") as file:
                    shutil.copyfileobj(stream, file)
                files[str(path)] = digest(output)
        dev_args(folder)
        if not dest.exists():
            folder.rename(dest)
        reference = COMPILER.parent / "runfiles.json"
        metadata = Path(tmp) / "runfiles.json"
        metadata.write_text(json.dumps({"archive": sha, "files": files}))
        metadata.replace(reference)
        print(f"Imported {len(files)} files from {sha} for developer diagnostics.")


def application(crate, stage, trial):
    """Expose the reviewed source only. Follow proofs.bzl::antt_name for logical paths."""
    specs, proofs = [], []
    for area in ("src", "specs", "lemmas", "proofs"):
        folder = crate / area
        require(not folder.is_symlink(), f"symlinked folder {area}")
        for item in sorted(folder.rglob("*")):
            rel = item.relative_to(crate)
            require(not item.is_symlink(), f"symlink {rel}")
            if item.is_dir():
                continue
            require(
                item.is_file() and all(not p.startswith(".") for p in rel.parts),
                f"unexpected source {rel}",
            )
            require(item.stat().st_size <= 16 * MIB, f"oversize source {rel}")
            out = stage / rel
            out.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(item, out)
            if area == "src" or not trial:
                continue
            require(item.suffix == ".antt", f"unexpected proof input {rel}")
            local = item.relative_to(folder)
            if area == "proofs":
                proofs.extend(["--antt", f"{local}=/crate/{rel}"])
                if local.parts[0] in ("Impls", "Impls.antt"):
                    specs.extend(["--spec", f"../{rel}=/crate/{rel}"])
            else:
                prefix = "Lemmas/" if area == "lemmas" else ""
                specs.extend(["--spec", f"{prefix}{local}=/crate/{rel}"])
    (root,) = [
        f"/crate/src/{name}.rt"
        for name in ("main", "lib")
        if (stage / f"src/{name}.rt").is_file()
    ]
    return [*specs, *proofs, root]


def check(opts):
    trial = opts.command == "trial"
    crate = opts.crate.resolve(strict=True)
    require(
        re.fullmatch(r"[A-Za-z][A-Za-z0-9_]*", opts.name) and opts.name not in DEPS,
        "expected the crate's simple Bazel name",
    )
    key = hashlib.sha256(f"{crate}\0{opts.name}\0{opts.tests}".encode()).hexdigest()
    deps = []
    mounts = []
    reference = COMPILER.parent / "runfiles.json"
    if reference.is_file():
        pinned = json.loads(reference.read_text())
        sha = pinned["archive"]
        require(re.fullmatch("[a-f0-9]{64}", sha), "invalid runfiles identity")
        root = COMPILER.parent / sha
        for name, value in pinned["files"].items():
            require(digest(root / name) == value, f"modified trial dependency {name}")
        mounts.append(("--ro-bind", root, "/deps"))
        dev = dev_args(root)
        if trial:
            cache = COMPILER.parent / "trials" / sha / key
            cache.mkdir(parents=True, exist_ok=True)
            mounts.append(("--bind", cache, "/state"))
            deps = ["--trial", "--untracked", *dev]
            if opts.only:
                deps.extend(["--only", opts.only])
        else:
            for flag, value in zip(dev[::2], dev[1::2], strict=True):
                if flag == "--interface" and (
                    not opts.core_only or value.endswith("/core.rti")
                ):
                    deps.extend([flag, value])
    else:
        require(
            not trial, "use bundle to import the checked //:program.dev runfiles first"
        )
        mounts.append(("--ro-bind", warm(opts.core_only), "/deps"))
        deps = interfaces(
            ["core"] if opts.core_only else ["core", "std"], "/deps", False
        )
    with tempfile.TemporaryDirectory(dir=WORK) as tmp:
        source = Path(tmp)
        files = application(crate, source, trial)
        mounts.append(("--ro-bind", source, "/crate"))
        sandbox(
            [
                "theorem" if trial else "mir",
                "--crate-name",
                opts.name,
                "--threads",
                "1",
                "--output",
                "/state/theorem" if trial else "/tmp/local.rtm",
                *(["--tests"] if opts.tests else []),
                *deps,
                *files,
            ],
            mounts,
            timeout=600 if trial else 180,
        )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser(
        "prepare", help="verify the handoff and sandbox without executing Rattle"
    )
    bundle = sub.add_parser(
        "bundle", help="import reviewed //:program.dev runfiles from the same pin"
    )
    bundle.add_argument("archive", type=Path)
    bundle.add_argument("--sha256", required=True)
    for name in ("warm", "mir", "trial"):
        cmd = sub.add_parser(name)
        if name != "trial":
            cmd.add_argument("--core-only", action="store_true", help="use only core")
        else:
            cmd.add_argument("--only", metavar="PREFIX")
        if name != "warm":
            cmd.add_argument(
                "crate",
                type=Path,
                help="reviewed crate folder with src/main.rt or src/lib.rt",
            )
            cmd.add_argument("--name", required=True, help="crate name in BUILD.bazel")
            cmd.add_argument("--tests", action="store_true")
    opts = parser.parse_args()
    os.umask(0o077)
    WORK.mkdir(exist_ok=True)
    require(
        not WORK.is_symlink() and WORK.stat().st_mode & 0o077 == 0,
        "private workspace required",
    )
    print("DEVELOPER DIAGNOSTIC ONLY. No verdict or release evidence.", file=sys.stderr)
    with (WORK / "lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        require(
            shutil.disk_usage(WORK).free > 3072 * MIB, "less than 3 GiB disk headroom"
        )
        compiler()
        if opts.command == "prepare":
            with tempfile.TemporaryDirectory(dir=WORK) as tmp:
                pinned_library(Path(tmp) / "library")
            print(
                f"compiler {PIN['compilerSha256']} from {PIN['run']}", file=sys.stderr
            )
            sandbox([], start_qemu_only=True)
        elif opts.command == "bundle":
            import_bundle(opts.archive, opts.sha256)
        elif opts.command == "warm":
            warm(opts.core_only)
        else:
            check(opts)


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, tarfile.TarError, subprocess.SubprocessError) as error:
        sys.exit(f"developer check failed: {error}")
