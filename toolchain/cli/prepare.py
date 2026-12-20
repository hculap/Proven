"""Issue one prepared CLI grant in the private, offline operator guest.

Run from out/build after the protected checkout, authenticated checker,
warm-library replay and locked Rust build. Only the operator writes here.
Never take inputs from the editable application. The outer controller owns
the accepted revision, builder image, isolation and protected status check.
"""

import hashlib
import json
import os
import re
import stat
import subprocess
import sys
import tarfile
from pathlib import Path

REPO = Path(__file__).absolute().parents[2]
WORK = REPO / "out/build"
EVIDENCE = WORK / "evidence"
CLI = "rust-build/debug/proven"
INPUTS = "toolchain/cli/inputs/"
FIXED = {
    ".bazelrc",
    ".bazelversion",
    "MODULE.bazel",
    "MODULE.bazel.lock",
    "toolchain/cycle/acceptance.lock.json",
    "tools/proven/Cargo.toml",
    "tools/proven/Cargo.lock",
    "runtime/BUILD.bazel",
}
TREES = (
    "framework/",
    "runtime/src/",
    "runtime/proofs/",
    "runtime/specs/",
    "tools/proven/src/",
    "tests/contract/",
    "tests/wire/",
    "tests/general/",
)


def require(ok, message):
    if not ok:
        raise ValueError(message)


def relative(name):
    require(
        isinstance(name, str)
        and name
        and "\\" not in name
        and all(part not in ("", ".", "..") and part.isprintable() for part in name.split("/")),
        "unsafe relative name",
    )
    return name


def direct(path, directory=False):
    mode = path.lstat().st_mode
    require(
        (stat.S_ISDIR(mode) if directory else stat.S_ISREG(mode))
        and path.resolve(strict=True) == path,
        f"indirect or special path: {path}",
    )
    return path


def sha(path):
    with direct(path).open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def read(path):
    return json.loads(direct(path).read_bytes())


def checksums(path):
    files = {}
    for line in direct(path).read_text().splitlines():
        digest, sep, key = line.partition("  ")
        require(
            sep and re.fullmatch("[0-9a-f]{64}", digest) and key not in files,
            f"bad or repeated record in {path}",
        )
        files[relative(key)] = digest
    require(files, f"empty digest map: {path}")
    return files


def snapshot(root):
    files = {}
    pending = [direct(root, True)]
    while pending:
        for path in pending.pop().iterdir():
            if path.is_dir():
                pending.append(direct(path, True))
            else:
                require(path.lstat().st_nlink == 1, f"shared input: {path}")
                files[relative(path.relative_to(root).as_posix())] = sha(path)
    require(files, f"empty tree: {root}")
    return files


def put(path, data, mode=0o400):
    with path.open("xb") as out:
        out.write(data)
        os.fchmod(out.fileno(), mode)
        out.flush()
        os.fsync(out.fileno())


def copy(src, dest, expected, mode=0o400):
    data = direct(src).read_bytes()
    require(hashlib.sha256(data).hexdigest() == expected, f"changed source: {src}")
    dest.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    direct(dest.parent, True)
    put(dest, data, mode)


def verified_cache(archive, expected, root):
    """Match every actual cache file to the authenticated cold archive.

    Stream the pinned archive read-only. Never extract it to the application
    or trust a manifest from the writable disk cache used for warm-up.
    """
    require(sha(archive) == expected, "different cold library archive")
    actual = snapshot(root)
    seen = set()
    members = {}
    with subprocess.Popen(
        ["/usr/bin/zstd", "-dqc", "--", archive],
        stdout=subprocess.PIPE,
        stdin=subprocess.DEVNULL,
        env={},
    ) as process:
        try:
            with tarfile.open(fileobj=process.stdout, mode="r|") as tar:
                for item in tar:
                    key = relative(item.name.rstrip("/"))
                    require(
                        key not in seen and key.split("/")[0] == "library-cache",
                        "unrelated or repeated cache member",
                    )
                    seen.add(key)
                    if item.isdir():
                        continue
                    require(item.isreg() and not item.issparse(), "nonregular cache member")
                    name = relative(key.removeprefix("library-cache/"))
                    require(name in actual, "missing cache file")
                    with tar.extractfile(item) as data:
                        members[name] = hashlib.file_digest(data, "sha256").hexdigest()
            while chunk := process.stdout.read(65536):
                require(not any(chunk), "unexpected library archive suffix")
            require(process.wait() == 0, "library archive decompression failed")
        finally:
            if process.poll() is None:
                process.kill()
    require(actual == members, "different upstream-only cache contents")
    return actual


def tools():
    library = read(REPO / "toolchain/library.lock.json")
    compiler = read(REPO / "toolchain/compiler.lock.json")
    for lock in ("compiler.lock.json", "library.lock.json", "pins.env"):
        require(
            sha(EVIDENCE / lock) == sha(REPO / "toolchain" / lock), f"operator lock changed: {lock}"
        )
    pins = dict(
        row.split("=", 1)
        for row in (EVIDENCE / "pins.env").read_text().splitlines()
        if row and not row.startswith("#")
    )
    upstream = direct(WORK / "upstream/rattle", True)
    require(
        compiler["upstream"] == pins["RATTLE_REV"]
        and sha(upstream / "build/rattle")
        == compiler["compilerSha256"]
        == library["compilerSha256"],
        "changed Rattle compiler",
    )
    pin = pins["BAZEL_SHA256"]
    key = f"home/.cache/bazelisk/downloads/sha256/{pin}/bin/bazel"
    bazel = WORK / key
    require(
        checksums(EVIDENCE / "bazel.sha256") == {key: pin} and sha(bazel) == pin, "unverified Bazel"
    )
    caches = list((WORK / "home/.cache/bazel").glob("_bazel_*/cache/repos/v1"))
    require(len(caches) == 1, "ambiguous Bazel repository cache")
    repositories = direct(caches[0], True)
    # The locked engine rc redirects --repo_contents_cache to each new
    # private home. Only the content-addressed downloads are shared.
    downloads = direct(repositories / "content_addressable", True)
    prefix = downloads.relative_to(WORK).as_posix() + "/"
    approved = {
        name[len(prefix) :]: digest
        for name, digest in checksums(EVIDENCE / "repository-cache.sha256").items()
        if name.startswith(prefix)
    }
    require(snapshot(downloads) == approved, "changed dependency repositories")

    reuse = read(EVIDENCE / "upstream/reuse.json")
    require(
        reuse["m0"] == library["runId"]
        and reuse["m0Receipt"] == library["receiptSha256"]
        and reuse["lockSha256"] == sha(EVIDENCE / "library.lock.json")
        and reuse["logSha256"] == sha(EVIDENCE / "upstream/spawns.json")
        and reuse["proofProducts"]
        and all(
            library["library"]["proof-products.json"].get(
                name, library["library"]["logic.json"].get(name)
            )
            == digest
            for name, digest in reuse["proofProducts"].items()
        ),
        "missing or unrelated isolated library replay",
    )
    cache = WORK / "cli-cache"
    cache_files = verified_cache(REPO / "out/stdlib/library.tar.zst", library["cacheSha256"], cache)
    return {
        "bazel": str(bazel),
        "bazelSha256": pin,
        "upstream": str(upstream),
        "repositoryCache": str(repositories),
        "cache": str(cache),
        "cacheInputs": cache_files,
        "archiveSha256": library["cacheSha256"],
    }


def checker(source, lock, compiler):
    binding = source / "binding.json"
    elf = lock["programSha256"]
    require(
        sha(binding) == lock["bindingSha256"] and sha(source / "program") == elf,
        "changed acceptance checker or binding",
    )
    evidence = read(binding)
    target = "//acceptance:acceptance"
    require(
        evidence["target"] == target
        and evidence["status"] == "SUCCESS"
        and evidence["compilerSha256"] == lock["compilerSha256"] == compiler
        and evidence["axioms"] == []
        and evidence["verdictSha256"]
        == evidence["publishedSha256"]
        == evidence["archivedSha256"]
        == elf,
        "inconsistent checker evidence",
    )
    actions = evidence["executed"]
    for phase in ("RattleBodies", "RattleTheorem", "RattleVerdict", "RattlePublish"):
        steps = [s for s in actions if s["target"] == target and s["mnemonic"] == phase]
        require(
            len(steps) == 1
            and steps[0]["cacheHit"] is False
            and steps[0]["exitCode"] == 0
            and (phase not in ("RattleVerdict", "RattlePublish") or steps[0]["sha256"] == elf),
            f"missing or mismatched checker action: {phase}",
        )
    return {"program": elf, "binding.json": lock["bindingSha256"]}


def selection(files, project):
    """The authenticated git inventory is the only file discovery input."""
    rules = f"reviews/{project}.json"
    require(INPUTS + rules in files, "untracked project review")
    require(sha(REPO / (INPUTS + rules)) == files[INPUTS + rules], "changed controller review")
    rule = read(REPO / (INPUTS + rules))
    app = project.removesuffix("-ci") if rule["b15"] else project
    baseline = f"examples/{app}"
    require(
        rule["baseline"] == baseline
        and (not rule["b15"] or project == rule["project"] + "-ci"),
        "different application baseline or acceptance role",
    )
    roots = (*TREES, baseline + "/", INPUTS)
    for name in rule.get("parents", []):
        if relative(name).startswith("examples/"):
            roots += (name + "/",)
    selected = {}
    for name in files:
        if (
            name in FIXED
            or name == "tests/__init__.py"
            or name.startswith(roots)
            or re.fullmatch(r"toolchain/[^/]+\.json", name)
        ):
            dest = relative(name.removeprefix(INPUTS))
            require(
                dest not in selected
                and not dest.startswith("checker/")
                and (name == dest or not dest.startswith((baseline + "/", "runtime/")))
                and not any(
                    part in (".git", ".env", ".secrets", "__pycache__") for part in dest.split("/")
                ),
                "unsafe or colliding bundle path",
            )
            selected[dest] = name
    require(
        FIXED.issubset(selected)
        and selected[rules] == INPUTS + rules
        and all(any(k.startswith(p) for k in selected) for p in (*TREES, baseline + "/")),
        "incomplete trusted inputs",
    )
    for field in ("reference", "claims", "tests", "mutations"):
        require(relative(rule[field]) in selected, f"missing reviewed {field}")
    return selected, rules, baseline


def assemble(area, project, tracked, checked):
    selected, rules, baseline = selection(tracked, project)
    bundle = area / "bundle"
    private = area / "private"
    app = area / "work/project"
    area.mkdir(mode=0o700)
    private.mkdir(mode=0o700)
    bundle.mkdir(mode=0o700)
    app.mkdir(mode=0o700, parents=True)
    expected = {}
    for key, name in sorted(selected.items()):
        source = REPO / name
        mode = 0o500 if source.stat().st_mode & 0o111 else 0o400
        copy(source, bundle / key, tracked[name], mode)
        expected[key] = tracked[name]
    for key, digest in checked.items():
        name = f"checker/{key}"
        copy(WORK / name, bundle / name, digest, 0o500 if key == "program" else 0o400)
        expected[name] = digest
    require(snapshot(bundle) == expected, "incorrect sealed bundle")
    reviewed = snapshot(bundle / baseline)
    for key, digest in reviewed.items():
        copy(bundle / baseline / key, app / key, digest, 0o600)
    require(snapshot(app) == reviewed, "different project copy")
    for dirpath, _, _ in os.walk(bundle, topdown=False):
        Path(dirpath).chmod(0o500)
    return {
        "application": str(app),
        "private": str(private),
        "bundle": str(bundle),
        "bundleFiles": expected,
        "rules": rules,
        "reviewed": reviewed,
    }


def prepare(project, *, slot=None):
    require(re.fullmatch(r"[a-zA-Z][a-zA-Z0-9_-]*", project), "expected one example name")
    if slot is not None:
        require(re.fullmatch(r"[a-zA-Z][a-zA-Z0-9_-]*", slot), "expected one operator slot")
    require(
        Path.cwd() == WORK
        and os.geteuid() != 0
        and os.uname().machine == "x86_64"
        and os.statvfs(REPO).f_flag & os.ST_RDONLY
        and os.environ.get("CARGO_NET_OFFLINE") == "true"
        and [
            line.split(":")[0].strip()
            for line in Path("/proc/net/dev").read_text().splitlines()[2:]
        ]
        == ["lo"],
        "expected the isolated operator guest",
    )
    os.umask(0o077)
    direct(WORK, True)
    base = WORK / "cli"
    base.mkdir(mode=0o700, exist_ok=True)
    m = direct(base, True).stat()
    area = base / (slot or project)
    require(
        m.st_uid == os.geteuid()
        and m.st_mode & 0o077 == 0
        and not area.exists()
        and not area.is_symlink(),
        "untrusted or reused setup root",
    )
    revision, run, attempt, image, version = (
        direct(EVIDENCE / "runner.txt").read_text().splitlines()
    )
    require(
        re.fullmatch("[a-f0-9]{40}", revision)
        and direct(EVIDENCE / "run-id").read_text().strip() == f"gh-{run}-{attempt}"
        and image
        and version,
        "different run or missing image identity",
    )
    image_sha = sha(EVIDENCE / "guest-image.jsonl")
    require(
        checksums(EVIDENCE / "guest-image.sha256") == {"evidence/guest-image.jsonl": image_sha},
        "different measured image",
    )
    tracked = checksums(EVIDENCE / "proven.sha256")
    for name, digest in tracked.items():
        require(sha(REPO / name) == digest, f"changed controller file: {name}")
    binary = WORK / CLI
    cli_sha = sha(binary)
    require(
        checksums(EVIDENCE / "inspect.sha256").get(CLI) == cli_sha and os.access(binary, os.X_OK),
        "unmeasured host binary",
    )
    prepared = tools()
    checked = checker(
        WORK / "checker",
        read(REPO / "toolchain/cycle/acceptance.lock.json"),
        read(REPO / "toolchain/compiler.lock.json")["compilerSha256"],
    )
    plan = assemble(area, project, tracked, checked)
    plan.update(
        schemaVersion=1,
        revision=revision,
        image=f"{image}/{version}@sha256:{image_sha}",
        cliSha256=cli_sha,
        mcp=["check", "prove", "test", "mutate"],
        timeoutSeconds=1800,
        active=True,
        prepared=prepared,
    )
    grant = area / "authority.json"
    require(sha(binary) == cli_sha, "changed host binary during setup")
    put(grant, json.dumps(plan, sort_keys=True, separators=(",", ":")).encode() + b"\n")
    pin = sha(grant)
    put(area / "authority.sha256", (pin + "\n").encode())
    area.chmod(0o500)
    return {
        "application": plan["application"],
        "authority": str(grant),
        "sha256": pin,
        "executable": str(binary),
    }


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("usage: prepare.py PROJECT")
    print(json.dumps(prepare(sys.argv[1]), sort_keys=True))
