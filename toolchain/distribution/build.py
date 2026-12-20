"""Build, seal and replay one native SDK. Requires the trusted offline guest."""

import argparse
import json
import os
import sys
import time
import tomllib
import traceback
from pathlib import Path

HERE = Path(__file__).absolute().parent
REPO = HERE.parents[1]
sys.path.insert(0, str(REPO))
from toolchain.distribution.payload import (
    copy,
    direct,
    read,
    require,
    runner,
    sha,
    snapshot,
    unique,
)
from toolchain.invoke import now, run, write

WORK = REPO / "out/build"
CRATE = REPO / "tools/proven"
SDK_TOOLS = REPO / "toolchain/sdk"
DIST = WORK / "distribution"
BUILD = DIST / "rust-build"
EVIDENCE = WORK / "evidence"
RUST = EVIDENCE / "rust"
TOOLS = EVIDENCE / "sdk"
LOGS = EVIDENCE / "distribution"
SDK = DIST / "sdk"
ASSEMBLY = DIST / "assets"
REPLAY = DIST / "replay/sdk"
COMPILER = "lib/upstream/rattle/build/rattle"
MEASURE = BUILD / "release/examples/measure"
CLI = BUILD / "release/proven"
OPERATOR = BUILD / "release/proven-prepare"
CARGO = [
    "cargo",
    "build",
    "--release",
    "--locked",
    "--offline",
    "--message-format=json-render-diagnostics",
]
PYTHON = ["/usr/bin/python3", "-IB"]
STEPS = []
VERSION = tomllib.loads((CRATE / "Cargo.toml").read_text())["package"]["version"]


def invoke(name, argv, *, cwd=WORK, stdout=None, env=None, expected=0, seconds=1200):
    result = run(cwd, LOGS, name, argv, stdout=stdout, env=env, seconds=seconds)
    STEPS.append(
        {
            "name": name,
            "elapsedSeconds": result.elapsed,
            "exit": result.code,
            "expectedExit": expected,
            "metricsSha256": sha(LOGS / (name + ".metrics.json")),
        }
    )
    require(
        not result.timed_out and result.code == expected,
        f"{name} exited {result.code}, expected {expected}",
    )
    return stdout or LOGS / (name + ".log")


def cargo_product(log, target, name, expected):
    events = [json.loads(row, object_pairs_hook=unique) for row in direct(log).read_text().splitlines()]
    require(
        events and events[-1] == {"reason": "build-finished", "success": True},
        "no completed Rust build",
    )
    found = [
        row
        for row in events
        if row["reason"] == "compiler-artifact"
        and row["target"]["name"] == name
        and row["target"]["kind"] == [target]
        and row.get("executable")
    ]
    require(
        len(found) == 1
        and found[0]["executable"] == str(expected)
        and found[0]["fresh"] is False
        and os.access(expected, os.X_OK),
        f"missing actual {name} compile",
    )
    return {"event": found[0], "sha256": sha(expected), "transcriptSha256": sha(log)}


def host_build(kind, name, binary, digest=None):
    env = {
        k: os.environ[k]
        for k in (
            "HOME",
            "PATH",
            "LC_ALL",
            "LANG",
            "TZ",
            "RUSTUP_TOOLCHAIN",
            "CARGO_NET_OFFLINE",
            "CARGO_BUILD_JOBS",
            "CARGO_INCREMENTAL",
            "CARGO_TARGET_DIR",
        )
    }
    require(
        Path(env["CARGO_TARGET_DIR"]) == BUILD
        and env["CARGO_NET_OFFLINE"] == "true"
        and not binary.exists()
        and not binary.is_symlink(),
        "unclean compiler environment",
    )
    if digest is not None:
        require(digest == sha(SDK / "sdk.lock.json"), "changed seal before CLI compilation")
        env["PROVEN_SDK_DIGEST"] = digest
    write(LOGS / (name + ".environment.json"), env)
    log = invoke(
        "compile-" + name,
        [*CARGO, "--" + kind, name],
        cwd=CRATE,
        stdout=RUST / (name + ".jsonl"),
        env=env,
    )
    product = cargo_product(log, kind, name, binary)
    product.update(
        environmentSha256=sha(LOGS / (name + ".environment.json")),
        cargoLockSha256=sha(CRATE / "Cargo.lock"),
        sdkLockSha256=digest,
    )
    if digest is not None:
        require(
            digest.encode() in direct(binary).read_bytes(),
            "CLI is missing its compiled SDK pin",
        )
    write(LOGS / (name + ".build.json"), product)
    invoke(
        "abi-" + name,
        ["readelf", "--file-header", "--dynamic", "--version-info", binary],
    )
    return product["sha256"]


def inputs():
    RUST.mkdir()
    TOOLS.mkdir()
    invoke("rust-versions", [HERE / "versions.sh"], cwd=CRATE, stdout=RUST / "versions.log")
    invoke(
        "rust-notices",
        [
            *PYTHON,
            SDK_TOOLS / "cargo_notices.py",
            WORK / "home/.cargo",
            RUST / "notices",
        ],
    )
    measure_sha = host_build("example", "measure", MEASURE)
    invoke("toolchain", [SDK_TOOLS / "stage-toolchain.sh", WORK, SDK])
    invoke(
        "components",
        [*PYTHON, SDK_TOOLS / "components.py", SDK / "lib", TOOLS / "components"],
    )
    home = DIST / "license-home"
    home.mkdir(mode=0o700)
    license_path = invoke(
        "bazel-license",
        [SDK / "bin/bazel", "--nosystem_rc", "--nohome_rc", "--batch", "license"],
        cwd=WORK / "external",
        stdout=TOOLS / "bazel-license.txt",
        env={
            "HOME": str(home),
            "PATH": "/usr/bin:/bin",
            "LC_ALL": "C.UTF-8",
            "TZ": "UTC",
        },
    )
    require(license_path.stat().st_size > 0, "missing Bazel license")
    invoke("parts", [SDK_TOOLS / "parts.sh", WORK, SDK, REPO / "out/incoming/rattle"])
    invoke("payload", [*PYTHON, HERE / "payload.py"])
    require(
        sha(MEASURE) == measure_sha and not (SDK / "bin/proven").exists(),
        "unexpected staging result",
    )
    return measure_sha


def seal(identity):
    origin = read(TOOLS / "origin.json")
    require(
        origin["sourceRevision"] == identity["revision"] and origin["version"] == VERSION,
        "wrong staged origin",
    )
    # The operator requires an external scope and review even when the SDK
    # is installed. Include its measured bytes under the CLI's immutable pin.
    operator = host_build("bin", "proven-prepare", OPERATOR)
    copy(OPERATOR, SDK / "bin/proven-prepare", operator, 0o555)
    lock = SDK / "sdk.lock.json"
    result = invoke("seal", [MEASURE, "seal", SDK, TOOLS / "origin.json"], stdout=LOGS / "seal.txt")
    digest = sha(lock)
    require(result.read_text() == digest + "\n", "seal output mismatch")
    copy(lock, LOGS / "sdk.lock.json", digest, 0o444)
    native = host_build("bin", "proven", CLI, digest)
    copy(CLI, SDK / "bin/proven", native, 0o555)
    require(
        sha(lock) == digest and sha(SDK / "bin/proven") == native,
        "changed sealed identity",
    )
    return {
        "sdkLockSha256": digest,
        "cliSha256": native,
        "operatorSha256": operator,
        "compilerSha256": origin["compilerSha256"],
    }


def measure(name, root, pins):
    require(sha(root / "bin/proven") == pins["cliSha256"], "changed CLI")
    require(sha(root / "bin/proven-prepare") == pins["operatorSha256"], "changed operator")
    checked = invoke(
        name,
        [MEASURE, "verify", root, pins["sdkLockSha256"]],
        stdout=LOGS / (name + ".txt"),
    )
    count = len(read(LOGS / "sdk.lock.json")["entries"])
    require(
        checked.read_text() == f"{pins['compilerSha256']} {count}\n",
        "incomplete SDK verification",
    )


def creation(name, root, pins, expected):
    """No grant environment, source path or rustup home supplied to this CLI."""
    require(sha(root / "bin/proven") == pins["cliSha256"], "wrong SDK CLI")
    base = DIST / name
    base.mkdir(mode=0o700)
    home, directory = base / "home", base / "projects"
    home.mkdir(mode=0o700)
    directory.mkdir(mode=0o700)
    env = {"HOME": str(home), "PATH": "/usr/bin:/bin", "LC_ALL": "C.UTF-8", "TZ": "UTC"}
    write(LOGS / (name + ".environment.json"), env)
    output = invoke(
        name,
        [root / "bin/proven", "new", "sample", "--json"],
        cwd=directory,
        env=env,
        expected=expected,
        stdout=LOGS / (name + ".json"),
    )
    reply = read(output)
    require(
        reply["command"] == "new" and reply["exit"] == expected,
        "inconsistent CLI status",
    )
    if expected:
        reason = "SDK input changed at " + COMPILER
        require(
            reply["result"] == "REJECTED"
            and len(reply["diagnostics"]) == 1
            and all(
                reply["diagnostics"][0].get(k) == v
                for k, v in {
                    "exit": 3,
                    "phase": "policy",
                    "code": "SDK_PIN",
                    "message": reason,
                }.items()
            )
            and not list(directory.iterdir()),
            "compiler substitution failed for a different reason",
        )
    else:
        require(
            reply["result"] == "CREATED"
            and not reply["diagnostics"]
            and snapshot(directory / "sample") == snapshot(root / "share/templates/hello"),
            "installed CLI returned a different starter",
        )
        from toolchain.cli.materials import inspect

        materials = inspect(directory / "sample")
        write(LOGS / "installed-materials.json", materials)


def challenge(pins, alternate):
    """Substitute one valid but different native ELF, then restore and verify."""
    compiler = SDK / COMPILER
    original = DIST / "original-compiler"
    measure("sealed", SDK, pins)
    require(
        sha(compiler) == pins["compilerSha256"] != alternate and not original.exists(),
        "bad control",
    )
    compiler.rename(original)
    try:
        copy(MEASURE, compiler, alternate, 0o555)
        require(sha(compiler) == alternate, "missing substitution")
        refusal = invoke(
            "measure-refusal",
            [MEASURE, "verify", SDK, pins["sdkLockSha256"]],
            expected=1,
        )
        require(
            "SDK input changed at " + COMPILER in refusal.read_text(),
            "incorrect measurement refusal",
        )
        creation("compiler-refusal", SDK, pins, 3)
    finally:
        original.replace(compiler)
    measure("restored", SDK, pins)
    write(
        LOGS / "substitution.json",
        {
            "original": pins["compilerSha256"],
            "substitute": alternate,
            "restored": sha(compiler),
            "cliRefusalSha256": sha(LOGS / "compiler-refusal.json"),
        },
    )


def package(identity, pins, sequence):
    if sequence is None:
        kind, option = "preflightManifest", ["--preflight"]
        stem = f"proven-{VERSION}+build.{identity['run']}-x86_64-linux-v3"
    else:
        kind, option = "unsignedManifest", ["--sequence", str(sequence)]
        stem = f"proven-{VERSION}-r{sequence}-x86_64-linux-v3"
    summary = invoke(
        "assemble",
        [
            *PYTHON,
            REPO / "release/assemble.py",
            SDK,
            ASSEMBLY,
            *option,
            "--source-ref",
            identity["ref"],
            "--source-revision",
            identity["revision"],
            "--run-id",
            str(identity["run"]),
            "--attempt",
            str(identity["attempt"]),
            "--cli-sha256",
            pins["cliSha256"],
            "--sdk-lock-sha256",
            pins["sdkLockSha256"],
        ],
        stdout=LOGS / "assembled.json",
        seconds=2400,
    )
    descriptor = read(summary)[kind]
    manifest = ASSEMBLY / (stem + ".manifest.json")
    require(
        descriptor
        == {
            "file": manifest.name,
            "sha256": sha(manifest),
            "bytes": manifest.stat().st_size,
        },
        "different archive manifest",
    )
    data = read(manifest)
    source = {
        "repository": "hculap/Proven",
        **{k: identity[k] for k in ("ref", "revision", "run", "attempt")},
    }
    if sequence is not None:
        source["workflow"] = "hculap/Proven/.github/workflows/release.yml"
    require(
        data["source"] == source
        and data["origin"] == read(TOOLS / "origin.json")
        and data["package"] == stem
        and data["cliSha256"] == pins["cliSha256"]
        and data["sdkLockSha256"] == pins["sdkLockSha256"]
        and (
            data["format"] == "proven.preflight.v1" and "sequence" not in data
            if sequence is None
            else data["format"] == "proven.release.v1" and data["sequence"] == sequence
        ),
        "wrong manifest scope",
    )
    assets = {"manifest": descriptor, "sbom": data["sbom"], "archive": data["archive"]}
    expected = {
        stem + suffix: assets[key]["sha256"]
        for key, suffix in [
            ("manifest", ".manifest.json"),
            ("sbom", ".sbom.json"),
            ("archive", ".tar.zst"),
        ]
    }
    require(
        snapshot(ASSEMBLY) == expected and {v["file"]: v["sha256"] for v in assets.values()} == expected,
        "unaccounted or renamed distribution asset",
    )
    sbom = read(ASSEMBLY / (stem + ".sbom.json"))
    components = {item["bom-ref"]: item for item in sbom["components"]}
    require(
        len(components) == len(sbom["components"])
        and sbom["bomFormat"] == "CycloneDX"
        and sbom["specVersion"] == "1.6"
        and sbom["metadata"]["component"]["version"] == VERSION,
        "invalid software bill of materials",
    )
    inventory = read(LOGS / "sdk.lock.json")["entries"]
    for key, name in {
        "checker": "share/checker/program",
        "registry": "share/projects.json",
        "rattle": COMPILER,
        "framework": "share/framework/specs/Generality.antt",
        "upstream-cache": "share/locks/cache.json",
        "cli": "bin/proven",
        "operator": "bin/proven-prepare",
    }.items():
        value = pins["cliSha256"] if key == "cli" else inventory[name]["sha256"]
        require(
            components[key]["hashes"] == [{"alg": "SHA-256", "content": value}],
            "unbound SBOM component " + key,
        )
    for key in ("manifest", "sbom"):
        asset = assets[key]
        copy(ASSEMBLY / asset["file"], LOGS / asset["file"], asset["sha256"], 0o444)
    invoke("archive-replay", [HERE / "replay.sh", manifest, descriptor["sha256"], stem])
    measure("replayed", REPLAY, pins)
    creation("create-starter", REPLAY, pins, 0)
    measure("after-creation", REPLAY, pins)
    return assets


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    modes = parser.add_subparsers(dest="mode", required=True)
    modes.add_parser("preflight")
    modes.add_parser("release").add_argument("sequence", type=int)
    args = parser.parse_args()
    sequence = getattr(args, "sequence", None)
    require(
        Path.cwd() == WORK
        and os.geteuid() != 0
        and os.uname().machine == "x86_64"
        and os.statvfs(REPO).f_flag & os.ST_RDONLY
        and os.environ.get("CARGO_NET_OFFLINE") == "true"
        and [row.split(":")[0].strip() for row in Path("/proc/net/dev").read_text().splitlines()[2:]]
        == ["lo"],
        "expected the isolated operator guest",
    )
    direct(WORK, True)
    direct(DIST / "share", True)
    LOGS.mkdir()
    started = time.monotonic_ns()
    report = {
        "started": now(),
        "mode": args.mode,
        "sequence": sequence,
        "signed": False,
        "steps": STEPS,
    }
    try:
        identity = runner(WORK)
        report["identity"] = identity
        if sequence is not None:
            require(
                0 < sequence < 2**53 and identity["ref"] == f"refs/tags/sdk-v{VERSION}-r{sequence}",
                "expected reviewed release tag",
            )
        measure_sha = inputs()
        pins = seal(identity)
        report.update(pins, measurementToolSha256=measure_sha)
        challenge(pins, measure_sha)
        report["assets"] = package(identity, pins, sequence)
        require(
            sha(MEASURE) == measure_sha and sha(CLI) == pins["cliSha256"] and runner(WORK) == identity,
            "build changed during replay",
        )
        report.update(
            status="ASSEMBLED",
            payloadSha256=sha(LOGS / "payload.json"),
            controlSha256=sha(LOGS / "substitution.json"),
        )
        print(json.dumps(report["assets"], sort_keys=True), flush=True)
    except Exception:
        report["status"] = "FAILED"
        with (LOGS / "failure.log").open("x") as log:
            traceback.print_exc(file=log)
        raise
    finally:
        report.update(elapsedNs=time.monotonic_ns() - started, ended=now())
        write(LOGS / "result.json", report)


if __name__ == "__main__":
    main()
