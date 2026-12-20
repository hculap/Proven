"""Authenticated, isolated tests of the two unrelated application profiles."""

from pathlib import Path
import shutil
import subprocess
import sys
import time
import traceback

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))
from toolchain.actions import require, sha
from toolchain.invoke import run, write
from toolchain.m0.experiment import module_files, success
from toolchain.m0.warm import read
sys.path.insert(0, str(REPO / "tests/sdk"))
import probes


def compile_program(work, folder, name):
    area = work / name
    module = area / "module"
    module.mkdir()
    inputs = folder / "generated"
    inputs.mkdir()
    app = REPO / "examples" / name
    inspector = work / "rust-build/debug/proven-inspect"
    success(run(work, folder, "generate", [
        inspector, app, app, inputs, "--profile", "general", "--phase", "generate"
    ], seconds=30, env={}))
    require(sha(inputs / "app/specs/Generality.antt") == sha(REPO / "framework/specs/Generality.antt"),
            "wrong generality proof")
    shutil.copytree(inputs / "app", module / "app")
    for path in ("src", "proofs", "specs"):
        shutil.copytree(REPO / "runtime" / path, module / "runtime" / path)
    shutil.copyfile(REPO / "runtime/BUILD.bazel", module / "runtime/BUILD.bazel")
    for path in (".bazelversion", "MODULE.bazel.lock"):
        shutil.copyfile(REPO / path, module / path)
    (module / "MODULE.bazel").write_text(
        (REPO / "MODULE.bazel").read_text().replace('path = "upstream/rattle"',
                                                  'path = "../../upstream/rattle"'))
    lock = read(REPO / "toolchain/library.lock.json")
    bazel_sha, rel = (work / "evidence/bazel.sha256").read_text().split()
    bazel = (work / rel).resolve(strict=True)
    require(bazel.is_relative_to(work / "home/.cache/bazelisk") and sha(bazel) == bazel_sha,
            "unexpected Bazel path or binary")
    caches = list((work / "home/.cache/bazel").glob("_bazel_*/cache/repos/v1"))
    require(len(caches) == 1, "ambiguous cache root")
    active = {k: module_files(module / k) for k in ("app", "runtime")}
    require(active["app"] == module_files(inputs / "app"), "wrong source")
    write(folder / "inputs.json", active)
    write(folder / "expected-tests.json", read(app / "policy/unit.json") | read(REPO / "framework/runtime-tests.json"))
    write(folder / "request.json", dict(
        workspace=str(module), home=str(area / "home"), evidence=str(folder / "link"),
        compilerSha256=lock["compilerSha256"], libraryLock=str(REPO / "toolchain/library.lock.json"),
        cacheArchiveSha256=lock["cacheSha256"], name=name, inputs=str(folder / "inputs.json"),
        tests=str(folder / "expected-tests.json"),
        tools=dict(kind="prepared", bazel=str(bazel), bazelSha256=bazel_sha,
                   upstream=str(work / "upstream/rattle"), repositoryCache=str(caches[0])),
    ))
    success(run(work, folder, "engine", [work / "engine-tests", "--ignored", "--exact",
        "engine::tests::authorized_guest", "--nocapture"], seconds=2100,
        env={"PROVEN_ENGINE_REQUEST": str(folder / "request.json")}))
    for path in (".bazelrc", "MODULE.bazel"):
        shutil.copyfile(module / path, folder / path)
    result = read(folder / "link/engine.json")
    require(result["kind"] == "BUILT" and result["tests"], "incomplete build")
    binary = folder / "link/products" / name
    digest = result["program"]["archivedSha256"]
    require(sha(binary) == digest == sha(binary.with_suffix(".verdict")), "ELF mismatch")
    binary.chmod(0o500)
    for k in active:
        require(module_files(module / k) == active[k], "source drift")
    return binary, digest


def hello(work, folder, binary, digest):
    output = folder / "stdout"
    probes.listeners(fresh=True)
    with output.open("xb") as log, (folder / "stderr").open("xb") as errors:
        process = subprocess.Popen([binary], cwd=work, env={}, start_new_session=True,
                                   stdin=subprocess.DEVNULL, stdout=log, stderr=errors)
        try:
            live = probes.await_listener(process, output, time.monotonic() + 10, True)
            require(live["sha256"] == digest and live["pid"] == process.pid, "startup")
            body, _ = probes.exchange(folder, live["port"], "hello")
            require(body == {"message": probes.HELLO}, "wrong greeting")
            document, raw = probes.exchange(folder, live["port"], "openapi.json")
            probes.validate_oas(document)
            require(raw == (folder / "generated/openapi.json").read_bytes(), "schema bytes")
            require(probes.sha(Path(f"/proc/{process.pid}/exe")) == digest and process.poll() is None, "live identity")
            write(folder / "wire.json", live | dict(status="PASS", response=body))
        finally:
            process.terminate()
            process.wait(timeout=10)
    probes.listeners(fresh=True)


def probe():
    work = Path.cwd()
    root = work / "evidence/samples"
    root.mkdir()
    run_id = (work / "evidence/run-id").read_text().strip()
    failed = []
    for name in ("hello", "echo"):
        folder = root / name
        folder.mkdir()
        try:
            binary, checksum = compile_program(work, folder, name)
            if name == "hello":
                hello(work, folder, binary, checksum)
            else:
                require(sha(REPO / "examples/echo/api.toml") == sha(REPO / "tests/general/api.toml"), "Echo fixture drift")
                success(run(work, folder, "wire", [
                    work / "validator/bin/python", "-IB", REPO / "tests/general/run.py", "--run-id", run_id,
                    "--manifest", REPO / "examples/echo/api.toml", "--openapi", folder / "generated/openapi.json",
                    "--logs", folder / "wire", "--elf", binary, "--sha256", checksum,
                ], stdout=folder / "wire.json", seconds=600, env={}))
                require(read(folder / "wire.json")["completeWireCoverage"], "wire coverage")
            require(sha(binary) == checksum, "ELF changed")
            print(name, checksum, "PASS", flush=True)
        except Exception:
            failed.append(name)
            (folder / "failure.log").write_text(traceback.format_exc())
            traceback.print_exc()
    require(not failed, f"failed samples: {failed}")


if __name__ == "__main__":
    probe()
