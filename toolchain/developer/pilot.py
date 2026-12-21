"""Disposable, unsigned engineering exercise against authenticated R8 dependencies."""

import json
import os
import re
import shutil
import subprocess
import sys
import tomllib
from pathlib import Path
from types import SimpleNamespace

HERE = Path(__file__).absolute().parent
REPO = HERE.parents[1]
CHECKS = REPO / "toolchain/install-checks"
sys.path[:0] = [str(REPO), str(CHECKS), str(CHECKS / "decision")]

import measure
import ticket
from common import (
    capture,
    checksum,
    digest,
    direct,
    fresh,
    hosted,
    parse,
    read,
    require,
    sha,
    tree,
    write,
)

from toolchain.distribution import build
from toolchain.trials import release_import as release

ROOT = REPO / "out/developer-pilot"
ORIGINAL = ROOT / "original"
SIGNED = ORIGINAL / "evidence"
EVIDENCE = ROOT / "evidence"
VIEW = ROOT / "unsigned"
DESCRIPTOR = REPO / "docs/evidence/sdk-r8/descriptor.json"
DESCRIPTOR_PIN = "eaafe72ff54eca6f9be726e9ef308f1774b134fa1ce623493ba1dd6025c60704"
R8 = "7dde37421827058d57ae24aa291c838d573a4dab"
R9_VERSION = "0.1.8"
OLD_CARGO = "5647e688a5bfb3c9d0978a560f84b72cbf0e4483b0031968ac40f5b89c7618d7"
CARGO = "share/locks/Cargo.lock"
LOCK = "sdk.lock.json"
CLI = "bin/proven"
MARKER = HERE / "pilot.txt"
GUEST = REPO / "tests/sdk/developer/guest.sh"
FIXTURE = REPO / "toolchain/cli/hello-control.json"
SUITES = ("checks", "dev", "background", "strict")
EXCLUSION = {"signed": False, "releaseCredit": False, "scope": "engineering-only"}


def selection(raw):
    match = re.fullmatch(
        rb"(checks|dev|background|strict|all) ([1-9][0-9]{0,8})\n", raw
    )
    require(match, "expected exactly one suite and a positive pilot number")
    return {"suite": match[1].decode(), "number": int(match[2])}


def dependencies(manifest, cargo):
    package = tomllib.loads(manifest.decode())["package"]
    roots = [p for p in tomllib.loads(cargo.decode())["package"] if "source" not in p]
    require(
        package["version"] == R9_VERSION
        and package["name"] == "proven"
        and len(roots) == 1
        and roots[0]["version"] == R9_VERSION
        and roots[0]["name"] == "proven"
        and digest(cargo) != OLD_CARGO,
        "expected the reviewed 0.1.8 Cargo package and its own dependency lock",
    )
    return {
        "version": R9_VERSION,
        "cargoTomlSha256": digest(manifest),
        "cargoLockSha256": digest(cargo),
    }


def config():
    sdk = ticket.descriptor(direct(DESCRIPTOR).read_bytes(), DESCRIPTOR_PIN)
    require(
        sdk["identity"]["revision"] == R8
        and sdk["release"]["tag"] == "sdk-v0.1.7-r8"
        and sdk["fixtureSha256"] == sha(FIXTURE),
        "different authenticated predecessor",
    )
    revision = (
        subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=REPO).decode().strip()
    )
    require(
        revision == (build.EVIDENCE / "runner.txt").read_text().splitlines()[0]
        and subprocess.check_output(["git", "status", "--porcelain"], cwd=REPO) == b"",
        "unreviewed or modified pilot checkout",
    )
    subprocess.run(
        ["sha256sum", "--strict", "--quiet", "-c", build.EVIDENCE / "proven.sha256"],
        cwd=REPO,
        check=True,
    )
    return {
        **EXCLUSION,
        **selection(direct(MARKER).read_bytes()),
        **dependencies(
            direct(build.CRATE / "Cargo.toml").read_bytes(),
            direct(build.CRATE / "Cargo.lock").read_bytes(),
        ),
        "format": "proven.developer.pilot.v1",
        "source": revision,
        "sourceTree": subprocess.check_output(
            ["git", "rev-parse", "HEAD^{tree}"], cwd=REPO
        )
        .decode()
        .strip(),
        "sourcesSha256": sha(build.EVIDENCE / "proven.sha256"),
        "sdkSha256": DESCRIPTOR_PIN,
        "sdk": sdk,
    }


def rust_bytes(doc):
    # Preserve the order of every serde struct and BTreeMap from the signed
    # Rust projection. A sorted JSON rewrite would change its representation.
    return (
        json.dumps(
            doc, separators=(",", ":"), ensure_ascii=False, allow_nan=False
        ).encode()
        + b"\n"
    )


def derive(raw, sdk, cargo_pin):
    require(digest(raw) == sdk["sdkLockSha256"], "unsigned or stale base lock")
    old = parse(raw)
    origin = old["origin"]
    rows = old["entries"]
    require(
        rust_bytes(old) == raw
        and origin["version"] == "0.1.7"
        and origin["sourceRevision"] == R8
        and origin["cargoLockSha256"] == OLD_CARGO != checksum(cargo_pin)
        and origin["compilerSha256"] == sdk["compilerSha256"]
        and rows[CARGO] == {"kind": "file", "sha256": OLD_CARGO, "executable": False}
        and LOCK not in rows
        and CLI not in rows,
        "different base serialization, cargo, toolchain or version",
    )
    origin["version"] = R9_VERSION
    origin["cargoLockSha256"] = cargo_pin
    rows[CARGO]["sha256"] = cargo_pin
    return rust_bytes(old)


def projected(doc):
    return derive(
        direct(SIGNED / LOCK).read_bytes(),
        doc["sdk"],
        doc["cargoLockSha256"],
    )


def fetch(doc, worker):
    fresh(ROOT)
    fresh(ORIGINAL)
    fresh(SIGNED)
    fresh(EVIDENCE)
    write(EVIDENCE / "pilot.json", doc)
    write(EVIDENCE / "worker.json", worker)
    for name in ("Cargo.toml", "Cargo.lock"):
        shutil.copyfile(build.CRATE / name, EVIDENCE / name)
    shutil.copyfile(DESCRIPTOR, EVIDENCE / "descriptor.json")
    release.fetch(doc, ORIGINAL, SIGNED)


def install(doc):
    sdk, _, before = release.install(doc, ORIGINAL, SIGNED)
    require(sha(sdk / CARGO) == OLD_CARGO, "wrong installed Cargo.lock")
    raw = projected(doc)
    fresh(build.DIST)
    fresh(build.SDK)
    for path in (build.SDK / LOCK, EVIDENCE / LOCK):
        release.write_once(path, raw)
    record = {
        **EXCLUSION,
        "source": doc["source"],
        "before": before,
        "sdkLockSha256": digest(raw),
        "cargoLockSha256": doc["cargoLockSha256"],
        "version": R9_VERSION,
    }
    write(EVIDENCE / "derived.json", record)
    print(
        "Projected pilot lock", digest(raw), "from", before["sdkLockSha256"], flush=True
    )


def compile_host(doc):
    require(
        Path.cwd() == build.WORK
        and os.geteuid()
        and "NoNewPrivs:\t1" in Path("/proc/self/status").read_text()
        and os.statvfs(REPO).f_flag & os.ST_RDONLY
        and os.environ["CARGO_NET_OFFLINE"] == "true"
        and not build.BUILD.exists(),
        "expected an isolated fresh offline compilation",
    )
    pin = digest(projected(doc))
    require(
        sha(build.SDK / LOCK) == sha(EVIDENCE / LOCK) == pin
        and read(EVIDENCE / "derived.json")["sdkLockSha256"] == pin,
        "pilot lock changed before compilation",
    )
    fresh(build.RUST)
    fresh(build.LOGS)
    build.invoke(
        "rust-versions",
        [build.HERE / "versions.sh"],
        cwd=build.CRATE,
        stdout=build.RUST / "versions.log",
    )
    compiled = build.host_build("bin", "proven", build.CLI, pin)
    require(compiled == compiler_receipt(doc, pin), "wrong compiled CLI")
    print("Pilot CLI", compiled, "version", R9_VERSION, "at", doc["source"], flush=True)


def compiler_receipt(doc, pin):
    product = read(build.LOGS / "proven.build.json")
    log = build.RUST / "proven.jsonl"
    actual = build.cargo_product(log, "bin", "proven", build.CLI)
    env = read(build.LOGS / "proven.environment.json", product["environmentSha256"])
    require(
        product["cargoLockSha256"]
        == doc["cargoLockSha256"]
        == sha(EVIDENCE / "Cargo.lock")
        and product["sdkLockSha256"] == env["PROVEN_SDK_DIGEST"] == pin
        and env["CARGO_NET_OFFLINE"] == "true"
        and all(product[k] == v for k, v in actual.items())
        and actual["event"]["package_id"] == f"path+{build.CRATE.as_uri()}#{R9_VERSION}"
        and actual["event"]["target"]["src_path"]
        == str(build.CRATE / "src/bin/proven.rs")
        and actual["sha256"] != doc["sdk"]["cliSha256"]
        and pin.encode() in direct(build.CLI).read_bytes(),
        "missing actual 0.1.8 CLI compilation or lock binding",
    )
    return actual["sha256"]


def overlay(original, view, replacements):
    """Replace exactly three regular files in an independent scratch copy."""
    require(
        not original.is_relative_to(view)
        and not view.is_relative_to(original)
        and replacements.keys() == {CLI, LOCK, CARGO},
        "overlapping or unauthorized SDK overlay",
    )
    direct(original, True)
    direct(view.parent, True)
    shutil.copytree(original, view, symlinks=True)
    result = {}
    for key, (src, before, after) in replacements.items():
        target = direct(view / key)
        require(
            target.stat().st_nlink == 1
            and sha(target) == sha(original / key) == before != after == sha(src),
            "unexpected overlay preimage or replacement " + key,
        )
        temporary = target.parent / ".pilot-replacement"
        with temporary.open("xb") as stream:
            stream.write(direct(src).read_bytes())
        temporary.chmod(0o555 if key == CLI else 0o444)
        os.replace(temporary, target)
        require(
            sha(target) == after and sha(original / key) == before, "changed overlay"
        )
        result[key] = {"before": before, "after": after}
    return result


def exercise(doc, worker):
    sdk = doc["sdk"]
    base = read(SIGNED / "manifest.json", sdk["release"]["manifestSha256"])
    require(base["package"] == "proven-0.1.7-r8-x86_64-linux-v3", "wrong predecessor")
    original = ORIGINAL / "prefix/releases" / base["package"] / "sdk"
    raw = projected(doc)
    pin = digest(raw)
    cli = compiler_receipt(doc, pin)
    original_before = read(SIGNED / "before.json")
    require(
        release.package.inspect(original, base, SIGNED / LOCK) == original_before,
        "signed installation changed",
    )
    changed = overlay(
        original,
        VIEW,
        {
            CLI: (build.CLI, sdk["cliSha256"], cli),
            LOCK: (EVIDENCE / LOCK, sdk["sdkLockSha256"], pin),
            CARGO: (EVIDENCE / "Cargo.lock", OLD_CARGO, doc["cargoLockSha256"]),
        },
    )
    # This inventory is deliberately incomplete as a distribution manifest.
    # Reuse the full path, digest, mode, closed set and link checks only.
    expected = {
        **EXCLUSION,
        "format": "proven.developer.unsigned-inventory.v1",
        "source": base["source"],
        "cliSource": doc["source"],
        "cliSha256": cli,
        "sdkLockSha256": pin,
        "origin": parse(raw)["origin"],
        "locks": {**base["locks"], CARGO: doc["cargoLockSha256"]},
        "archive": {"members": base["archive"]["members"]},
        "notices": base["notices"],
        "replacements": changed,
    }
    inventory_pin = write(EVIDENCE / "unsigned-inventory.json", expected)
    before = release.package.inspect(VIEW, expected, EVIDENCE / LOCK)
    write(EVIDENCE / "before.json", before)
    args = SimpleNamespace(
        out=EVIDENCE,
        session=worker["runId"],
        fixture=FIXTURE,
        fixture_sha256=sdk["fixtureSha256"],
        operator=None,
        operator_sha256=None,
    )
    measure.prepare(args, VIEW, expected)
    controls = EVIDENCE / "controls"
    plan_pin = sha(controls / "plan.json")
    state = fresh(ROOT / "state")
    fresh(state / "tmp")
    raw_output = fresh(EVIDENCE / "result")
    try:
        process = capture(
            EVIDENCE,
            "guest",
            [
                "/bin/bash",
                "-p",
                GUEST,
                VIEW,
                controls,
                state,
                raw_output,
                doc["suite"],
                plan_pin,
            ],
            markers=True,
            allow=(0, 5, 6),
        )
    finally:
        after = release.package.inspect(VIEW, expected, EVIDENCE / LOCK)
        original_after = release.package.inspect(original, base, SIGNED / LOCK)
        write(EVIDENCE / "after.json", after)
        write(SIGNED / "after.json", original_after)
        require(
            after == before
            and original_after == original_before
            and sha(EVIDENCE / "unsigned-inventory.json") == inventory_pin
            and tree(controls) == read(EVIDENCE / "controls.json")
            and sha(controls / "plan.json") == plan_pin
            and config() == doc,
            "changed pilot, signed installation, grant or source",
        )
    result = {
        **EXCLUSION,
        "format": "proven.developer.pilot-result.v1",
        "source": doc["source"],
        "authenticatedBaseSha256": DESCRIPTOR_PIN,
        "pilotInventorySha256": inventory_pin,
        "planSha256": plan_pin,
        "worker": worker,
        "suite": doc["suite"],
        "process": process,
        "sessions": {},
    }
    suites = SUITES if doc["suite"] == "all" else (doc["suite"],)
    for name in suites:
        path = (
            raw_output / name if doc["suite"] == "all" else raw_output
        ) / "session.json"
        if path.is_file():
            record = read(path)
            require(
                record["suite"] == name and record["planSha256"] == plan_pin,
                "mixed observation",
            )
            result["sessions"][name] = {"status": record["status"], "sha256": sha(path)}
    write(EVIDENCE / "summary.json", result)
    print("Engineering only", result["sessions"], flush=True)
    if process["exit"] == 0:
        require(
            result["sessions"].keys() == set(suites)
            and all(x["status"] == "OBSERVED" for x in result["sessions"].values()),
            "missing or incomplete observation",
        )
    return process["exit"]


def main(action):
    doc = config()
    if action != "fetch":
        require(
            "GH_TOKEN" not in os.environ
            and "GITHUB_TOKEN" not in os.environ
            and read(EVIDENCE / "pilot.json") == doc,
            "unexpected credential or changed engineering source",
        )
    if action == "compile":
        return compile_host(doc)
    worker = hosted()
    require(
        worker["controller"] == doc["source"]
        and worker["job"] == "pilot"
        and os.environ["GITHUB_REPOSITORY"] == "hculap/Proven"
        and os.environ["GITHUB_REPOSITORY_ID"] == "1503483368"
        and os.environ["GITHUB_REPOSITORY_OWNER_ID"] == "2321124"
        and os.environ["GITHUB_EVENT_NAME"] == "push"
        and os.environ["GITHUB_ACTOR"]
        == os.environ["GITHUB_TRIGGERING_ACTOR"]
        == "hculap"
        and os.environ["GITHUB_REF"] == "refs/heads/feat/proven-native"
        and os.environ["GITHUB_RUN_ATTEMPT"] == "1",
        "wrong pilot host identity",
    )
    if action == "fetch":
        return fetch(doc, worker)
    captured = read(EVIDENCE / "worker.json")
    require(
        all(v == captured[k] for k, v in worker.items() if k != "timeNs"),
        "different runner",
    )
    if action == "install":
        return install(doc)
    require(action == "exercise", "unknown pilot action")
    return exercise(doc, worker)


if __name__ == "__main__":
    os.umask(0o077)
    sys.exit(main(sys.argv[1]))
