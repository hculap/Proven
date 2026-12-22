"""Bind the retained operator, build commands, inventory, and two original guest launches."""

from collections import Counter
from datetime import datetime
import re

from bound import BRANCH, ORIGINAL_ZIP, REPO, RID, both, decode, fields, instant, need, obj, raw, sha

HOME = "/home/runner/work/Proven/Proven"
CRATE = HOME + "/tools/proven"
BUILD = HOME + "/out/build"
TARGET = BUILD + "/distribution/rust-build"
SDK = BUILD + "/distribution/sdk"
MEASURE = TARGET + "/release/examples/measure"
ITER = HOME + "/out/iteration"
BASE = "adc9bb228432da4aafc8f5c5cf3b06b342866744"
ORIGINAL = "a1cbcf72a08ede02ea61c5d8c448b4286be343e1d1e29cf276623265ecc567a9"
STEPS = ("rust-versions", "compile-measure", "abi-measure", "compile-proven-prepare",
         "abi-proven-prepare", "seal", "compile-proven", "abi-proven", "verified")
CARGO = ["cargo", "build", "--release", "--locked", "--offline", "--message-format=json-render-diagnostics"]
RUST = {"HOME": BUILD + "/home", "PATH": BUILD + "/home/bin:" + BUILD + "/home/.cargo/bin:/usr/bin:/usr/sbin:/bin",
        "CARGO_TARGET_DIR": TARGET, "CARGO_BUILD_JOBS": "3", "CARGO_INCREMENTAL": "0",
        "CARGO_NET_OFFLINE": "true", "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8",
        "RUSTUP_TOOLCHAIN": "nightly-2026-08-15", "TZ": "UTC"}
ENV = {"GITHUB_ACTIONS": "true", "LC_ALL": "C.UTF-8", "PATH": "/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin",
       "RUNNER_ARCH": "X64", "RUNNER_ENVIRONMENT": "github-hosted",
       "RUNNER_TEMP": "/home/runner/work/_temp", "TZ": "UTC"}
D = "builder/distribution/"


def interval(step):
    # GH step times are reported with second precision.
    return int(instant(step["started_at"]).timestamp()), int(instant(step["completed_at"]).timestamp()) + 1


def clock(value):
    need(type(value) is int and 0 < value < 2**63, "invalid time")
    return value


def launch(e, k, argv, step):
    command = obj(e / k / "invocation.json")
    process = obj(e / k / "process.json")
    wall = clock(command["startUtcNs"])
    both(command, {"argv": argv, "clock": "CLOCK_MONOTONIC", "cwd": HOME,
                   "environment": ENV, "startUtcNs": wall}, "different guest command")
    start, stop, peak = (clock(process[x]) for x in ("startNs", "endNs", "peakProcessKiB"))
    lo, hi = interval(step)
    need(start < stop and lo * 10**9 <= wall < wall + stop - start < hi * 10**9
         and raw(e / k / "peak-kib", limit=128) == f"{peak}\n".encode(), "guest envelope mismatch")
    both(process, {"elapsedNs": stop - start, "startNs": start, "endNs": stop, "exit": 0,
                   "peakProcessKiB": peak, **{s + "Sha256": sha(raw(e / k / s)) for s in ("stdout", "stderr")}},
         "failed or unbound guest output")
    return start, stop


def original(e, roster, steps):
    record = obj(e / "original/build.json", ORIGINAL)
    release = obj(e / "original/manifest.json", record["assets"]["manifest"]["sha256"])
    fields(record, {"mode": "preflight", "signed": False, "status": "ASSEMBLED"}, "wrong SDK lineage")
    fields(record["identity"], {"run": 50927983319, "revision": BASE, "attempt": 1}, "wrong SDK build")
    fields(obj(e / "artifact.json"), {
        "id": 17494081531, "name": "unsigned-sdk-1", "expired": False, "digest": "sha256:" + ORIGINAL_ZIP,
        "workflow_run": {"id": 50927983319, "head_sha": BASE, "head_branch": BRANCH,
                         "repository_id": RID, "head_repository_id": RID},
    }, "wrong downloaded package")
    for item in ("manifest", "sbom"):
        need(roster[f"original/{item}.json"] == record["assets"][item]["sha256"], "changed release materials")
    common = {"cliSha256": record["cliSha256"], "sdkLockSha256": record["sdkLockSha256"]}
    fields(release, {**common, "source": {"attempt": 1, "ref": "refs/heads/" + BRANCH, "repository": REPO,
                                           "revision": BASE, "run": 50927983319}}, "different SDK manifest")
    both(obj(e / "original/inspect.json"), {
        **common, "sourceRevision": BASE, "members": record["assets"]["archive"]["members"],
        "compilerSha256": record["compilerSha256"],
    }, "different inspected SDK")
    manifest = record["assets"]["manifest"]
    path = ITER + "/work/extraction"
    k = "original/extract-preflight"
    launch(e, k, [HOME + "/toolchain/install-checks/offline.sh", "preflight",
                  ITER + "/input/assets/" + manifest["file"], manifest["sha256"],
                  manifest["file"].removesuffix(".manifest.json"), path], steps[5])
    need(raw(e / k / "stdout") == f"Rehearsal package extracted under {path}/sdk\n".encode()
         and not raw(e / k / "stderr"), "unexpected preflight output")
    timing = clock(obj(e / "worker.json")["timeNs"])
    started = obj(e / k / "invocation.json")["startUtcNs"]
    elapsed = obj(e / k / "process.json")["elapsedNs"]
    need(started + elapsed <= timing < interval(steps[5])[1] * 10**9, "unrelated installer time")
    return obj(e / "original/sdk.lock.json", record["sdkLockSha256"])


def cargo(e, roster, tracked, build, name, key):
    kind = "example" if name == "measure" else "bin"
    target = MEASURE if name == "measure" else TARGET + "/release/" + name
    stream = f"builder/rust/{name}.jsonl"
    log = [decode(x) for x in raw(e / stream).splitlines()]
    both(log[-1], {"reason": "build-finished", "success": True}, "incomplete Cargo transcript")
    found = [r for r in log if r["reason"] == "compiler-artifact" and r.get("executable")]
    need(len(found) == 1, "unexpected Rust executable census")
    product = found[0]
    fields(product, {"executable": target, "filenames": [target], "features": [], "fresh": False,
                     "manifest_path": CRATE + "/Cargo.toml"}, "wrong Cargo target")
    source = "../../toolchain/sdk/measure.rs" if name == "measure" else f"src/bin/{name}.rs"
    fields(product["target"], {"name": name, "kind": [kind], "src_path": CRATE + "/" + source},
           "wrong Rust source")
    fields(product["profile"], {"opt_level": "3", "test": False, "debug_assertions": False},
           "wrong Rust profile")
    environment = D + name + ".environment.json"
    seal = build["sdkLockSha256"] if name == "proven" else None
    both(obj(e / environment), {**RUST, **({"PROVEN_SDK_DIGEST": seal} if seal else {})},
         "different Rust environment or seal")
    both(obj(e / D / (name + ".build.json")), {
        "cargoLockSha256": tracked["tools/proven/Cargo.lock"], "environmentSha256": roster[environment],
        "event": product, "sdkLockSha256": seal, "sha256": build[key], "transcriptSha256": roster[stream],
    }, "different kit build")
    return {
        "compile-" + name: (CRATE, [*CARGO, "--" + kind, name], stream),
        "abi-" + name: (BUILD, ["readelf", "--file-header", "--dynamic", "--version-info", target], None),
    }


def compilation(e, roster, tracked, build, step):
    commands = {
        "rust-versions": (CRATE, [HOME + "/toolchain/distribution/versions.sh"], "builder/rust/versions.log"),
        "seal": (BUILD, [MEASURE, "seal", SDK, BUILD + "/evidence/sdk/origin.json"], D + "seal.txt"),
        "verified": (BUILD, [MEASURE, "verify", SDK, build["sdkLockSha256"]], D + "verified.txt"),
    }
    for name, key in (("measure", "measurementToolSha256"), ("proven-prepare", "operatorSha256"),
                      ("proven", "cliSha256")):
        commands.update(cargo(e, roster, tracked, build, name, key))
    need(type(build["steps"]) is list and len(build["steps"]) == len(STEPS), "wrong assembly count")
    previous, end = interval(step)
    for name, row in zip(STEPS, build["steps"], strict=True):
        cwd, argv, stdout = commands[name]
        key = D + name
        both(obj(e / (key + ".command.json")), {
            "argv": argv, "cwd": cwd, "timeoutSeconds": 1200, "stdinSha256": None,
        }, "wrong builder invocation")
        metric = obj(e / (key + ".metrics.json"))
        elapsed = metric["elapsedSeconds"]
        begin, stop = (datetime.fromisoformat(metric[k]).timestamp() for k in ("start", "end"))
        need(previous <= begin < stop < end and type(elapsed) is float and 0 < elapsed <= 1200
             and raw(e / (key + ".exit")) == b"0\n", "assembly timing or exit")
        previous = stop
        fields(metric, {"exitCode": 0, "timeout": False, "logSha256": roster[key + ".log"],
                        "stdoutSha256": roster[stdout] if stdout else None}, "failed or changed builder output")
        both(row, {"name": name, "exit": 0, "expectedExit": 0, "elapsedSeconds": elapsed,
                   "metricsSha256": roster[key + ".metrics.json"]}, "wrong builder receipt")


def build_files(roster):
    commands = {f"distribution/{name}.{ext}" for name in STEPS
                for ext in ("command.json", "exit", "log", "metrics.json", "time")}
    fixed = {"assembly.log", "fetch-rust.log", "guest-image.jsonl", "guest-image.sha256", "kit.sha256",
             "proven.sha256", "ref", "run-id", "runner.txt", "sdk/origin.json", "rust/versions.log"}
    fixed.update("distribution/" + key for key in (
        "seal.txt", "verified.txt", "assembly.json", "worker-components.json", "sdk.lock.json",
        "client-build.json", "engine-build.json", "plan.json", "staging.json",
    ))
    for target in ("measure", "proven", "proven-prepare"):
        fixed.update((f"rust/{target}.jsonl", f"distribution/{target}.build.json",
                      f"distribution/{target}.environment.json"))
    launch_files = {"invocation.json", "peak-kib", "process.json", "stderr", "stdout"}
    original_files = {"build.json", "inspect.json", "manifest.json", "sbom.json", "sdk.lock.json"}
    original_files.update("extract-preflight/" + k for k in launch_files)
    for folder, required in (("builder/", commands | fixed), ("original/", original_files), ("guest/", launch_files)):
        need({k.removeprefix(folder) for k in roster if k.startswith(folder)} == required,
             "different builder, installed package, or guest file set")


def identity(e, roster, p, build):
    build_files(roster)
    runner = raw(e / "builder/runner.txt", limit=512).decode().splitlines()
    session = f"gh-{p['run']}-1"
    ref = "refs/heads/" + BRANCH
    need(len(runner) == 5 and runner[:4] == [p["revision"], str(p["run"]), "1", "ubuntu24"]
         and re.fullmatch(r"[0-9]{8}\.[0-9]+\.[0-9]+", runner[4]), "wrong hosted build")
    image = roster["builder/guest-image.jsonl"]
    for k, text in (("guest-image.sha256", image + "  evidence/guest-image.jsonl"),
                    ("kit.sha256", p["kit"]["tarSha256"] + "  kit.tar.zst"), ("ref", ref), ("run-id", session)):
        need(raw(e / "builder" / k) == (text + "\n").encode(), "different builder identity")
    both(build["identity"], {"revision": p["revision"], "runId": session, "run": p["run"], "attempt": 1,
                             "ref": ref, "sourcesSha256": p["sourcesSha256"],
                             "image": "/".join(runner[3:]) + "@sha256:" + image}, "wrong kit identity")
    worker = obj(e / "worker.json")
    fields(worker, {"controller": p["revision"], "runId": session,
                    "image": runner[3:], "job": "commission"}, "wrong installed job")
    need(set(build) == {"format", "mode", "signed", "releaseCredit", "identity", "baseRevision",
                        "baseReceiptSha256", "componentsSha256", "sdkLockSha256", "cliSha256", "operatorSha256",
                        "measurementToolSha256", "compilerSha256", "planSha256", "steps", "additionalEntries"},
         "different commissioning scope")
    fields(build, {"format": "proven.commission-assembly.v1", "mode": "commission", "signed": False,
                   "releaseCredit": False, "baseReceiptSha256": ORIGINAL, "baseRevision": BASE,
                   "componentsSha256": roster["worker-components.json"], "sdkLockSha256": roster["sdk.lock.json"]},
           "wrong assembly profile")
    both(obj(e / "assembly-input.json"), {
        "format": build["format"], "releaseCredit": False, "signed": False, "source": {"revision": p["revision"]},
        **{k: build[k] for k in ("cliSha256", "sdkLockSha256", "operatorSha256")},
    }, "wrong exercise subject")


def registry(image, revision):
    # This file uses the original SDK's pretty-spaced JSON convention.
    import json
    document = {"image": image, "revision": revision, "starter": "examples/hello", "policies": [
        "reviews/hello.json", "reviews/hello-edited.json", "reviews/iteration-baseline.json",
        "reviews/iteration-edited.json", "reviews/iteration-repair.json",
    ]}
    return {"kind": "file", "executable": False, "sha256": sha(json.dumps(document, sort_keys=True).encode() + b"\n")}


def projected(e, roster, tracked, build, base, helper):
    revision = build["identity"]["revision"]
    plan = obj(e / D / "plan.json", helper.PLAN)
    helper.storage.proposal(plan)
    need(build["planSha256"] == tracked["toolchain/worker/companion/proposal.json"] == helper.PLAN
         and plan["clientSourceSha256"] == tracked["tools/proven/examples/compiler-client.rs"]
         and plan["clientBuildSha256"] == roster[D + "client-build.json"]
         and plan["engineBuildSha256"] == roster[D + "engine-build.json"]
         and plan["clientSha256"] == helper.client.CLIENT and plan["engineSha256"] == helper.ENGINE
         and plan["sdkLockSha256"] == roster["original/sdk.lock.json"]
         and plan["cliSha256"] == obj(e / "original/build.json", ORIGINAL)["cliSha256"]
         and build["compilerSha256"] == helper.storage.ORIGINAL, "changed compiler identities")
    both(obj(e / D / "staging.json"), {"operation": "mirror", "releaseCredit": False,
                                       "workerSha256": build["componentsSha256"], "mirrorSha256": helper.MIRROR},
         "different mirror receipt")
    image = obj(e / "original/build.json", ORIGINAL)["identity"]["image"]
    before = base["entries"]
    both(before["share/projects.json"], registry(image, BASE), "unexpected original registry")
    after = {**before, "share/projects.json": registry(image, revision),
             "bin/proven-prepare": {"kind": "file", "sha256": build["operatorSha256"], "executable": True}}
    additions = {"lib/worker/" + key[4:]: value for key, value in before.items() if key.startswith("lib/upstream/")}
    additions.update({
        "lib/worker": {"kind": "directory"}, "lib/worker/upstream": {"kind": "directory"},
        "lib/worker/engine": {"kind": "file", "sha256": helper.ENGINE, "executable": True},
        "lib/worker/upstream/rattle/build/rattle": {"kind": "file", "sha256": helper.client.CLIENT,
                                                   "executable": True},
        "share/locks/worker.json": {"kind": "file", "sha256": build["componentsSha256"], "executable": False},
    })
    need(not after.keys() & additions.keys() and build["additionalEntries"] == len(additions),
         "different SDK delta")
    after.update(additions)
    origin = {**base["origin"], "sourceRevision": revision}
    both(obj(e / "builder/sdk/origin.json"), origin, "changed SDK origin")
    both(obj(e / "sdk.lock.json", build["sdkLockSha256"]), {**base, "entries": after, "origin": origin},
         "different SDK, registry or worker overlay")
    need(raw(e / D / "seal.txt") == (build["sdkLockSha256"] + "\n").encode()
         and raw(e / D / "verified.txt") == f"{build['compilerSha256']} {len(after)}\n".encode(),
         "wrong measurement output")
    return after


def installed(e, roster, build, entries):
    from bound import wire
    measured = {**entries, "bin/proven": {"kind": "file", "executable": True, "sha256": build["cliSha256"]},
                "sdk.lock.json": {"kind": "file", "executable": False, "sha256": build["sdkLockSha256"]}}
    counts = Counter(v["kind"] for v in measured.values())
    before = obj(e / "before.json")
    need(roster["before.json"] == roster["after.json"] and clock(before["fileBytes"]) <= clock(before["pageBytes"]),
         "changed SDK before and after the guest")
    both(before, {"members": len(measured), "files": counts["file"], "links": counts["link"],
                  "directories": counts["directory"], "inventorySha256": sha(wire(measured)[:-1]),
                  "fileBytes": before["fileBytes"], "pageBytes": before["pageBytes"]},
         "different SDK overlay measurement")
    guard = decode(raw(e / "guest/stdout").splitlines()[0])
    both(guard["inventory"], {**before, "revision": build["identity"]["revision"],
                             "cliSha256": build["cliSha256"], "sdkLockSha256": build["sdkLockSha256"]},
         "different guest measurement")


def examine(e, roster, tracked, p, steps, helper, build):
    need("exercise-failure.log" not in roster and not any(k.endswith("-failure.log") for k in roster),
         "retained failure")
    identity(e, roster, p, build)
    compilation(e, roster, tracked, build, steps[6])
    base = original(e, roster, steps)
    installed(e, roster, build, projected(e, roster, tracked, build, base, helper))
    start, stop = launch(e, "guest", ["/bin/bash", "-p", HOME + "/toolchain/iteration/loopback/guest.sh", SDK,
                        ITER + "/evidence/controls", ITER + "/state", ITER + "/evidence/result", "endpoint",
                        roster["controls/plan.json"], "rust-peer-v1"], steps[8])
    both(obj(e / "worker.json")["kernel"], obj(e / "result/host.json")["machine"], "different host kernel")
    wall = obj(e / "guest/invocation.json")["startUtcNs"]
    for phase in ("new", "commission"):
        command = obj(e / "result" / phase / "command.json")
        need(start <= command["startNs"] < command["stopNs"] <= stop
             and wall <= command["wallStartNs"] <= command["wallStopNs"] < interval(steps[8])[1] * 10**9,
             "guest clock outside invocation")
