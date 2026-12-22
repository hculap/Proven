"""Build a separate unsigned library experiment from two authenticated inputs.

The original installed SDK stays read-only inside the build guest. We measure the
whole disposable assembly and compile the current CLI with its new digest. Do
not use this experiment to create a release or to authorize any cache.
"""

import hashlib
import json
import os
import shutil
import sys
import traceback
from pathlib import Path
from types import SimpleNamespace

HERE = Path(__file__).absolute().parent
REPO = HERE.parents[2]
sys.path[:0] = [str(REPO), str(REPO / "toolchain/install-checks")]
import package
from common import fresh, hosted, read, require, sha, write
from toolchain.distribution import build
from toolchain.worker.companion import client

ROOT = REPO / "out/iteration"
EVIDENCE = ROOT / "evidence"
BASE = ROOT / "work/extraction/sdk"
PREDECESSOR = 50927983319
RECEIPT = "a1cbcf72a08ede02ea61c5d8c448b4286be343e1d1e29cf276623265ecc567a9"
SOURCE = "adc9bb228432da4aafc8f5c5cf3b06b342866744"
PLAN = "4a60658ed1d538bec8b206d508a3174ca138ec7e0506d4e9baa18482df2115be"
INPUT = HERE / "proposal.json"
PARTS = build.WORK / "components"
CONFIG = "share/locks/worker.json"
OPERATOR = "bin/proven-prepare"
REGISTRY = "share/projects.json"
EXPERIMENT = "proven.commission-assembly.v1"


def consumer(mode):
    if mode == "program":
        from toolchain.worker.companion import program
        return program
    require(mode == "restoration", "expected restoration or Program role")
    from toolchain.worker.companion import restoration
    return restoration


def host(mode):
    worker = hosted()
    require(worker["job"] == {"commission": "commission", "restoration": "restore", "program": "program"}[mode]
            and os.environ["GITHUB_RUN_ATTEMPT"] == "1"
            and os.environ["GITHUB_REF"] == "refs/heads/feat/proven-native"
            and os.environ["GITHUB_REPOSITORY"] == "hculap/Proven"
            and os.environ["GITHUB_ACTOR"] == "hculap", "unexpected commissioning identity")
    return worker


def authenticated(mode):
    args = SimpleNamespace(
        assets=ROOT / "input/assets", receipt=ROOT / "input/result.json",
        receipt_sha256=RECEIPT, out=EVIDENCE, work=fresh(ROOT / "work"),
        policy=None, roots=None,
    )
    receipt = read(args.receipt, RECEIPT)
    require(
        receipt["identity"]["run"] == PREDECESSOR
        and receipt["identity"]["revision"] == SOURCE
        and receipt["mode"] == "preflight" and receipt["signed"] is False
        and receipt["status"] == "ASSEMBLED", "wrong preflight",
    )
    base_out = fresh(EVIDENCE / "original")
    args.out = base_out
    sdk, manifest = package.install(args)
    plan = read(INPUT, PLAN)
    require(
        sdk == BASE and manifest["source"]["revision"] == SOURCE
        and sha(base_out / "manifest.json") == receipt["assets"]["manifest"]["sha256"]
        and all(receipt[k] == plan[k] == manifest[k] for k in ("cliSha256", "sdkLockSha256")),
        "unapproved base release",
    )
    write(base_out / "inspect.json", package.inspect(sdk, manifest, base_out / "sdk.lock.json"))
    write(EVIDENCE / "worker.json", host(mode))


def original():
    directory = EVIDENCE / "original"
    receipt = read(directory / "build.json", RECEIPT)
    release = read(directory / "manifest.json", receipt["assets"]["manifest"]["sha256"])
    require(
        package.inspect(BASE, release, directory / "sdk.lock.json") == read(directory / "inspect.json"),
        "changed original installation",
    )
    return read(directory / "sdk.lock.json", release["sdkLockSha256"])


def immutable(dst, data):
    with dst.open("xb") as stream:
        stream.write(data)
    dst.chmod(0o444)


def components(inputs, clients, engine):
    ticket = client.ticket
    proposal = read(INPUT, PLAN)
    engine_archive = ticket.authenticate(engine, projected=True)
    inputs.mkdir()
    immutable(inputs / "compiler-client", client.client(clients))
    immutable(inputs / "client-build.json", client.receipt())
    immutable(inputs / "engine", client.member(engine_archive, "worker"))
    immutable(inputs / "engine-build.json", (engine / "build.json").read_bytes())
    immutable(inputs / "plan.json", INPUT.read_bytes())
    require(
        sha(inputs / "plan.json") == PLAN
        and sha(inputs / "engine") == proposal["engineSha256"]
        and sha(inputs / "compiler-client") == proposal["clientSha256"]
        and all(sha(inputs / (k + "-build.json")) == proposal[k + "BuildSha256"]
                for k in ("engine", "client")), "unregistered compiler images",
    )


def registry(original_lock, revision):
    """Keep the original policy, image and templates. Bind the CLI's actual revision."""
    data = read(BASE / REGISTRY, original_lock["entries"][REGISTRY]["sha256"])
    require(data["revision"] == SOURCE, "unexpected registry origin")
    return json.dumps(dict(data, revision=revision), sort_keys=True).encode() + b"\n"


def materialize(original_lock, fragment):
    def skip(directory, names):
        key = Path(directory)
        if key == BASE:
            return {"sdk.lock.json"}
        if key == BASE / "bin":
            return {"proven", "proven-prepare"}
        if key == BASE / "share":
            return {"projects.json"}
        return set()

    # Each input came from a full mode, link and byte comparison on a read-only mount.
    shutil.copytree(BASE, build.SDK, symlinks=True, ignore=skip)
    for name in ("lib/worker", CONFIG):
        path = build.SDK / name
        require(not os.path.lexists(path), "original contains worker payload")
        (fragment / name).rename(path)
    origin = dict(original_lock["origin"])
    require(origin["sourceRevision"] == SOURCE and origin["version"] == build.VERSION
            and origin["cargoLockSha256"] == sha(build.CRATE / "Cargo.lock"),
            "changed upstream build inputs")
    return origin


def compare(original_lock, new_lock, pins, revision, mode="commission"):
    require(new_lock["origin"] == dict(original_lock["origin"], sourceRevision=revision)
            and pins["compilerSha256"] == original_lock["origin"]["compilerSha256"],
            "unapproved source delta")
    old, new = original_lock["entries"], new_lock["entries"]
    expected_registry = dict(old[REGISTRY], sha256=hashlib.sha256(registry(original_lock, revision)).hexdigest())
    require(new.get(REGISTRY) == expected_registry
            and all(new.get(k) == v for k, v in old.items() if k not in (OPERATOR, REGISTRY)),
            "altered or missing base SDK file")
    require(new[OPERATOR] == {"kind": "file", "executable": True,
                             "sha256": pins["operatorSha256"]}, "operator not bound")
    extra = {k: v for k, v in new.items() if k not in old}
    mirror = "lib/worker/upstream/"
    prefix = "lib/upstream/"
    expected = {mirror + k[len(prefix):]: v for k, v in old.items() if k.startswith(prefix)}
    expected.update({
        CONFIG: {"kind": "file", "executable": False, "sha256": sha(build.SDK / CONFIG)},
        "lib/worker": {"kind": "directory"},
        "lib/worker/upstream": {"kind": "directory"},
        "lib/worker/engine": {"kind": "file", "executable": True,
                              "sha256": client.ticket.selection(True)["worker"]},
        mirror + "rattle/build/rattle": {"kind": "file", "executable": True,
                                         "sha256": client.CLIENT},
    })
    if mode != "commission":
        expected.update(consumer(mode).entries(pins))
    require(extra == expected and read(build.SDK / CONFIG)["plan"] == read(INPUT, PLAN),
            "unapproved overlay or compiler substitution")
    return len(extra)


def assemble(mode):
    from toolchain.worker.companion import stage

    require(Path.cwd() == build.WORK and os.geteuid() and os.uname().machine == "x86_64"
            and os.statvfs(REPO).f_flag & os.ST_RDONLY and os.statvfs(BASE).f_flag & os.ST_RDONLY
            and os.environ["CARGO_NET_OFFLINE"] == "true", "expected private compilation")
    build.DIST.mkdir()
    for path in (build.LOGS, build.TOOLS, build.RUST):
        path.mkdir()
    identity = build.runner(build.WORK)
    require(identity["ref"] == "refs/heads/feat/proven-native" and identity["attempt"] == 1
            and identity["revision"] == read(EVIDENCE / "worker.json")["controller"],
            "unregistered build")
    build.invoke("rust-versions", [build.HERE / "versions.sh"], cwd=build.CRATE,
                 stdout=build.RUST / "versions.log")
    old = original()
    components(PARTS, build.WORK / "clients", client.ticket.ROOT)
    for name in ("plan.json", "client-build.json", "engine-build.json"):
        immutable(build.LOGS / name, (PARTS / name).read_bytes())
    fragment = build.WORK / "mirror"
    receipt = stage.stage("mirror", BASE, PARTS, PLAN, fragment)
    write(build.LOGS / "staging.json", receipt)
    origin = materialize(old, fragment)
    if mode != "commission":
        enrollment = consumer(mode).stage_cache(identity)
    else:
        enrollment = {}
    origin["sourceRevision"] = identity["revision"]
    immutable(build.SDK / REGISTRY, registry(old, identity["revision"]))
    write(build.TOOLS / "origin.json", origin)
    tool = build.host_build("example", "measure", build.MEASURE)
    pins = build.seal(identity)
    pins.update(enrollment)
    (build.SDK / "sdk.lock.json").chmod(0o444)
    build.measure("verified", build.SDK, pins)
    new = read(build.LOGS / "sdk.lock.json", pins["sdkLockSha256"])
    additions = compare(old, new, pins, identity["revision"], mode)
    require(new["origin"] == origin and sha(build.MEASURE) == tool, "different seal")
    immutable(build.LOGS / "worker-components.json", (build.SDK / CONFIG).read_bytes())
    write(build.LOGS / "assembly.json", {
        "format": EXPERIMENT,
        "mode": mode,
        "identity": identity,
        "baseReceiptSha256": RECEIPT,
        "baseRevision": SOURCE,
        "planSha256": PLAN,
        "componentsSha256": sha(build.SDK / CONFIG),
        "additionalEntries": additions,
        "measurementToolSha256": tool,
        "steps": build.STEPS,
        "signed": False,
        "releaseCredit": False,
        **pins,
    })


def exercise(mode):
    from toolchain.iteration.appliance import inventory
    from toolchain.iteration.loopback import prepare

    run = host(mode)
    subject = read(build.LOGS / "assembly.json")
    identity = subject["identity"]
    require(
        subject["format"] == EXPERIMENT and subject["mode"] == mode
        and subject["baseReceiptSha256"] == RECEIPT and subject["planSha256"] == PLAN
        and subject["baseRevision"] == SOURCE and subject["signed"] is False
        and subject["releaseCredit"] is False and identity["revision"] == run["controller"]
        and identity["runId"] == run["runId"] and identity["attempt"] == 1
        and identity["sourcesSha256"] == sha(build.EVIDENCE / "proven.sha256"),
        "wrong build",
    )
    for name in ("worker-components.json", "sdk.lock.json", "assembly.json"):
        immutable(EVIDENCE / name, (build.LOGS / name).read_bytes())
    require(sha(EVIDENCE / "worker-components.json") == sha(build.SDK / CONFIG)
            == subject["componentsSha256"], "different worker metadata")
    lock = read(EVIDENCE / "sdk.lock.json", subject["sdkLockSha256"])
    require(compare(original(), lock, subject, run["controller"], mode) == subject["additionalEntries"],
            "different worker subject")
    entries = inventory.expected({
        **subject, "format": "proven.iteration.v1", "revision": identity["revision"],
    }, lock)
    before = inventory.inspect(build.SDK, entries)
    write(EVIDENCE / "before.json", before)
    # This descriptor binds an engineering assembly to its observer only.
    descriptor = {
        "format": EXPERIMENT,
        "signed": False, "releaseCredit": False,
        "source": {"revision": identity["revision"]},
        **{k: subject[k] for k in ("cliSha256", "sdkLockSha256", "operatorSha256")},
    }
    write(EVIDENCE / "assembly-input.json", descriptor)
    try:
        if mode != "commission":
            outcome = consumer(mode).exercise(prepare, subject, descriptor, run)
        else:
            outcome = prepare.commission(ROOT, build.SDK, subject, descriptor, run["runId"], run["controller"])
        require(type(outcome) is int and outcome == 0, "commissioning refused")
    finally:
        after = inventory.inspect(build.SDK, entries)
        write(EVIDENCE / "after.json", after)
        require(after == before, "commissioning SDK changed")


def main():
    os.umask(0o022)
    require(not {"GH_TOKEN", "GITHUB_TOKEN", "PROVEN_SDK_DIGEST"} & os.environ.keys(),
            "unclean commissioning environment")
    actions = {"install": authenticated, "assemble": assemble, "exercise": exercise}
    roles = {(): "commission", ("--restore",): "restoration", ("--program",): "program"}
    require(len(sys.argv) >= 2 and sys.argv[1] in actions and tuple(sys.argv[2:]) in roles,
            "invalid mode")
    try:
        actions[sys.argv[1]](roles[tuple(sys.argv[2:])])
    except Exception:
        directory = build.EVIDENCE if sys.argv[1] == "assemble" else EVIDENCE
        with (directory / (sys.argv[1] + "-failure.log")).open("x") as log:
            traceback.print_exc(file=log)
        raise


if __name__ == "__main__":
    main()
