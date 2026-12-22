"""Verify the cold and restored runs before a separate unsigned Program guest.

The host passes immutable inputs to the guest. The app cannot choose a lock,
a compiler, or a cache. No measurement here authorizes an installed release.
"""
import os
import re
import sys
from pathlib import Path

HERE = Path(__file__).absolute().parent
REPO = HERE.parents[2]
sys.path[:0] = [str(REPO), str(REPO / "toolchain/install-checks")]
from common import direct, require, sha, write
from toolchain import artifacts
from toolchain.worker.companion import client, restoration as prior, restore, stage
from toolchain.distribution import build

LOCK = "share/locks/worker-library.json"
COMPONENTS = "share/locks/worker.json"
COUNT_FIELDS = "trackedFiles evidenceFiles stateFiles cacheFiles proofEdges theorems".split()
CHECKS = """externalPinsSha256 readerSha256 coldReaderSha256 workflowSha256 restoreReviewSourceSha256
    kitMembers assemblySha256 sdkLockSha256 cliSha256 operatorSha256 planSha256 guestCommandSha256
    cliCommandSha256 graphCommandSha256 graphEventsSha256 upstreamEventsSha256 shutdownSha256
    cacheActionsSha256 productsSha256 objectsSha256 seededSha256 observedSha256 cacheFinalSha256
    sdkInventorySha256 nativeInventorySha256"""
SCOPE = """format run job revision attempt workflowId sourcesSha256 inventorySha256 runSha256
    jobsSha256 artifactsSha256 jobLogSha256 coldPinsSha256 coldAssessmentSha256 authorizationSha256
    kit restore result signed releaseCredit repository workflow coldRun coldRevision rawColdReceiptSha256
    restoreComparisonSha256 reviewSha256 restoreInputSha256 workerSha256 compilerSha256 engineSha256
    cacheSha256 cacheManifestSha256 upstreamProjectionSha256 librarySha256 coldProjectionSha256
    projectionSha256 graphSha256 commandSha256 spawnsSha256 restored executed checks"""
KIT = {"assembly.json": "assemblySha256", "sdk.lock.json": "sdkLockSha256",
       "proven": "cliSha256", "proven-prepare": "operatorSha256"}


def positive(number):
    return type(number) is int and 0 < number < 2 ** 53


def pins(data):
    for k, v in data.items():
        if k.endswith("Sha256"):
            require(stage.pin(v) not in {"0" * 64, stage.EMPTY}, "missing digest")


def record(digest):
    raw, data = stage.record(prior.RECORDS / (stage.pin(digest) + ".json"), digest)
    require(raw == stage.encode(data) + b"\n", "noncanonical handoff")
    return data


def reviewed(authorization, cold, assessment, lock, cold_checks):
    """Join independently selected, separately measured campaigns."""
    stage.schema(lock, """format releaseCredit compilerSha256 engineSha256 workerSha256
        cacheSha256 cacheManifestSha256 upstreamProjectionSha256 coldReceiptSha256
        restoreReceiptSha256 librarySha256 library""")
    stage.schema(assessment, SCOPE)
    checks = assessment["checks"]
    stage.schema(checks, CHECKS + " " + " ".join(COUNT_FIELDS))
    for content in (lock, assessment, checks):
        pins(content)
    # These are controls/plan.json from two different executions. The
    # component build proposal is checked on its own in stage_cache().
    pins(cold_checks)
    require(len({checks["planSha256"], cold_checks["planSha256"], restore.PLAN}) == 3,
            "mixed compiler proposal and session plans")
    restore.fields(checks, {
        "coldReaderSha256": cold_checks["readerSha256"],
        "cacheFiles": cold_checks["cacheFiles"],
    }, "different cold replay or library inventory")
    require(checks["readerSha256"] != cold_checks["readerSha256"]
            and checks["externalPinsSha256"] != cold_checks["externalPinsSha256"]
            and assessment["spawnsSha256"] != cold_checks["spawnsSha256"],
            "reused cold attestation or upstream transcript")
    restore.fields(lock, {
        "format": "proven.worker-library.v1", "releaseCredit": False,
        "workerSha256": cold["workerSha256"], "compilerSha256": client.CLIENT,
        "engineSha256": restore.ENGINE, "cacheSha256": cold["cold"]["tarSha256"],
        "cacheManifestSha256": cold["cacheManifestSha256"], "coldReceiptSha256": cold["assessmentSha256"],
        "restoreReceiptSha256": stage.sha(stage.encode(assessment) + b"\n"),
        "librarySha256": stage.sha(stage.encode(lock["library"])),
    }, "different library lineage")
    require(lock["coldReceiptSha256"] != lock["restoreReceiptSha256"]
            and lock["cacheSha256"] != stage.ORIGINAL_CACHE
            and lock["upstreamProjectionSha256"] != stage.ORIGINAL_LEDGER
            and lock["librarySha256"] != stage.ORIGINAL_LIBRARY, "pristine or repeated evidence")
    stage.library(lock["library"])
    restore.fields(assessment, {
        "format": "proven.restore-replay.v1", "result": "MATCH", "signed": False, "releaseCredit": False,
        "attempt": 1, "repository": "hculap/Proven", "workflow": ".github/workflows/worker-restore.yml",
        "coldRun": cold["run"], "coldRevision": cold["revision"],
        "coldPinsSha256": cold_checks["externalPinsSha256"],
        "graphSha256": cold_checks["graphSha256"],
        "rawColdReceiptSha256": cold["coldReceiptSha256"], "coldProjectionSha256": cold["projectionSha256"],
        "coldAssessmentSha256": cold["assessmentSha256"], "authorizationSha256": authorization,
        "restored": 56, "executed": 0,
        **{k: lock[k] for k in ("workerSha256", "compilerSha256", "engineSha256", "cacheSha256",
                               "cacheManifestSha256", "upstreamProjectionSha256", "librarySha256")},
    }, "unrelated restoration assessment")
    require(all(positive(assessment[k]) for k in ("run", "job", "workflowId"))
            and assessment["run"] != cold["run"]
            and assessment["revision"] != cold["revision"]
            and re.fullmatch("[0-9a-f]{40}", assessment["revision"])
            and assessment["coldProjectionSha256"] != assessment["projectionSha256"]
            and assessment["reviewSha256"] != cold["reviewSha256"]
            and assessment["commandSha256"] != cold["commandSha256"], "replayed restoration")
    for role, name in (("kit", "worker-restoration-kit-1"), ("restore", "worker-restore-1")):
        data = assessment[role]
        stage.schema(data, "id name zipSha256 tarSha256")
        pins(data)
        require(positive(data["id"]) and data["name"] == name, "wrong restore artifact")
    roles = [cold["commission"], cold["cold"], assessment["kit"], assessment["restore"]]
    require(all(len({r[k] for r in roles}) == 4 for k in ("id", "zipSha256", "tarSha256")),
            "reused measurements")
    members = checks["kitMembers"]
    stage.schema(members, " ".join([*KIT, "SHA256SUMS", "worker-components.json"]))
    require(all(positive(checks[k]) for k in COUNT_FIELDS)
            and checks["proofEdges"] == len(lock["library"]["proof-edges.json"])
            and checks["theorems"] == len(lock["library"]["theorems.json"])
            and stage.pin(members["SHA256SUMS"]) != stage.EMPTY
            and members["worker-components.json"] == lock["workerSha256"]
            and all(members[p] == checks[k] for p, k in KIT.items()), "wrong restored build")


def authority():
    _, permission, cold = prior.authorization()
    token = direct(HERE / "program-trial.txt").read_bytes()
    pin = stage.pin(token.decode().strip())
    require(token == (pin + "\n").encode() and direct(HERE / "program-profile.txt").read_bytes()
            == b"commission-program-01\n", "wrong Program selector")
    lock = record(pin)
    assessment = record(lock["restoreReceiptSha256"])
    reviewed(permission, cold, assessment, lock, record(cold["assessmentSha256"])["checks"])
    return pin, lock, assessment


def fetch():
    _, _, observed = authority()
    run = observed["run"]
    require(artifacts.run_info(run, observed["revision"], "worker-restore") == {
        "run": run, "attempt": 1, "commit": observed["revision"], "repository": "hculap/Proven",
        "branch": "feat/proven-native", "workflow": observed["workflow"],
    }, "different restoration controller")
    for role in ("kit", "restore"):
        archive = observed[role]
        meta = artifacts.lookup(run, archive["name"])
        require(archive["name"] == meta["name"] and archive["id"] == meta["id"]
                and meta["digest"] == "sha256:" + archive["zipSha256"], "wrong restoration measurement")
        write(prior.ROOT / "evidence" / f"prior-{role}-source.json", meta)
    prior.fetch()


def stage_cache(identity):
    """Use only the original cold bytes under the separately approved seal."""
    selection, lock, assessment = authority()
    record_path, pin, cold = prior.authorization()
    require(os.statvfs(prior.INPUTS).f_flag & os.ST_RDONLY and all(
        history["run"] != identity["run"] and history["revision"] != identity["revision"]
        for history in (cold, assessment)), "expected a third, separate campaign")
    # Re-run the raw cold checks, including recomputing the full product map.
    # This helper's restore-only descriptor stays in the detached fragment.
    info = restore.stage(record_path, pin, prior.INPUTS, prior.SCRATCH, prior.FRAGMENT)
    require(info["releaseCredit"] is False
            and info["workerSha256"] == lock["workerSha256"] == sha(build.SDK / COMPONENTS)
            and info["workerCacheSha256"] == lock["cacheManifestSha256"]
            and info["files"] == assessment["checks"]["cacheFiles"]
            and info["archiveSha256"] == lock["cacheSha256"]
            and info["projectionSha256"] == assessment["coldProjectionSha256"],
            "different original cache")
    _, graph = stage.record(prior.SCRATCH / "projection/projection.json", info["projectionSha256"])
    restore.fields(graph, {"restored": False, "releaseCredit": False, **{k: lock[k] for k in (
        "compilerSha256", "upstreamProjectionSha256", "librarySha256", "library",
    )}}, "different upstream proof or product data")
    _, descriptor = stage.record(prior.FRAGMENT / prior.CACHE, lock["cacheManifestSha256"])
    _, components = stage.record(build.SDK / COMPONENTS, lock["workerSha256"])
    require(components["planSha256"] == restore.PLAN, "wrong compiler")
    stage.proposal(components["plan"])
    stage.approved_cache(lock, components["plan"], descriptor)
    for name in (prior.CACHE, prior.PAYLOAD):
        target = build.SDK / name
        require(not os.path.lexists(target), "foreign cache in base")
        (prior.FRAGMENT / name).rename(target)
    stage.write(build.SDK / LOCK, stage.encode(lock) + b"\n")
    require(stage.file(build.SDK / LOCK, 0o444) == selection and authority()[0] == selection,
            "changed worker library approval")
    write(build.LOGS / "staging-cache.json", info)
    return {"libraryLockSha256": selection, "cacheManifestSha256": lock["cacheManifestSha256"]}


def entries(evidence):
    selection, lock, assessment = authority()
    require(evidence["libraryLockSha256"] == selection
            and evidence["cacheManifestSha256"] == lock["cacheManifestSha256"]
            and stage.file(build.SDK / LOCK, 0o444) == selection, "other program grant")
    _, descriptor = stage.record(build.SDK / prior.CACHE, lock["cacheManifestSha256"])
    _, components = stage.record(build.SDK / COMPONENTS, lock["workerSha256"])
    manifest = stage.approved_cache(lock, components["plan"], descriptor)
    require(assessment["checks"]["cacheFiles"] == len(manifest), "foreign cache shape")
    rows = {
        prior.PAYLOAD: {"kind": "directory"},
        LOCK: {"kind": "file", "executable": False, "sha256": selection},
        prior.CACHE: {"kind": "file", "executable": False, "sha256": lock["cacheManifestSha256"]},
    }
    for key, digest in manifest.items():
        bucket, shard, _ = key.split("/")
        rows[f"{prior.PAYLOAD}/{bucket}"] = {"kind": "directory"}
        rows[f"{prior.PAYLOAD}/{bucket}/{shard}"] = {"kind": "directory"}
        rows[f"{prior.PAYLOAD}/{key}"] = {"kind": "file", "executable": False, "sha256": digest}
    return rows


def exercise(prepare, subject, descriptor, run):
    selection, lock, assessment = authority()
    require(subject["libraryLockSha256"] == selection, "other program subject")
    out = prior.ROOT / "evidence"
    for path in (build.SDK / LOCK, build.SDK / prior.CACHE,
                 prior.RECORDS / (assessment["authorizationSha256"] + ".json"),
                 prior.RECORDS / (lock["coldReceiptSha256"] + ".json"),
                 prior.RECORDS / (lock["restoreReceiptSha256"] + ".json")):
        with (out / path.name).open("xb") as target:
            target.write(path.read_bytes())
    require(sha(out / Path(LOCK).name) == selection
            and sha(out / Path(prior.CACHE).name) == assessment["cacheManifestSha256"],
            "changed observer inputs")
    return prepare.program(prior.ROOT, build.SDK, subject, descriptor,
                           run["runId"], run["controller"], selection)


if __name__ == "__main__":
    require(sys.argv[1:] == ["fetch"], "fetch only")
    fetch()
