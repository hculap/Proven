"""Commission a restoration in an isolated guest after independent cold review."""

import os
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).absolute().parent
REPO = HERE.parents[2]
sys.path[:0] = [str(REPO), str(REPO / "toolchain/install-checks")]
from common import checksum, direct, fresh, read, require, sha, write
from toolchain import artifacts
from toolchain.distribution import build
from toolchain.worker.companion import client, projection, stage

ROOT = REPO / "out/iteration"
INPUTS = ROOT / "approved-cold"
SCRATCH = build.WORK / "prior-cold"
FRAGMENT = build.WORK / "restore-fragment"
RECORDS = REPO / "docs/evidence/iteration-worker/handoff"
RESTORE = "share/locks/worker-restore.json"
CACHE = "share/locks/worker-cache.json"
PAYLOAD = "lib/worker-cache"


def authorization():
    from toolchain.worker.companion import restore

    token = direct(HERE / "restore-trial.txt").read_bytes()
    approval = checksum(token.decode().strip())
    require(token == (approval + "\n").encode(), "noncanonical approval selector")
    record = direct(RECORDS / (approval + ".json"))
    proposal = restore.authorization_record(record, approval)
    pin = checksum(proposal["assessmentSha256"])
    raw, assessment = stage.record(RECORDS / (pin + ".json"), pin)
    require(
        raw == stage.encode(assessment) + b"\n" and assessment["format"] == "proven.cold-replay.v1"
        and assessment["signed"] is False
        and assessment["result"] == "MATCH" and assessment["releaseCredit"] is False
        and all(stage.encode(assessment[k]) == stage.encode(proposal[k]) for k in (
            "run", "revision", "attempt", "commission", "cold", "inventorySha256",
            "coldReceiptSha256", "reviewSha256", "dispatchSha256", "commandSha256",
            "projectionSha256", "workerSha256", "cacheManifestSha256",
        )), "wrong independent cold assessment",
    )
    return record, approval, proposal


def fetch():
    _, _, plan = authorization()
    run = plan["run"]
    require(artifacts.run_info(run, plan["revision"], "worker-commission") == {
        "run": run, "attempt": 1, "commit": plan["revision"], "repository": "hculap/Proven",
        "branch": "feat/proven-native", "workflow": plan["workflow"],
    }, "wrong original controller")
    fresh(INPUTS)
    for role, limit in (("commission", 512 << 20), ("cold", 8 << 30)):
        item = plan[role]
        name = f"worker-{role}-1"
        meta = artifacts.lookup(run, name)
        require(
            type(item["id"]) is int and item["id"] > 0 and item["id"] == meta["id"]
            and meta["name"] == item["name"] == name and 0 < meta["size_in_bytes"] <= limit
            and meta["digest"] == "sha256:" + checksum(item["zipSha256"]),
            "wrong authenticated cold artifact",
        )
        target = INPUTS / f"worker-{role}.zip"
        with target.open("xb") as out:
            subprocess.run(
                ["gh", "api", f"repos/hculap/Proven/actions/artifacts/{item['id']}/zip"],
                stdin=subprocess.DEVNULL, stdout=out, check=True, timeout=1800,
            )
        require(target.stat().st_size == meta["size_in_bytes"] and sha(target) == item["zipSha256"],
                "cold artifact changed")
        target.chmod(0o444)
        write(ROOT / "evidence" / f"cold-{role}-source.json", meta)


def stage_cache(identity):
    from toolchain.worker.companion import restore

    record, approval, prior = authorization()
    require(os.statvfs(INPUTS).f_flag & os.ST_RDONLY and identity["run"] != prior["run"]
            and identity["revision"] != prior["revision"], "expected a separate cold subject")
    info = restore.stage(record, approval, INPUTS, SCRATCH, FRAGMENT)
    require(
        info["releaseCredit"] is False and info["workerSha256"] == prior["workerSha256"]
        == sha(build.SDK / "share/locks/worker.json")
        and info["workerCacheSha256"] == prior["cacheManifestSha256"]
        and info["archiveSha256"] == prior["cold"]["tarSha256"]
        and info["projectionSha256"] == prior["projectionSha256"],
        "unrelated cold cache",
    )
    for name in (RESTORE, CACHE, PAYLOAD):
        target = build.SDK / name
        require(not os.path.lexists(target), "foreign cache in base")
        (FRAGMENT / name).rename(target)
    source = SCRATCH / "iteration/evidence/commission-projection/projection.json"
    require(sha(source) == prior["projectionSha256"], "changed prior projection")
    with (build.LOGS / "expected-projection.json").open("xb") as output:
        output.write(source.read_bytes())
    write(build.LOGS / "staging-cache.json", info)
    return {"restoreSha256": info["restoreSha256"], "authorizationSha256": approval}


def entries(pins):
    _, approval, prior = authorization()
    require(pins["authorizationSha256"] == approval, "changed external authorization")
    source = read(build.SDK / RESTORE, pins["restoreSha256"])
    require(source["authorization"] == prior and source["authorizationSha256"] == approval
            and source["workerSha256"] == prior["workerSha256"]
            and source["workerCacheSha256"] == prior["cacheManifestSha256"]
            and source["archiveSha256"] == prior["cold"]["tarSha256"]
            and source["projectionSha256"] == prior["projectionSha256"]
            and source["releaseCredit"] is source["signed"] is source["restored"] is False
            and source["mode"] == "restore-only", "different restore input")
    cache = read(build.SDK / CACHE, source["workerCacheSha256"])
    require(cache["archiveSha256"] == source["archiveSha256"]
            and len(cache["files"]) == source["files"], "different sealed cache")
    rows = {
        PAYLOAD: {"kind": "directory"},
        RESTORE: {"kind": "file", "executable": False, "sha256": pins["restoreSha256"]},
        CACHE: {"kind": "file", "executable": False, "sha256": source["workerCacheSha256"]},
    }
    for key, pin in cache["files"].items():
        member = stage.PATH.fullmatch(key)
        require(member and member[2] == member[3][:2], "foreign cache path")
        rows[PAYLOAD + "/" + member[1]] = {"kind": "directory"}
        rows[f"{PAYLOAD}/{member[1]}/{member[2]}"] = {"kind": "directory"}
        rows[f"{PAYLOAD}/{key}"] = {"kind": "file", "executable": False, "sha256": checksum(pin)}
    return rows


def exercise(prepare, subject, descriptor, run):
    _, approval, prior = authorization()
    out = ROOT / "evidence"
    require(subject["authorizationSha256"] == approval, "changed restoration approval")
    for path in (build.SDK / RESTORE, build.SDK / CACHE, build.LOGS / "expected-projection.json"):
        with (out / path.name).open("xb") as stream:
            stream.write(path.read_bytes())
    cold = read(out / "expected-projection.json", prior["projectionSha256"])
    require(cold["restored"] is False and cold["releaseCredit"] is False, "expected fresh cold record")
    result = prepare.restore(ROOT, build.SDK, subject, descriptor, run["runId"], run["controller"], approval)
    require(type(result) is int and result == 0, "observer refused the restoration")
    requests = direct(out / "native/broker/requests", True)
    commands = {p.name: read(direct(p, True) / "command.json") for p in requests.iterdir()}
    require(len(commands) == 2 and {(v["sequence"], v["role"], v["code"])
            for v in commands.values()} == {(1, "graph", 0), (2, "upstream", 0)},
            "unexpected restoration schedule")
    key = next(k for k in commands if commands[k]["role"] == "upstream")
    entry = commands[key]
    log = direct(requests / key / "spawns.json")
    require(entry["invocation"] == key and entry["files"]["spawns.json"] == sha(log)
            and "dispatch.json" not in entry["files"], "changed restore evidence")
    folder = out / "restored"
    verified = projection.reconstruct(log, folder, client.CLIENT, restored=True, cold=cold)
    require(read(out / "commission-products.json") == verified["products"]
            and read(out / "commission-cache.json") == read(out / "worker-cache.json")["files"],
            "restored products or cache changed")
    write(out / "restoration.json", {
        "format": "proven.restore-comparison.v1", "releaseCredit": False, "signed": False,
        "authorizationSha256": approval, "controller": run["controller"], "session": run["runId"],
        "priorSha256": prior["projectionSha256"], "currentSha256": sha(folder / "projection.json"),
        "reviewSha256": sha(out / "restore-review.json"),
        "restored": len(verified["steps"]), "executed": 0,
    })
    return result


if __name__ == "__main__":
    os.umask(0o077)
    require(sys.argv[1:] == ["fetch"], "expected restoration input import")
    fetch()
