"""Dropped guest observer. Restore the authorized library without an action endpoint."""

import os
import shutil
import stat
import time

import chain
import commission as common
import commission_profile as policy
import hostcost
import probe as p
import restore_profile as profile
import rust_receipts as rr
import rust_run as live
from probes import require, sha
from subjects import SDK, direct, identity, read

CACHE = common.CACHE


def isolated(inputs):
    require(not os.path.lexists(common.ACTIONS) and common.packages() == inputs
            and {d.name for d in live.WORK.iterdir()} == {"guest", "tmp", "broker", "module", "cache"},
            "unexpected dispatch service, application or workspace")


def stamp(folder, files):
    expected = profile.paths(files)
    remaining = set(files)
    identities = {}
    pending = [rr.private(folder)]
    while pending:
        parent = pending.pop()
        for path in parent.iterdir():
            key = path.relative_to(folder).as_posix()
            item = path.lstat()
            if stat.S_ISDIR(item.st_mode):
                # Empty temp space is not cache content. A live file is never allowed here.
                if key == "tmp":
                    require(not list(rr.private(path).iterdir()), "cache writes not drained")
                else:
                    require(key in expected, "unrelated cache directory")
                    expected.remove(key)
                    pending.append(rr.private(path))
                continue
            require(key in remaining and stat.S_ISREG(item.st_mode) and item.st_nlink == 1
                    and stat.S_IMODE(item.st_mode) == 0o600
                    and (item.st_uid, item.st_gid) == (os.getuid(), os.getgid())
                    and sha(path) == files[key], "changed or foreign cache member")
            remaining.remove(key)
            identities[key] = [item.st_dev, item.st_ino, item.st_size]
    require(not expected and not remaining, "missing restored file or directory")
    # Bazel may update last-access metadata on a hit. It cannot replace bytes.
    return {"files": len(files), "cacheSha256": identity(files), "objectsSha256": identity(identities)}


def seed(source, target, files):
    require(not list(rr.private(target).iterdir()), "nonempty restoration target")
    count = 0
    for folder in sorted(profile.paths(files)):
        (target / folder).mkdir(mode=0o700)
    for name in sorted(files):
        path = direct(source, name)
        meta = path.lstat()
        count += meta.st_size
        require(stat.S_IMODE(meta.st_mode) == 0o444 and meta.st_size <= 1 << 30 and count <= 16 << 30,
                "wrong sealed cache mode or size")
        with path.open("rb") as src, (target / name).open("xb") as dst:
            shutil.copyfileobj(src, dst)
    return stamp(target, files)


def hits(stream, files):
    actions = {key.rsplit("/", 1)[1] for key in files if key.startswith("ac/")}
    seen = set()
    for row in stream:
        item = row["digest"]
        key = item["hash"]
        tag = (row["mnemonic"], row["targetLabel"])
        require(row["runner"] == "disk cache hit" and row["cacheHit"] is True
                and type(row["exitCode"]) is int and row["exitCode"] == 0 and not row["status"]
                and tag not in seen and item["hashFunctionName"] == "SHA256" and key in actions,
                "execution or unrelated cache record during restore")
        actions.remove(key)
        seen.add(tag)
    require(not actions and seen == chain.restore_keys(), "incomplete or different restoration")


def experiment(peer, plan, pin, server, marker):
    inputs = plan["workerCommission"]
    locks = SDK / "share/locks"
    components = read(locks / "worker.json", inputs["componentsSha256"])
    lock = read(SDK / "sdk.lock.json", plan["sdkLockSha256"])
    record, files = profile.check(
        plan, marker, lock, components, direct(locks, "worker-restore.json").read_bytes(),
        direct(locks, "worker-cache.json").read_bytes(), plan["workerRestoration"]["authorizationSha256"])
    pair, initial = common.generate(peer, plan, lock)
    del lock
    isolated(pair)
    before = seed(SDK / profile.CACHE, CACHE, files)
    require(not list(rr.private(rr.REQUESTS).iterdir()), "premature broker request")
    p.record(p.RESULT / "seeded.json", {"inventory": before, "observer": peer.check()})
    physical, reply = common.launch()
    previous, rows = rr.collect([], ["graph", "upstream"])
    require(initial < physical["startNs"] and all(r["inputsSha256"] == policy.INPUTS for r in rows),
            "different restoration inputs")
    endpoint = live.check_rows(peer, server, rows, physical, plan, pin, "commission")
    isolated(pair)
    require(not os.path.lexists(hostcost.root_of(p) / hostcost.BIN / "app"),
            "unexpected application products")
    hits(hostcost.spawns(rr.REQUESTS / previous[1][0] / "spawns.json"), files)
    after = stamp(CACHE, files)
    require(before == after, "changed cache during restore")
    rr.equal(reply, {
        "format": "proven.worker-restoration-observation.v1", "releaseCredit": False,
        "graph": previous[0][0], "graphSha256": previous[0][1],
        "upstream": previous[1][0], "upstreamSha256": previous[1][1],
        "executionSha256": rows[1]["files"]["spawns.json"],
        "upstreamProjectionSha256": record["upstreamProjectionSha256"],
    }, "wrong restore result")
    p.record(common.RESULT / "observed.json", {
        "server": endpoint, "commands": previous, "observerDoneNs": time.monotonic_ns(),
        "releaseCredit": False, "signed": False, "planSha256": pin, "inventory": after,
    })
    drain = peer.finish()
    p.record(p.RESULT / "drain.json", drain)
    rr.shutdown(drain, rows[-1]["server"])
    require(previous == rr.collect([], ["graph", "upstream"])[0], "different restored commands")
    isolated(pair)
    final = stamp(CACHE, files)
    require(before == final, "changed cache after shutdown")
    p.record(p.RESULT / "cache-final.json", {"inventory": final, "atNs": time.monotonic_ns()})
