"""Offline-only companion restoration check against an independently supplied cold approval."""

from common import checksum, digest, parse, read, require, sha, write
from toolchain.iteration.loopback import commission_evidence as evidence
from toolchain.iteration.loopback import commission_review as common
from toolchain.iteration.loopback import reload_review as q
from toolchain.iteration.loopback import restore_ledger as ledger
from toolchain.iteration.loopback import restore_profile as profile


def preflight(out, plan, marker, lock, components, approval):
    source, files = profile.check(
        plan, marker, lock, components, q.raw(out / "worker-restore.json"),
        q.raw(out / "worker-cache.json"), checksum(approval))
    cold = ledger.cold(out, source)
    objects = {pin for k, pin in files.items() if k.startswith("cas/")}
    require(set(cold["products"].values()) - {digest(b"")} <= objects, "incomplete cold cache")


def boundaries(out, files, admission, drain, closed, physical, observed):
    folder = out / "result"
    seeded = read(folder / "seeded.json")
    ready = read(folder / "ready.json")
    final = read(folder / "cache-final.json")
    at = q.positive(seeded["observer"]["atNs"])
    inventory = {"files": len(files), "cacheSha256": q.typed(files),
                 "objectsSha256": checksum(seeded["inventory"]["objectsSha256"])}
    q.exact(seeded, {"observer": {**admission, "atNs": at}, "inventory": inventory},
            "different custody, endpoint or seed")
    q.exact(observed["inventory"], inventory, "changed cache during restore")
    q.exact(final, {"inventory": inventory, "atNs": q.positive(final["atNs"])},
            "changed cache after shutdown")
    require(ready["atNs"] < at < physical["startNs"] and drain["atNs"] <= final["atNs"] < closed["atNs"],
            "unrelated cache observations")
    q.exact(read(out / "commission-cache.json"), files, "cache bytes, names or inventory changed")
    return inventory


def inspect(root, approval):
    approval = checksum(approval)
    out = root / "evidence"
    log = [line[:-1] for line in q.lines(out / "guest/stdout", 4)]
    pin, plan, bundle, starter, source = common.sources(out, parse(log[0]), approval=approval)
    binding = plan["workerRestoration"]
    record = read(out / "worker-restore.json", binding["restoreSha256"])
    cold = ledger.cold(out, record)
    manifest = read(out / "worker-cache.json", record["workerCacheSha256"])
    admission, drain, measurement = q.admitted(out, log, plan, pin)
    initial, generated, inputs, anchor = common.generation(out, plan, bundle, starter, source)
    observed, physical, server, seen = common.launch(out / "result", admission, drain, pin, initial, generated)
    objects = boundaries(out, manifest["files"], admission, drain, parse(log[-1]), physical, observed)
    broker, events, directories, row, elapsed = common.transport(
        out, plan, admission, measurement, drain, observed, physical, server, seen, inputs, anchor,
        restoration=True)
    graph, upstream = broker.requests
    [line] = q.lines(out / "result/commission/stdout", 1)
    q.exact(parse(line), {
        "format": "proven.worker-restoration-observation.v1", "releaseCredit": False,
        "graph": graph[0], "graphSha256": graph[1], "upstream": upstream[0],
        "upstreamSha256": upstream[1], "executionSha256": row["files"]["spawns.json"],
        "upstreamProjectionSha256": record["upstreamProjectionSha256"],
    }, "wrong restore result")
    restored, products = ledger.replay(directories[0] / "program.json", directories[1], row, cold)
    q.exact(read(out / "commission-products.json"), products, "changed library products")
    evidence.commission_aliases.verify(out, directories[0] / "program.json", products)
    counts = evidence.cache(manifest["files"], products, restored["cacheActions"])
    return {
        "format": "proven.worker-restoration-review.v1", "status": "OBSERVED", "restored": True,
        "signed": False, "releaseCredit": False, "session": plan["session"],
        "controller": plan["revision"], "planSha256": pin, "workerCommission": plan["workerCommission"],
        "workerRestoration": binding, "coldRun": record["authorization"]["run"],
        "projectionSha256": record["projectionSha256"], "cacheManifestSha256": record["workerCacheSha256"],
        "sdkLockSha256": plan["sdkLockSha256"], "cliSha256": plan["cliSha256"],
        "stateSha256": sha(out / "generation/state.json"), "generation": anchor, "cli": physical,
        "elapsedNs": elapsed, "receipts": broker.requests, "events": events,
        "inventory": {**counts, **objects}, "diskHits": len(restored["cacheActions"]),
        "server": server, "shutdown": drain, **restored,
    }


def finish(root, approval):
    checksum(approval)
    evidence.retain(root, restoration=True)
    report = inspect(root, approval)
    write(root / "evidence/restore-review.json", report)
    return report


def review(root, approval):
    report = inspect(root, approval)
    q.exact(read(root / "evidence/restore-review.json"), report, "changed restoration review")
    return report
