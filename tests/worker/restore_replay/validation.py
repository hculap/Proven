"""Reconstruct the restoration subject from the independently replayed cold inputs."""

import re

import builder
from bound import BRANCH, both, decode, fields, need, obj, raw, sha, wire
import campaign

D = builder.D
EXTRA_BUILD = {D + "expected-projection.json", D + "staging-cache.json"}
CACHE = "lib/worker-cache"
CACHE_LOCK = "share/locks/worker-cache.json"
RESTORE_LOCK = "share/locks/worker-restore.json"


def originals(e, cold, p, first, records, auth, assessment):
    """Match the two downloaded cold inputs and the independently re-created handoff documents."""
    expected = {p["coldAssessmentSha256"] + ".json", p["authorizationSha256"] + ".json"}
    need({k.name for k in (cold / "drafts").iterdir()} == expected, "different cold replay or approval")
    for key, document in (("coldAssessmentSha256", assessment), ("authorizationSha256", auth)):
        need(raw(cold / "drafts" / (p[key] + ".json"), p[key]) == wire(document), "different handoff bytes")
    metadata = obj(records / "artifacts.json", first["artifactsSha256"])["artifacts"]
    for role in ("commission", "cold"):
        [item] = [row for row in metadata if row["id"] == auth[role]["id"]]
        both(obj(e / f"cold-{role}-source.json"), {k: item[k] for k in ("name", "id", "digest", "size_in_bytes")},
             "different prior artifact")
    c = cold / "iteration/evidence"
    receipt = obj(c / "commission-cold.json", auth["coldReceiptSha256"])
    fields(receipt, {"format": "proven.commission-cold.v1", "restored": False, "releaseCredit": False,
                     "workerSha256": auth["workerSha256"], "archiveSha256": auth["cold"]["tarSha256"],
                     "projectionSha256": auth["projectionSha256"]}, "wrong prior cold receipt")
    descriptor = raw(c / "worker-cache.json", auth["cacheManifestSha256"])
    projection = raw(c / "commission-projection/projection.json", auth["projectionSha256"])
    need(raw(cold / "projection/projection.json") == projection == raw(e / "expected-projection.json")
         == raw(e / D / "expected-projection.json") and descriptor == raw(e / "worker-cache.json"),
         "different cold projection or cache")
    report = raw(c / "commission-review.json", auth["reviewSha256"])
    need(report == raw(cold / "replayed-review.json"), "different prior review")
    for k in ("worker-components.json", D + "plan.json", D + "engine-build.json",
              D + "client-build.json", D + "staging.json"):
        need(raw(c / k) == raw(e / k), "different worker component")
    return decode(descriptor), decode(projection), decode(report)


def restore_input(p, auth, descriptor, ledger, helper):
    files = descriptor["files"]
    need(descriptor["archiveSha256"] == auth["cold"]["tarSha256"] and ledger["restored"] is False
         and ledger["releaseCredit"] is False, "different cache source")
    common = {"releaseCredit": False, "workerSha256": auth["workerSha256"],
              "workerCacheSha256": auth["cacheManifestSha256"], "archiveSha256": auth["cold"]["tarSha256"],
              "projectionSha256": auth["projectionSha256"], "files": len(files)}
    source = {"format": "proven.worker-restore-input.v1", "mode": "restore-only", "signed": False,
              "restored": False, "authorizationSha256": p["authorizationSha256"], "authorization": auth,
              "upstreamProjectionSha256": ledger["upstreamProjectionSha256"],
              "librarySha256": ledger["librarySha256"], **common}
    need(helper.storage.encode(source) + b"\n" == wire(source), "inconsistent restore input encoding")
    return source, {**common, "restoreSha256": sha(wire(source))}


def region(files, descriptor, restored, helper):
    entries = {CACHE: {"kind": "directory"},
               CACHE_LOCK: {"kind": "file", "executable": False, "sha256": descriptor},
               RESTORE_LOCK: {"kind": "file", "executable": False, "sha256": restored}}
    need(56 < len(files) <= helper.storage.MAX_MEMBERS, "invalid restored cache size")
    for key, value in files.items():
        name = helper.storage.PATH.fullmatch(key)
        need(name and name[2] == name[3][:2] and (name[1] == "ac" or value == name[3]),
             "foreign restored member")
        for group in (name[1], name[1] + "/" + name[2]):
            entries[CACHE + "/" + group] = {"kind": "directory"}
        entries[CACHE + "/" + key] = {"kind": "file", "executable": False, "sha256": helper.pin(value)}
    return entries


def assembly(e, roster, p, auth, source, info, build):
    need(EXTRA_BUILD <= roster.keys(), "missing restored builder records")
    builder.build_files({k: v for k, v in roster.items() if k not in EXTRA_BUILD})
    both(obj(e / D / "staging-cache.json"), info, "different cache staging output")
    need(raw(e / "worker-restore.json") == wire(source), "different restore-only receipt")
    session, ref = f"gh-{p['run']}-1", "refs/heads/" + BRANCH
    runner = raw(e / "builder/runner.txt", limit=512).decode().splitlines()
    need(len(runner) == 5 and runner[:4] == [p["revision"], str(p["run"]), "1", "ubuntu24"]
         and re.fullmatch(r"[0-9]{8}\.[0-9]+\.[0-9]+", runner[4]), "different runner")
    image = roster["builder/guest-image.jsonl"]
    for name, value in (("guest-image.sha256", image + "  evidence/guest-image.jsonl"),
                        ("kit.sha256", p["kit"]["tarSha256"] + "  kit.tar.zst"), ("ref", ref), ("run-id", session)):
        need(raw(e / "builder" / name) == (value + "\n").encode(), "different restore build input")
    identity = {"attempt": 1, "image": "/".join(runner[3:]) + "@sha256:" + image, "revision": p["revision"],
                "run": p["run"], "runId": session, "ref": ref, "sourcesSha256": p["sourcesSha256"]}
    expected = {"format": "proven.commission-assembly.v1", "mode": "restoration", "identity": identity,
                "signed": False, "releaseCredit": False, "baseReceiptSha256": builder.ORIGINAL,
                "baseRevision": builder.BASE, "planSha256": cold_plan(e, auth),
                "componentsSha256": auth["workerSha256"], "sdkLockSha256": roster["sdk.lock.json"],
                "authorizationSha256": p["authorizationSha256"], "restoreSha256": info["restoreSha256"],
                **{k: build[k] for k in ("measurementToolSha256", "compilerSha256", "cliSha256",
                                        "operatorSha256", "steps", "additionalEntries")}}
    both(build, expected, "wrong restore assembly")
    fields(obj(e / "worker.json"), {"controller": p["revision"], "runId": session, "job": "restore",
                                    "image": runner[3:]}, "different host job")
    both(obj(e / "assembly-input.json"), {
        "format": build["format"], "signed": False, "releaseCredit": False, "source": {"revision": p["revision"]},
        **{k: build[k] for k in ("cliSha256", "operatorSha256", "sdkLockSha256")},
    }, "wrong restore subject")


def cold_plan(e, auth):
    component = obj(e / "worker-components.json", auth["workerSha256"])
    need(component["planSha256"] == campaign.cold.PROPOSAL, "changed worker plan")
    return component["planSha256"]


def sdk(e, c, base, p, current, files, info, helper, recorded):
    previous = obj(c / "sdk.lock.json", recorded["sdkLockSha256"])
    need(current["sdkLockSha256"] != recorded["sdkLockSha256"] and current["cliSha256"] != recorded["cliSha256"]
         and current["compilerSha256"] == helper.storage.ORIGINAL, "reused CLI or wrong compiler")
    extra = region(files, info["workerCacheSha256"], info["restoreSha256"], helper)
    entries = dict(previous["entries"])
    need(not extra.keys() & entries.keys() and "share/locks/worker-library.json" not in entries,
         "unapproved prior cache")
    entries.update(extra)
    entries["bin/proven-prepare"] = {"kind": "file", "executable": True, "sha256": current["operatorSha256"]}
    image = obj(e / "original/build.json", builder.ORIGINAL)["identity"]["image"]
    entries["share/projects.json"] = builder.registry(image, p["revision"])
    origin = {**base["origin"], "sourceRevision": p["revision"]}
    both(obj(e / "builder/sdk/origin.json"), origin, "different restored SDK origin")
    both(obj(e / "sdk.lock.json", current["sdkLockSha256"]), {**base, "entries": entries, "origin": origin},
         "different restored SDK member, mode or hash")
    need(current["additionalEntries"] == len(entries) - len(base["entries"])
         and raw(e / D / "seal.txt") == (current["sdkLockSha256"] + "\n").encode()
         and raw(e / D / "verified.txt") == f"{current['compilerSha256']} {len(entries)}\n".encode(),
         "wrong restore measurement")
    return entries


def examine(e, c, roster, tracked, steps, p, auth, descriptor, ledger, previous, helper, build):
    source, info = restore_input(p, auth, descriptor, ledger, helper)
    assembly(e, roster, p, auth, source, info, build)
    plan = obj(e / D / "plan.json", campaign.cold.PROPOSAL)
    need(tracked["tools/proven/examples/compiler-client.rs"] == plan["clientSourceSha256"]
         and plan["clientSha256"] == helper.client.CLIENT and plan["engineSha256"] == helper.ENGINE
         and roster[D + "client-build.json"] == plan["clientBuildSha256"]
         and roster[D + "engine-build.json"] == plan["engineBuildSha256"], "different client or engine")
    builder.compilation(e, roster, tracked, build, steps[6])
    base = builder.original(e, roster, steps)
    entries = sdk(e, c, base, p, build, descriptor["files"], info, helper, previous)
    builder.installed(e, roster, build, entries)
    start, stop = builder.launch(e, "guest", ["/bin/bash", "-p", builder.HOME + "/toolchain/iteration/loopback/guest.sh",
                                 builder.SDK, builder.ITER + "/evidence/controls", builder.ITER + "/state",
                                 builder.ITER + "/evidence/result", "endpoint", roster["controls/plan.json"],
                                 "rust-peer-v1"], steps[8])
    both(obj(e / "worker.json")["kernel"], obj(e / "result/host.json")["machine"], "different host kernel")
    wall = obj(e / "guest/invocation.json")["startUtcNs"]
    for phase in ("new", "commission"):
        row = obj(e / "result" / phase / "command.json")
        need(start <= row["startNs"] < row["stopNs"] <= stop
             and wall <= row["wallStartNs"] <= row["wallStopNs"] < builder.interval(steps[8])[1] * 10**9,
             "command outside restoration guest")
