"""Fixed unsigned restore-only enrollment. The controller supplies the external approval."""

import json
import re

if __package__:
    from . import commission_profile as base
else:
    import commission_profile as base

require = base.require
checksum = base.checksum
MARKER = b"commission-restore-01\n"
CACHE = "lib/worker-cache"
PREVIOUS_ENGINE = "19cf540ab0bdd142737f5bb611b5e2c4ad41b36becc0bf9ee588d8a744fecc7f"
PRISTINE_LEDGER = "f408e5de5430c898e86f0a3a9bddf01bd1a41598228252a38edf58126ae1b8aa"
ARCHIVE = "73224be9ac00616921adaba4f16662fdeb6af268c43043a68acbc4e3df792ef8"
WITNESSES = ("inventorySha256", "assessmentSha256", "coldReceiptSha256", "workerSha256",
             "cacheManifestSha256", "projectionSha256", "reviewSha256", "dispatchSha256", "commandSha256")
ITEM = re.compile(r"(ac|cas)/([a-f0-9]{2})/([a-f0-9]{64})")


def settings(record, approval):
    return {"format": "proven.worker-restoration.v1", "releaseCredit": False,
            "restoreSha256": checksum(record), "authorizationSha256": checksum(approval)}


def decode(raw):
    def unique(pairs):
        items = dict(pairs)
        require(len(items) == len(pairs), "ambiguous restoration record")
        return items

    require(type(raw) is bytes and 0 < len(raw) <= 16 << 20, "oversize restoration record")
    return json.loads(raw.decode("utf8"), object_pairs_hook=unique)


def exact(value, expected, message):
    require(base.encode(value) == base.encode(expected), message)


def number(value):
    require(type(value) is int and 0 < value < 1 << 64, "invalid identifier")
    return value


def authorization(doc, approval, session):
    require(base.sha(base.encode(doc) + b"\n") == checksum(approval)
            and re.fullmatch("[a-f0-9]{40}", doc["revision"])
            and session != f'gh-{number(doc["run"])}-1', "same run or changed prior authorization")
    records, pins = {}, [approval]
    for name in ("commission", "cold"):
        obj = doc[name]
        records[name] = {"id": number(obj["id"]), "name": f"worker-{name}-1",
                         "zipSha256": checksum(obj["zipSha256"]), "tarSha256": checksum(obj["tarSha256"])}
        pins += [obj["zipSha256"], obj["tarSha256"]]
    require(records["commission"]["id"] != records["cold"]["id"], "same prior artifact")
    commitments = {k: checksum(doc[k]) for k in WITNESSES}
    exact(doc, {
        "format": "proven.worker-restore-authorization.v1", "mode": "restore-only",
        "repository": "hculap/Proven", "workflow": ".github/workflows/worker-commission.yml",
        "run": doc["run"], "attempt": 1, "revision": doc["revision"],
        "signed": False, "releaseCredit": False, **records, **commitments,
    }, "wrong prior cold run or approval")
    return pins + list(commitments.values())


def paths(files):
    require(type(files) is dict and 56 < len(files) <= 65536, "wrong restored cache count")
    ac, cas, directories = set(), set(), set()
    for path, digest in files.items():
        key = ITEM.fullmatch(path)
        require(key and key[2] == key[3][:2] and checksum(digest), "wrong restored cache path")
        directories.update((key[1], key[1] + "/" + key[2]))
        if key[1] == "cas":
            require(key[3] == digest, "changed CAS object")
            cas.add(digest)
        else:
            ac.add(key[3])
    require(len(ac) == 56 and base.CLIENT in cas
            and not cas & {base.PRISTINE, base.ENGINE, PREVIOUS_ENGINE}, "foreign compiler or cache")
    return directories


def checked_cache(lock, files, record, manifest):
    expected = {CACHE: {"kind": "directory"}}
    expected.update({CACHE + "/" + name: {"kind": "directory"} for name in paths(files)})
    for name, value in [("share/locks/worker-restore.json", record),
                        ("share/locks/worker-cache.json", manifest)]:
        expected[name] = {"kind": "file", "executable": False, "sha256": value}
    expected.update({CACHE + "/" + k: {"kind": "file", "executable": False, "sha256": v}
                     for k, v in files.items()})
    region = {k: v for k, v in lock["entries"].items()
              if k in expected or k.startswith(CACHE + "/")}
    exact(region, expected, "different sealed cache tree or manifest")


def source(record, manifest, component, approval, session):
    cold = decode(record)
    require(record == base.encode(cold) + b"\n", "noncanonical restore input")
    doc = cold["authorization"]
    pins = authorization(doc, approval, session)
    upstream = checksum(cold["upstreamProjectionSha256"])
    library = checksum(cold["librarySha256"])
    pins.extend((upstream, library))
    archive = doc["cold"]["tarSha256"]
    require(len(pins) == len(set(pins)) and component == doc["workerSha256"]
            and base.sha(manifest) == doc["cacheManifestSha256"] and archive != ARCHIVE
            and upstream != PRISTINE_LEDGER, "ambiguous, different or pristine cache")
    cache = decode(manifest)
    files = cache["files"]
    require(cache.keys() == {"archiveSha256", "files"} and cache["archiveSha256"] == archive
            and type(files) is dict, "changed cold cache descriptor")
    exact(cold, {
        "format": "proven.worker-restore-input.v1", "mode": "restore-only",
        "signed": False, "releaseCredit": False, "restored": False,
        "authorization": doc, "authorizationSha256": approval, "workerSha256": component,
        "workerCacheSha256": doc["cacheManifestSha256"], "archiveSha256": archive,
        "projectionSha256": doc["projectionSha256"], "upstreamProjectionSha256": upstream,
        "librarySha256": library, "files": len(files),
    }, "different restore lineage")
    return cold, files


def check(plan, marker, lock, components, record, manifest, approval):
    request = settings(base.sha(record), approval)
    base._enrolled(plan, marker, lock, components, request)
    cold, files = source(record, manifest, plan["workerCommission"]["componentsSha256"],
                         approval, plan["session"])
    require(cold["authorization"]["revision"] != plan["revision"], "reused commission controller")
    checked_cache(lock, files, request["restoreSha256"], cold["workerCacheSha256"])
    return cold, files
