"""Produce a private unsigned Program proposal after two offline restore reviews.

The coordinator supplies the externally pinned review digest and separately
verified restore input pin. No Git file or profile is altered here. Publication
of either record or a change to the trusted selector is a separate decision.
"""
import argparse
import os
from pathlib import Path
import sys

HERE = Path(__file__).absolute().parent
sys.path.insert(0, str(HERE.parents[2]))

from toolchain.worker.companion import program
from toolchain.worker.companion.stage import (
    approved_cache, directory, encode, fresh, pin, proposal, record, require, sha, write,
)

BOUND = ("workerSha256", "compilerSha256", "engineSha256", "cacheSha256",
         "cacheManifestSha256", "upstreamProjectionSha256", "librarySha256")


def pair(first, second, digest, anchor):
    raw, receipt = record(first, pin(digest))
    other, _ = record(second, digest)
    require(not first.samefile(second) and raw == other == encode(receipt) + b"\n"
            and type(receipt.get("checks")) is dict
            and receipt["checks"].get("externalPinsSha256") == pin(anchor),
            "different or unbound restoration receipts")
    return raw, receipt


def join(first, second, receipt):
    for data, restored in ((first, False), (second, True)):
        require(data["releaseCredit"] is False and data["restored"] is restored
                and len(data["steps"]) == 56, "different library role or coverage")
        for field, key in (("library", "librarySha256"), ("steps", "upstreamProjectionSha256"),
                           ("products", "productsSha256")):
            require(sha(encode(data[field])) == pin(data[key]), "wrong library fingerprint")
    require(pin(first["spawnsSha256"]) != pin(second["spawnsSha256"]) == receipt["spawnsSha256"],
            "unrelated or repeated upstream execution")
    for key in ("format", "library", "steps", "products", "sourcesSha256",
                "actionsSha256", "productsSha256", "librarySha256",
                "upstreamProjectionSha256", "compilerSha256"):
        require(encode(first[key]) == encode(second[key]), "changed restored data")
    for key in ("librarySha256", "upstreamProjectionSha256", "compilerSha256"):
        require(first[key] == receipt[key], "unapproved restored library")
    return first["library"]


def draft(replay, other, digest, anchor, cold, restored, destination):
    authorization, permission, origin = program.prior.authorization()
    raw, review = pair(replay, other, digest, anchor)
    report = program.record(origin["assessmentSha256"])
    _, previous = record(cold / "commission-projection/projection.json", origin["projectionSha256"])
    _, current = record(restored / "restored/projection.json", review["projectionSha256"])
    library = join(previous, current, review)
    lock = {
        "format": "proven.worker-library.v1", "releaseCredit": False, "library": library,
        "coldReceiptSha256": origin["assessmentSha256"], "restoreReceiptSha256": digest,
        **{key: review[key] for key in BOUND},
    }
    program.reviewed(permission, origin, review, lock, report["checks"])
    _, components = record(cold / "worker-components.json", lock["workerSha256"])
    _, cache = record(cold / "worker-cache.json", lock["cacheManifestSha256"])
    require(components["planSha256"] == program.restore.PLAN
            and report["checks"]["spawnsSha256"] == previous["spawnsSha256"],
            "wrong approved component lineage")
    proposal(components["plan"])
    files = approved_cache(lock, components["plan"], cache)
    require(len(files) == review["checks"]["cacheFiles"]
            and program.prior.authorization() == (authorization, permission, origin),
            "authorization changed")
    payload = encode(lock) + b"\n"
    key = sha(payload)
    folder = directory(destination.parent) / destination.name
    require(folder == destination.absolute() and not folder.is_relative_to(program.REPO),
            "use separate private scratch outside the checkout")
    fresh(folder, 0o700)
    for name, value in ((digest, raw), (key, payload)):
        target = folder / (name + ".json")
        write(target, value)
        require(record(target, name)[0] == value, "changed draft")
    return key


if __name__ == "__main__":
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("replay", "other", "cold", "restored", "destination"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--digest", required=True)
    parser.add_argument("--anchor", required=True)
    print("Private library candidate", draft(**vars(parser.parse_args())))
