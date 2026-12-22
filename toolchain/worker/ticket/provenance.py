"""Verify the two separately built ticket images in a pinned observer archive.

Archive selection and the worker digest are checked independently by acquire.
The extra checks here run before any projected compiler is exposed.
"""

import hashlib
import re

IMAGE = "9980da911864f150123f594c692a61f4950289f77c9c538c1fda1681ffd30e01"
BASE = "178810e5606b0129"
PROJECTED = "2f46b677e431d02d"
PROJECTION = "f6b4fbc4cb010665270cb27bc597c95a0d165d8936d8ea0e8f9b94d2aa661eef"
PRISTINE = {
    "upstream.txt": "de123b9ce7c3c39b2269a054012d83382a5ab6877ed1346df986805bb50fa3fb",
    "predecessor.json": "515f325bc0e5fe757d2f71e31fc6474ed0d40073a87d913990815a621f7f9707",
    "base-inputs.sha256": "f9c9630902eb564a51b5a8bba520b2e0a6061e51e813e1b78c37970a60a6cf17",
    "musl-crates.sha256": "c19540296b3ea8a0d328033ada1a76f5ea017eee7e17a2126ea2ba6fbec5720d",
    "musl-rust.sha256": "4618185efbbce6cf2ce2639a73d0b6b5cfc438aa18565ef7451f035c0ae0866b",
    "musl-pristine/rattle.sha256": "ef0ead44e86d203c706a636b78669054abc21ac8dcb01eb13f3a4b9171ab99ed",
    "musl-pristine/outputs.sha256": "72836f15881b4d7670e67832d6abb3c65ec65e8e7a0d3cf03271ef1e06200fdb",
}
ABI = {
    "image.Cargo.lock": "f1c2682ae46386952fd0be5120ea784175a7103a78b39f86190bf4869525ed6a",
    "antt.shims": "76df0453892dd62eb9e6a73e65508c536a7666a4ed3854fa63ef16d51850629b",
    "rattle.imports": "9f56fc0637834d9d2ba09a0b3cd57d51e64cb1173148c7c52696c553425ba25a",
    "rustflags": "1389e48c630a110c8d87fd2a6e788782edb397febc437df00387df127e48123f",
}
SURFACE = {
    "activation.sources": "bc263a9ae5d681a0dc6d2eac0d236e6f401849740874ec68666763555b2501fd",
    "claims.sources": "1bd89fae7f66ba9bbeed51c9d4d02cd785ed9648fa42427eade75acb5647c42f",
    "general.sources": "50f1d3f8170c68a6d2e3ffa57e85d99d72cf918eaee80e4857ce116872470c97",
    "drained.sources": "8fa9f6745e5d357fa1ebeb3b7c429869ad6c535b48dd6c5cfa66d640b8b58da3",
    "projection.sha256": "84d7fa38bca09460885a2b8bd9b8a0bb11580013ac5fb7c25358336f7c599ad5",
}
DELTA = "d9561c1860609c1d89f7c0873d4a06ac2da793fb7dac23d977be86ef042ebddd"
ROOT = "/home/runner/work/Proven/Proven/out/build/evidence/"


def digest(blob):
    return hashlib.sha256(blob).hexdigest()


def require(condition, label):
    if not condition:
        raise ValueError(f"unbound ticket origin at {label}")


def check_files(get, expected):
    for name, value in expected.items():
        require(digest(get(name)) == value, name)


def image(get, role, expected, delta):
    folder = f"musl-{role}/"
    check_files(get, {folder + member: pin for member, pin in ABI.items()})
    check_files(get, {folder + name: delta for name in ("source.after", "source.patch")})
    require(get(folder + "complete") == (role + "\n").encode(), role)
    lines = "".join(
        f"{pin}  {ROOT}{folder}{name}\n"
        for name, pin in [
            ("image.Cargo.lock", ABI["image.Cargo.lock"]),
            ("source.patch", delta),
            ("antt.shims", ABI["antt.shims"]),
            ("rattle.imports", ABI["rattle.imports"]),
        ]
    )
    link = f"{expected}  build/musl-{role}/x86_64-unknown-linux-musl/release/image\n"
    target = ROOT.removesuffix("evidence/") + "copy/rattle/"
    outputs = lines + link.replace("  build/", "  " + target + "build/")
    require(get(folder + "outputs.sha256") == outputs.encode(), "image outputs")
    return link.encode()


def pristine(get):
    check_files(get, PRISTINE)
    image(get, "pristine", IMAGE, digest(b""))


def sources(get):
    check_files(get, SURFACE)
    require(get("projected-source.txt") == PROJECTED.encode() and PROJECTED != BASE, "source id")
    combined = get("projection.sha256") + get("drained.sources")
    require(digest(combined) == PROJECTION, "entire source delta")


def verify(get, expected):
    pristine(get)
    sources(get)
    require(re.fullmatch("[0-9a-f]{64}", expected) and expected != IMAGE, "sidecar identity")
    link = image(get, "drained", expected, DELTA)
    require(get("sidecar.sha256") == link, "image selected for link")
    base = get("musl-pristine/rattle.sha256")
    changed = get("musl-drained/rattle.sha256")

    def roster(blob, prefix):
        result = {}
        for line in blob.decode("ascii").splitlines():
            pin, path = line.split("  ")
            require(path.startswith(prefix) and re.fullmatch("[0-9a-f]{64}", pin), "object claim")
            name = path[len(prefix):]
            require(name not in result, "duplicate object")
            result[name] = pin
        return result

    before, after = roster(base, "build/stage5/"), roster(changed, "build/ticket/")
    require(before.keys() == after.keys() and before != after, "projected objects")
    return {
        "compilerSourceId": PROJECTED, "projectionSha256": PROJECTION,
        "pristineImageSha256": IMAGE, "sidecarImageSha256": expected,
        "deltaSha256": DELTA, "artifacts": len(before),
        "changed": sum(before[name] != after[name] for name in before),
        "releaseCredit": False,
    }
