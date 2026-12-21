"""Rust-only addendum for an exclusive, disposable general ticket copy.

Invoke from copy/rattle after verifying the pristine Rust image reproduction
and applying the general Rattle source projection. No changes to the ABI,
upstream checkout, measured compiler, normal launcher or proof rules.
"""

import os
import stat
import sys
import tempfile
from hashlib import sha256
from pathlib import Path

HERE = Path(__file__).absolute().parent
GENERAL = "50f1d3f8170c68a6d2e3ffa57e85d99d72cf918eaee80e4857ce116872470c97"
METER = "antt/crates/antt-meter/src/lib.rs"
CHECK = "rattle/compiler/antt-facade/src/check.rs"
BEFORE = {
    METER: "951538a84c3c4d0bb6596acd3ee82d2bbefb32b006fb8b347b0831aa876415b3",
    CHECK: "3044b2409ad92cccd6e9adff51800a22f5694fd48aaeb90bcb0684d1326b72b0",
}
SCOPE = "d76f7305e979c7acb1455b3f41061fd784e0087b27bd38e4f2b296e1d096513e"
AFTER = "8fa9f6745e5d357fa1ebeb3b7c429869ad6c535b48dd6c5cfa66d640b8b58da3"
LIMIT = 65536


def digest(data):
    return sha256(data).hexdigest()


def direct(path):
    meta = path.lstat()
    if not (
        stat.S_ISREG(meta.st_mode)
        and meta.st_nlink == 1
        and meta.st_size <= LIMIT
        and path.resolve(strict=True) == path
    ):
        raise ValueError(f"indirect or oversized {path.name}")
    return meta


def verified(path, pin):
    meta = direct(path)
    with path.open("rb") as stream:
        data = stream.read(LIMIT + 1)
        if not os.path.samestat(meta, os.fstat(stream.fileno())):
            raise ValueError("file changed while reading")
    if len(data) != meta.st_size or digest(data) != pin:
        raise ValueError(f"different {path.name}")
    return data


def once(data, before, after):
    if data.count(before) != 1:
        raise ValueError("unexpected meter anchor")
    return data.replace(before, after)


def project():
    root = Path.cwd()
    copy = root.parent
    if (
        root.name != "rattle"
        or copy.name != "copy"
        or direct(copy / ".disposable-observer").st_size
        or any(os.path.lexists(site / ".git") for site in (root, copy, copy / "antt"))
    ):
        raise ValueError("private compiler copy required")

    general = verified(HERE.parent / "general/projected.sha256", GENERAL)
    for line in general.decode("ascii").splitlines():
        pin, path = line.split(" ")
        verified(root / path, pin)
    scope = verified(HERE / "scope.rs", SCOPE)
    expected = verified(HERE / "projected.sha256", AFTER)
    sources = {path: verified(copy / path, pin) for path, pin in BEFORE.items()}

    # Keep one original, typed FOUND. Relocate its declaration only.
    old = (
        b"    // (one for the process, since hosts call `left`, `free` and `default_limit`, which take no state)\n"
        b"    static FOUND: Mutex<Option<Found>> = Mutex::new(None);\n"
    )
    meter = once(sources[METER], old, b"")
    anchor = b"/// The control groups that this process stands in."
    sources[METER] = once(meter, anchor, scope + b"\n" + anchor)

    # All normal, rejected and unwinding reports keep the guard until the
    # native checking thread has joined. The scheduler callback owns a guard.
    join = b"    antt_terms::with_large_stack(move |stack| Report(work(stack)))\n"
    check = once(sources[CHECK], join, b"    let _report_meter = antt_meter::meter_scope();\n" + join)
    wrapped = b"        places: Some(Arc::new(Threads::new(threads, || {\n"
    held = (
        b"        places: Some(Arc::new(Threads::new(threads, {\n"
        b"            let meter = antt_meter::meter_scope();\n"
        b"            move || {\n"
        b"                let _keep_alive = &meter;\n"
        b"                antt_meter::left(u64::MAX)\n"
        b"            }\n"
    )
    sources[CHECK] = once(check, wrapped + b"            antt_meter::left(u64::MAX)\n", held)

    result = b"".join(f"{digest(blob)} {name}\n".encode() for name, blob in sources.items())
    if result != expected:
        raise ValueError("unexpected projected Rust source")

    # Stage both before replacing either. Discard the private copy on failure.
    with tempfile.TemporaryDirectory(dir=copy) as temp:
        for name, blob in sources.items():
            dest = Path(temp) / Path(name).name
            dest.write_bytes(blob)
            dest.chmod(direct(copy / name).st_mode & 0o777)
        for name in sources:
            os.replace(Path(temp) / Path(name).name, copy / name)
            verified(copy / name, digest(sources[name]))
    return result


if __name__ == "__main__":
    if len(sys.argv) != 1:
        raise ValueError("unexpected projection argument")
    sys.stdout.buffer.write(project())
