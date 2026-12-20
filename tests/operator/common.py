"""Inert readers shared by the independent operator scope and observation tools."""

import hashlib
import json
import os
import re
import stat
from pathlib import Path


def require(good, reason):
    if not good:
        raise ValueError(reason)


def path(s):
    p = Path(s)
    require(
        p.is_absolute() and p.parent != p and ".." not in p.parts and str(p) == s and s.isprintable(),
        "absolute path required",
    )
    return p


def pin(value):
    require(isinstance(value, str) and re.fullmatch(r"[a-f0-9]{64}", value), "expected a lowercase SHA-256")
    return value


def direct(p, dir=False):
    st = p.lstat()
    require(
        (stat.S_ISDIR(st.st_mode) if dir else stat.S_ISREG(st.st_mode) and st.st_nlink == 1)
        and p.resolve(strict=True) == p,
        f"invalid or indirect path {p}",
    )
    return p


def sha(p):
    with direct(p).open("rb") as file:
        return hashlib.file_digest(file, "sha256").hexdigest()


def compact(item):
    return json.dumps(
        item, ensure_ascii=False, separators=(",", ":"), sort_keys=True, allow_nan=False
    ).encode()


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def parse(raw):
    def pairs(values):
        obj = dict(values)
        require(len(values) == len(obj), "duplicate field")
        return obj

    def invalid(value):
        raise ValueError(f"nonfinite number {value}")

    return json.loads(raw, object_pairs_hook=pairs, parse_constant=invalid)


def read(p, pinned=None):
    raw = direct(p).read_bytes()
    require(pinned is None or digest(raw) == pinned, f"changed {p.name}")
    return parse(raw)


def put(p, raw):
    p.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    direct(p.parent, True)
    with p.open("xb") as file:
        os.fchmod(file.fileno(), 0o600)
        file.write(raw)
        file.flush()
        os.fsync(file.fileno())
    require(sha(p) == digest(raw), f"changed output {p.name}")


def save(p, item):
    put(p, compact(item) + b"\n")


def tree(root, skip=()):
    pending = [direct(root, True)]
    result = {}
    while pending:
        for f in pending.pop().iterdir():
            if f.parent == root and f.name in skip:
                direct(f, True)
                continue
            if f.is_dir():
                pending.append(direct(f, True))
            else:
                key = f.relative_to(root).as_posix()
                require("\\" not in key and key.isprintable(), f"invalid file {key}")
                result[key] = sha(f)
    return dict(sorted(result.items()))


def distinct(*paths):
    for i, p in enumerate(paths):
        for other in paths[i + 1 :]:
            require(not (p.is_relative_to(other) or other.is_relative_to(p)), "overlapping operator roots")
