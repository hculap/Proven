"""Small readers for immutable, direct evidence roots. No code in a run is imported."""

import hashlib
import json
import os
from pathlib import Path
import re
import stat


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def encode(obj, *, ordered=False):
    return (json.dumps(obj, ensure_ascii=False, sort_keys=not ordered,
                       allow_nan=False, separators=(",", ":")) + "\n").encode()


def identity(obj):
    return digest(encode(obj))


def parse(raw):
    def pairs(entries):
        result = dict(entries)
        require(len(result) == len(entries), "duplicate JSON key")
        return result

    def invalid(_):
        raise ValueError("nonfinite JSON number")

    return json.loads(raw.decode("utf-8"), object_pairs_hook=pairs, parse_constant=invalid)


def pin(value):
    require(type(value) is str and re.fullmatch("[0-9a-f]{64}", value), "bad SHA-256")
    return value


def relative(name):
    require(isinstance(name, str) and name.isprintable()
            and all(s not in ("", ".", "..") for s in name.split("/"))
            and not set(name).intersection("\\:?#%"), "nonlocal evidence name")
    return name


def direct(path):
    path = Path(path).absolute()
    require(path == path.resolve(strict=True), "indirect input")
    return path


def regular(path):
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1, "indirect or special file")
    return info


def read(path, expected):
    path = direct(path)
    regular(path)
    raw = path.read_bytes()
    require(digest(raw) == pin(expected), "file digest mismatch")
    return raw


def inventory(root):
    root = direct(root)
    require(root.is_dir(), "expected directory")
    files = {}

    def visit(path):
        with os.scandir(path) as entries:
            for entry in entries:
                child = Path(entry.path)
                if entry.is_dir(follow_symlinks=False):
                    visit(child)
                else:
                    before = regular(child)
                    with child.open("rb") as stream:
                        key = str(child.relative_to(root))
                        files[key] = hashlib.file_digest(stream, "sha256").hexdigest()
                    after = regular(child)
                    require((after.st_mtime_ns, after.st_size, after.st_ino)
                            == (before.st_mtime_ns, before.st_size, before.st_ino),
                            "evidence changed during inspection")

    visit(root)
    require(files, "empty evidence tree")
    return files


def sub(files, prefix):
    return {k[len(prefix):]: v for k, v in files.items() if k.startswith(prefix)}


def checked_json(root, files, name, *, canonical=False):
    raw = read(root / relative(name), files[name])
    data = parse(raw)
    require(not canonical or encode(data) == raw, "noncanonical record")
    return data
