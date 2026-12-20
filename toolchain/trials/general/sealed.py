"""Read bounded data in the isolated review operator. No code loads from the candidate."""

import hashlib
import json
import os
import re
import stat
from pathlib import Path


class Rejection(ValueError):
    """Stop the operation. Neither data nor a refusal confers permission."""


def need(test, message):
    if not test:
        raise Rejection(message)


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def encode(obj):
    return (
        json.dumps(
            obj, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False
        ).encode()
        + b"\n"
    )


def text(raw):
    need(type(raw) is bytes and b"\0" not in raw, "expected UTF-8 data")
    return raw.decode("utf-8")


def parse(raw):
    def checked(pairs):
        obj = dict(pairs)
        need(len(obj) == len(pairs), "duplicate JSON key")
        return obj

    def integer(value):
        i = int(value)
        need(-(2**63) <= i < 2**64, "outside integer range")
        return i

    def invalid(_):
        raise Rejection("expected bounded integer")

    result = json.loads(
        text(raw),
        object_pairs_hook=checked,
        parse_constant=invalid,
        parse_float=invalid,
        parse_int=integer,
    )
    encode(result)  # Reject escaped lone surrogate code units.
    return result


def pins(tree):
    return {p: digest(data) for p, data in sorted(tree.items())}


def sub(tree, prefix):
    return {p[len(prefix) :]: data for p, data in tree.items() if p.startswith(prefix)}


def fields(obj, names, context):
    need(type(obj) is dict and obj.keys() == set(names.split()), f"wrong {context} fields")


def token(value):
    need(
        type(value) is str and re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,99}", value),
        "invalid identifier",
    )
    return value


def pin(value):
    need(type(value) is str and re.fullmatch("[0-9a-f]{64}", value), "invalid SHA-256")
    return value


def path(value):
    p = Path(value)
    need(
        p.is_absolute() and p != p.parent and str(p) == value and ".." not in p.parts,
        "normalized absolute path required",
    )
    return p


def local(name):
    parts = name.split("/")
    need(
        type(name) is str
        and 0 < len(parts) <= 24
        and all(
            re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,125}", x) or x in (".claude", ".agents")
            for x in parts
        ),
        "unsafe package path",
    )
    return name


def separate(*paths):
    for i, p in enumerate(paths):
        path(str(p))
        for q in paths[:i]:
            need(
                not p.is_relative_to(q) and not q.is_relative_to(p),
                "overlapping output, submission or controls",
            )


def directory(p):
    path(str(p))
    need(p.resolve(strict=True) == p and stat.S_ISDIR(p.lstat().st_mode), "indirect directory")
    return p


FLAGS = os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC | os.O_RDONLY


def file(p, limit=8 << 20, parent=None):
    if parent is None:
        directory(p.parent)
    initial = os.stat(p, follow_symlinks=False, dir_fd=parent)
    need(
        stat.S_ISREG(initial.st_mode)
        and not initial.st_mode & 0o7111
        and initial.st_nlink == 1
        and initial.st_size <= limit,
        "unbounded, executable, special or linked input",
    )
    with os.fdopen(os.open(p, FLAGS, dir_fd=parent), "rb") as stream:
        raw = stream.read(limit + 1)
        final = os.fstat(stream.fileno())
    need(
        os.path.samestat(initial, final)
        and initial.st_ctime_ns == final.st_ctime_ns
        and initial.st_size == len(raw)
        and final.st_nlink == 1,
        "input changed during read",
    )
    return raw


def tree(root):
    data = {}
    total = 0

    def walk(name, parent, prefix):
        nonlocal total
        fd = os.open(name, FLAGS | os.O_DIRECTORY, dir_fd=parent)
        try:
            then = os.fstat(fd)
            found = sorted(os.listdir(fd))
            need(0 < len(found) <= 1024, "empty or oversized directory")
            for part in found:
                rel = local(prefix + part)
                if stat.S_ISDIR(os.stat(part, dir_fd=fd, follow_symlinks=False).st_mode):
                    walk(part, fd, rel + "/")
                else:
                    raw = file(part, parent=fd)
                    total += len(raw)
                    need(len(data) < 4096 and total <= 64 << 20, "package limits")
                    data[rel] = raw
            need(then.st_ctime_ns == os.fstat(fd).st_ctime_ns, "directory changed")
        finally:
            os.close(fd)

    walk(directory(root), None, "")
    return data


def write(root, data):
    parent = directory(root.parent).stat()
    need(
        parent.st_uid == os.geteuid() and stat.S_IMODE(parent.st_mode) == 0o700,
        "private output parent required",
    )
    root.mkdir(mode=0o700)
    for name, content in sorted(data.items()):
        p = root / local(name)
        p.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        directory(p.parent)
        with p.open("xb") as stream:
            stream.write(content)
            stream.flush()
            os.fchmod(stream.fileno(), 0o400)
            os.fsync(stream.fileno())
    need(tree(root) == data, "changed output bytes")
