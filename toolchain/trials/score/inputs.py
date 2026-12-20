"""Data-only reads from an operator's sealed review tree. No action or client imports."""

import hashlib
import json
import re
import stat


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def fields(row, labels):
    require(type(row) is dict and row.keys() == set(labels.split()), "unexpected record fields")
    return row


def natural(value, minimum=0):
    require(type(value) is int and value >= minimum, "invalid count or clock")
    return value


def text(value):
    require(type(value) is str and value.strip() and "\0" not in value, "missing text")
    return value


def token(value):
    require(re.fullmatch("[A-Za-z0-9][A-Za-z0-9._-]{0,159}", text(value)), "invalid identifier")
    return value


def pin(value, length=64):
    require(re.fullmatch(f"[0-9a-f]{{{length}}}", text(value)), "invalid identity")
    return value


def encode(value):
    return (
        json.dumps(
            value, sort_keys=True, ensure_ascii=False, allow_nan=False, separators=(",", ":")
        ).encode()
        + b"\n"
    )


def digest(data):
    return hashlib.sha256(data).hexdigest()


def identity(value):
    return digest(encode(value))


def decode(data, canonical=False):
    def unique(pairs):
        record = dict(pairs)
        require(len(record) == len(pairs), "duplicate JSON key")
        return record

    value = json.loads(data.decode("utf8"), object_pairs_hook=unique)
    normalized = encode(value)
    require(not canonical or normalized == data, "not canonical JSON")
    return value


def same(left, right, reason):
    require(encode(left) == encode(right), reason)


def direct(path, directory=False):
    st = path.lstat()
    require(
        path.is_absolute()
        and path.resolve(strict=True) == path
        and (
            stat.S_ISDIR(st.st_mode) if directory else stat.S_ISREG(st.st_mode) and st.st_nlink == 1
        ),
        "indirect or special evidence file",
    )
    return path


def local(root, name):
    parts = text(name).split("/")
    require(
        len(parts) <= 64
        and all(
            part not in (".", "..") and re.fullmatch(r"[a-zA-Z0-9_.+-]{1,255}", part)
            for part in parts
        ),
        "unsafe input path",
    )
    return root / name


def sha(path):
    with direct(path).open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def raw(path, expected=None, limit=32 << 20):
    target = direct(path)
    require(target.stat().st_size <= limit, "oversized evidence record")
    value = target.read_bytes()
    if expected is not None:
        require(digest(value) == pin(expected), "unrecognized " + path.name)
    return value


def read(path, expected=None, canonical=False):
    return decode(raw(path, expected), canonical)


def path_of(root, reference):
    fields(reference, "path sha256")
    pin(reference["sha256"])
    return local(root, reference["path"])


def linked(root, reference, canonical=False):
    return read(path_of(root, reference), reference["sha256"], canonical)


def confirm(root, reference):
    require(sha(path_of(root, reference)) == reference["sha256"], "changed evidence link")


def tree(root):
    result = {}

    def visit(folder):
        for path in sorted(direct(folder, True).iterdir()):
            if path.is_dir():
                visit(path)
            else:
                result[path.relative_to(root).as_posix()] = sha(path)

    visit(root)
    return result


def sub(rows, prefix):
    return {name[len(prefix) :]: value for name, value in rows.items() if name.startswith(prefix)}


def fingerprint(files):
    return {name: digest(value.encode()) for name, value in files.items()}


def lines(path):
    with direct(path).open("rb") as source:
        for index, value in enumerate(source, 1):
            require(len(value) <= 16 << 20, "oversized line")
            yield index, decode(value, True)


def write(root, name, value):
    data = value if type(value) is bytes else encode(value)
    path = root / name
    with path.open("xb") as stream:
        stream.write(data)
    return digest(data)
