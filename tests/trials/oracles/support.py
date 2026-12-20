"""Private evaluator primitives. Only an external controller supplies trust pins."""

import hashlib
import json
import re
import stat
from pathlib import Path


class Rejection(ValueError):
    """The measured behavior or submitted records do not satisfy this task."""


class Unavailable(RuntimeError):
    """Required external trust or execution prerequisites are unavailable."""


def need(ok, message):
    if not ok:
        raise Rejection(message)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def is_sha(value):
    return isinstance(value, str) and re.fullmatch("[0-9a-f]{64}", value) is not None


def identifier(value):
    return isinstance(value, str) and re.fullmatch("[A-Za-z0-9][A-Za-z0-9_.-]{0,159}", value) is not None


def safe_path(value):
    need(isinstance(value, str) and value and "\\" not in value and value.isprintable()
         and all(p not in ("", ".", "..") for p in value.split("/")), "unsafe evidence path")
    return value


def direct(path, directory=False):
    mode = path.lstat().st_mode
    need(path.is_absolute() and path.resolve(strict=True) == path
         and (stat.S_ISDIR(mode) if directory else stat.S_ISREG(mode)), "noncanonical or indirect path")
    return path


def file_hash(path):
    direct(path)
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def verified(path, expected):
    direct(path)
    data = path.read_bytes()
    need(is_sha(expected) and digest(data) == expected, f"unmatched digest for {path.name}")
    return data


def packed(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"),
                      allow_nan=False).encode("utf-8")


def _unique(items):
    output = {}
    for key, value in items:
        need(key not in output, "duplicate JSON member")
        output[key] = value
    return output


def _invalid(_):
    raise Rejection("non-JSON number")


def decode(data):
    try:
        obj = json.loads(data.decode("utf-8"), object_pairs_hook=_unique, parse_constant=_invalid)
        # JSON loads accepts isolated surrogate escapes and can turn a legal
        # exponent into an infinity. Neither is a supported record value.
        packed(obj)
        return obj
    except (ValueError, RecursionError) as error:
        raise Rejection("invalid JSON document") from error


def record(value, fields):
    need(isinstance(value, dict) and value.keys() == set(fields), "unexpected record fields")
    return value


def write(path, value):
    with path.open("xb") as output:
        output.write(packed(value) + b"\n")


def evaluator_pin():
    root = Path(__file__).resolve().parent
    return digest(packed({p.name: file_hash(p) for p in root.glob("*.py") if not p.name.startswith("test_")}))
