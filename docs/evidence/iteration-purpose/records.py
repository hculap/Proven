"""Strict data readers for a read-only, isolated review. No target execution."""
import hashlib
import json
import re
import stat
from pathlib import Path, PurePosixPath

BASE = Path("/subject")
INST = BASE / "installed"
E = INST / "evidence"
OBS = E / "exercise"
CAP = OBS / "result/capture"
PROJECT = "/work/guest/my-api"
RUNS = E / "exercise-state/guest/my-api/out"
CTRL = BASE / "controller"
INDEX = BASE / "purpose-review/index/purpose-index.json"
RULES = Path("/rules")
BAZEL = Path("/bazel.data")
BIN = "bazel-out/k8-fastbuild/bin/"
COMPILER = BIN + "external/rattle+/rattle"
JAVA = "embedded_tools/jdk/bin/java"
HELPER = "embedded_tools/jdk/lib/jspawnhelper"
WRAPPER = "process-wrapper"
SANDBOX = "linux-sandbox"
TOOLS = {JAVA, HELPER, WRAPPER, SANDBOX}
APPTEST = BIN + "app/hello_test_harness"
RTTEST = BIN + "runtime/runtime_test_harness"
PREFIX = "/home/.cache/bazel/_bazel_tester/"
HEX = re.compile("[0-9a-f]{64}")
RUN = re.compile("p-[0-9a-f]{32}")
GAP = "compiler path without a matching spawn input"


class Refusal(Exception):
    """Fixed diagnostic codes only. No subject-controlled text in output."""


def need(ok, code):
    if not ok:
        raise Refusal(code)


def canonical(obj):
    return json.dumps(obj, sort_keys=True, ensure_ascii=False, separators=(",", ":"), allow_nan=False).encode()


def same(actual, expected, code):
    # JSON booleans, integers and floats must remain distinct.
    need(canonical(actual) == canonical(expected), code)


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def identity(obj):
    return digest(canonical(obj))


def one(rows, code):
    values = list(rows)
    need(len(values) == 1, code)
    return values[0]


def unique(pairs):
    out = {}
    for key, value in pairs:
        need(key not in out, "duplicate-key")
        out[key] = value
    return out


def keyed(rows, key="id"):
    return unique((r[key], r) for r in rows)


def invalid(_):
    raise Refusal("invalid-number")


def parse(raw):
    return json.loads(raw, object_pairs_hook=unique, parse_constant=invalid)


def regular(file, limit=64 << 20):
    st = file.lstat()
    need(stat.S_ISREG(st.st_mode) and st.st_size <= limit, "file-kind-or-size")
    return st.st_size


def raw(file):
    regular(file)
    return file.read_bytes()


def sha(file):
    regular(file, 256 << 20)
    with file.open("rb") as src:
        return hashlib.file_digest(src, "sha256").hexdigest()


def ref(file):
    return dict(file=str(file.relative_to(E)), sha256=sha(file))


def read(file):
    return parse(raw(file))


def lines(file):
    return [parse(line) for line in raw(file).splitlines()]


def stream(file):
    text = raw(file).decode()
    reader = json.JSONDecoder(object_pairs_hook=unique, parse_constant=invalid)
    pos = 0
    while pos < len(text):
        if text[pos] in " \t\r\n":
            pos += 1
            continue
        row, pos = reader.raw_decode(text, pos)
        need(type(row) is dict, "spawn-object")
        yield row


def relative(name):
    parts = PurePosixPath(name).parts
    need(parts and not name.startswith("/") and ".." not in parts and "\\" not in name
         and "\0" not in name and "/".join(parts) == name, "unsafe-relative-name")
    return name


def tree(root):
    need(stat.S_ISDIR(root.lstat().st_mode), "directory-kind")
    files = {}
    for file in root.rglob("*"):
        if not stat.S_ISDIR(file.lstat().st_mode):
            files[relative(str(file.relative_to(root)))] = sha(file)
    return files


def below(table, prefix):
    return {k[len(prefix):]: v for k, v in table.items() if k.startswith(prefix)}

