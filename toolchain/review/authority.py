"""Independent, inert source and digest handling for SI01 and SI03."""

from __future__ import annotations

import hashlib
import json
import os
import re
import stat
from pathlib import Path

HERE = Path(__file__).resolve(strict=True).parent
REPO = HERE.parents[1]
APP_EXCLUDED = {"out", ".git"}


def require(ok, why):
    if not ok:
        raise ValueError(why)


def compact(value):
    return json.dumps(
        value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False
    ).encode()


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def stamp(value):
    return digest(compact(value))


def parse(raw):
    def pairs(values):
        obj = dict(values)
        require(len(values) == len(obj), "duplicate JSON key")
        return obj

    def invalid(value):
        raise ValueError("nonfinite JSON value " + value)

    return json.loads(raw, object_pairs_hook=pairs, parse_constant=invalid)


def key(value):
    require(
        isinstance(value, str)
        and value.isprintable()
        and "\\" not in value
        and all(part not in ("", ".", "..") for part in value.split("/")),
        f"invalid relative path {value!r}",
    )
    return value


def slug(value):
    require(isinstance(value, str) and re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}", value), "unsafe ID")
    return value


def direct(path, directory=False):
    mode = path.lstat().st_mode
    require(
        (stat.S_ISDIR(mode) if directory else stat.S_ISREG(mode)) and path.resolve(strict=True) == path,
        f"indirect file {path}",
    )
    return path


def read(path):
    before = direct(path).lstat()
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
        current = os.fstat(stream.fileno())
        require(
            stat.S_ISREG(current.st_mode)
            and before.st_nlink == current.st_nlink == 1
            and os.path.samestat(before, current),
            f"unsafe local object {path}",
        )
        data = stream.read()
    end = direct(path).lstat()
    require(
        os.path.samestat(before, end)
        and before.st_ctime_ns == end.st_ctime_ns
        and len(data) == before.st_size,
        f"concurrent edit {path}",
    )
    return data


def pinned(path, sha256):
    raw = read(path)
    require(digest(raw) == sha256, f"external SHA-256 mismatch {path.name}")
    return parse(raw)


def write(path, raw):
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    direct(path.parent, True)
    with path.open("xb") as stream:
        os.fchmod(stream.fileno(), 0o600)
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())


def save(path, value):
    write(path, compact(value) + b"\n")


def snapshot(root, *, project=False):
    """Read the entire direct application, including unknown local additions."""
    pending = [direct(root, True)]
    files = {}
    while pending:
        for path in pending.pop().iterdir():
            if project and path.parent == root and path.name in APP_EXCLUDED:
                direct(path, True)
                continue
            if path.is_dir():
                pending.append(direct(path, True))
            else:
                files[key(path.relative_to(root).as_posix())] = read(path)
    return dict(sorted(files.items()))


def hashes(files):
    return {path: digest(data) for path, data in sorted(files.items())}


def sub(files, name):
    return {path.removeprefix(name + "/"): raw for path, raw in files.items() if path.startswith(name + "/")}


def object_at(files, name):
    return parse(files[key(name)])


def disjoint(*paths):
    for i, path in enumerate(paths):
        for other in paths[i + 1 :]:
            require(
                not (path.is_relative_to(other) or other.is_relative_to(path)),
                f"operator data must be outside the candidate: {path} overlaps {other}",
            )


# The app-specific permission and contract inputs are outside every candidate.
# Review the transitive declaration/generator/definition closure separately
# from ongoing host build and CI changes to the first framework baseline.
SHARED_TREES = (
    "tools/proven/src/generation/",
    "tools/proven/src/manifest/",
    "framework/",
    "runtime/src/",
    "runtime/proofs/",
    "runtime/specs/",
)
SHARED = {
    "tools/proven/Cargo.toml",
    "tools/proven/Cargo.lock",
    "runtime/BUILD.bazel",
    ".bazelrc",
    ".bazelversion",
    "MODULE.bazel",
    "MODULE.bazel.lock",
    "toolchain/compiler.lock.json",
    "toolchain/library.lock.json",
    "toolchain/cycle/acceptance.lock.json",
}
INPUTS = "toolchain/cli/inputs/"
REVIEW_SOURCES = {
    "Proven-PRD.md",
    "Proven-Backlog.yaml",
    "docs/POC-SDK-SCOPE.md",
    "docs/POC-AGENT-SCOPE.md",
    "docs/POC-TRUST-SCOPE.md",
    "docs/reviews/intent-v1.md",
    "docs/reviews/intent-technical.md",
    "docs/reviews/owner-decisions.md",
    "docs/reviews/wire-technical.md",
}
INTENT_REVISION = "5a6e00d2efa708ff7462b4469e13e8ed6258f393"
INTENT_SHA = "c0a42df46bfba8822a9643a3f6794acf6173bed4a673708204d936b312951561"


def reviewed_inputs(project):
    controls = set(SHARED) | REVIEW_SOURCES
    if project == "inventory":
        controls |= {
            "docs/reviews/inventory-proof.md",
            "docs/reviews/m2-verification.md",
            "tests/wire/oracle.py",
            "tests/contract/reference/base.openapi.json",
        }
    if project == "echo":
        controls |= {"tests/general/expect.py", "tests/general/cases.py", "tests/general/api.toml"}
    if project in {"hello", "inventory"}:
        controls.update(
            INPUTS + key + "/" + slug(project) + ".json"
            for key in ("reviews", "claims", "checks", "mutations")
        )
        controls.add(INPUTS + "clauses/" + slug(project) + ".txt")
    if project == "hello":
        controls.add(INPUTS + "references/hello.json")
    return controls


def verify_pin(baseline, project):
    require(
        baseline["format"] == 1
        and baseline["project"] == slug(project)
        and re.fullmatch("[0-9a-f]{40}", baseline["revision"])
        and baseline["controller"]["docs/reviews/intent-v1.md"] == INTENT_SHA
        and baseline["intentRevision"] == INTENT_REVISION
        and reviewed_inputs(project) <= baseline["controller"].keys()
        and all(any(k.startswith(tree) for k in baseline["controller"]) for tree in SHARED_TREES),
        "unrecognized external baseline",
    )
    for section in ("application", "generated", "controller"):
        require(
            baseline[section]
            and all(key(k) and re.fullmatch(r"[0-9a-f]{64}", v) for k, v in baseline[section].items()),
            "invalid measured input set",
        )


def role(project):
    return INPUTS + "reviews/" + slug(project) + ".json"


def permissions(files, project):
    path = role(project)
    if path not in files:
        return {"source": None, "profile": "NO_EXTERNAL_GRANT", "writable": []}
    review = object_at(files, path)
    require(
        review["project"] == project and review["baseline"] == "examples/" + project,
        "misbound project policy",
    )
    rights = [key(item) for item in review["writable"]]
    require(len(rights) == len(set(rights)), "repeated permission")
    return {"source": path, "profile": review["profile"], "writable": sorted(rights)}


def read_controller(root, project):
    files = {path: read(root / path) for path in reviewed_inputs(project)}
    for tree in SHARED_TREES:
        files.update({tree + name: raw for name, raw in snapshot(root / tree).items()})
    return dict(sorted(files.items()))
