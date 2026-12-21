"""Emit NUL-delimited paths for finalized, non-reusable checker and job evidence."""

import hashlib
import json
import os
import re
import stat
import sys
from pathlib import Path

CHECKER = {
    "identities.json",
    "invocation.json",
    "process.json",
    "session.json",
    "stderr",
    "stdin",
    "stdout",
}
JOB = re.compile(r"p-[0-9a-f]{32}")
DIRECT = re.compile(
    r"(?:developer(?:-pilot)?|iteration)/state/(?:((?:checks|dev|background|strict))/)?"
    r"(?:controller|guest/cache/proven/[a-f0-9]{64})"
)


def direct_bytes(path):
    item = path.lstat()
    if stat.S_ISREG(item.st_mode) and item.st_nlink == 1:
        return path.read_bytes()
    raise ValueError(f"indirect observation {path}")


def closed(path):
    """A private job can have a pending launch challenge. Never export one."""
    try:
        if path.name == "final.json":
            root = path.parents[3]
            owner = path.parent.name
            if (
                not DIRECT.fullmatch(str(root))
                or path.parent.parent != root / "checker/requests"
                or not re.fullmatch("[1-9][0-9]{0,19}", owner)
            ):
                return []
            record = json.loads(direct_bytes(path))
            files = record["files"]
            if (
                record["status"] in ("consumed", "refused")
                and record["challenge"]["request"] == int(owner)
                and files.keys() <= CHECKER
                and all(
                    hashlib.sha256(direct_bytes(path.with_name(k))).hexdigest() == v
                    for k, v in files.items()
                )
            ):
                return [path, *(path.with_name(k) for k in files)]
        elif (
            path.parent.name == "background"
            and DIRECT.fullmatch(str(path.parents[1]))
            and path.suffix == ".json"
            and JOB.fullmatch(path.stem)
        ):
            doc = json.loads(direct_bytes(path))
            if (
                doc["jobId"] == path.stem
                and doc["phase"] == "DONE"
                and doc["challenge"] is None
            ):
                return [path]
    except (OSError, ValueError, TypeError, KeyError, AttributeError, IndexError):
        return []
    return []


def emit(base):
    for folder, dirs, names in os.walk(base, followlinks=False):
        root = Path(folder)
        if "final.json" in names or root.name == "background":
            for name in names:
                if name.endswith(".json"):
                    for path in closed(root / name):
                        sys.stdout.buffer.write(os.fsencode(path) + b"\0")
        dirs[:] = [
            x
            for x in dirs
            if x not in ("home", "tmp", "my-api", "development", "ids", "work")
        ]


if __name__ == "__main__":
    if sys.argv[1:] not in (["developer/state"], ["developer-pilot/state"], ["iteration/state"]):
        raise SystemExit(2)
    emit(sys.argv[1])
