"""Preserve sealed checker evidence on observation failure. No live state or verdicts."""

import hashlib
import json
import os
import re
import stat
import sys
from pathlib import Path

HERE = Path(__file__).absolute().parent
sys.path.insert(0, str(HERE.parent))
from closed import CHECKER

NAME = re.compile(r"[1-9][0-9]{0,19}")


def blob(path):
    item = path.lstat()
    if (
        stat.S_ISREG(item.st_mode)
        and item.st_nlink == 1
        and item.st_size <= 64 * (1 << 20)
    ):
        return path.read_bytes()
    raise ValueError("unexpected entry")


def direct(path):
    return path.resolve(strict=True) == path and path.is_dir()


def record(raw):
    def unique(items):
        data = dict(items)
        if len(data) != len(items):
            raise ValueError("duplicate key")
        return data

    return json.loads(raw, object_pairs_hook=unique)


def closed(path):
    if not NAME.fullmatch(path.name) or not direct(path):
        return {}
    raw = blob(path / "final.json")
    doc = record(raw)
    if (
        doc.keys() != {"challenge", "status", "files", "failure"}
        or doc["files"].keys() != CHECKER
    ):
        return {}
    challenge = doc["challenge"]
    if (
        doc["status"] not in ("refused", "consumed")
        or challenge.keys() != {"request", "nonce"}
        or not all(type(n) is int and 0 < n < 2**64 for n in challenge.values())
        or str(challenge["request"]) != path.name
    ):
        return {}
    output = {"final.json": raw}
    for key, pin in doc["files"].items():
        name = key
        if key == "stdout" and (path / "lost-stdout").exists():
            if doc["status"] != "refused" or doc["failure"] != {
                "kind": {"cause": "storage"},
                "message": "missing checker trace file",
                "request": int(path.name),
            }:
                return {}
            name = "lost-stdout"
        data = blob(path / name)
        if hashlib.sha256(data).hexdigest() != pin:
            return {}
        output[name] = data
    if (
        set(os.listdir(path)) != output.keys() | {"work"}
        or not direct(path / "work")
        or any((path / "work").iterdir())
        or record(output["session.json"])["challenge"] != challenge
    ):
        return {}
    return output


def retain(base):
    evidence = base / "evidence"
    cache = base / "state/guest/cache/proven"
    if not cache.exists() or not direct(cache) or not direct(evidence):
        return
    if (evidence / "audit/process.json").is_file() and record(
        blob(evidence / "audit/process.json")
    )["exit"] == 0:
        return
    output = evidence / "failed-terminal"
    output.mkdir(mode=0o700)
    kept = skipped = 0
    for private in sorted(cache.iterdir()):
        requests = private / "checker/requests"
        if (
            not re.fullmatch("[a-f0-9]{64}", private.name)
            or not requests.exists()
            or not direct(requests)
        ):
            continue
        for path in sorted(requests.iterdir()):
            try:
                payload = closed(path)
            except (
                OSError,
                ValueError,
                TypeError,
                KeyError,
                AttributeError,
                RecursionError,
            ):
                payload = {}
            if not payload:
                skipped += 1
                continue
            dst = output / private.name / path.name
            dst.mkdir(mode=0o700, parents=True)
            for name, data in payload.items():
                with (dst / name).open("xb") as stream:
                    stream.write(data)
            kept += 1
    print(
        "Failure-only evidence. Retained closed requests",
        kept,
        "omitted entries",
        skipped,
    )


if __name__ == "__main__":
    os.umask(0o077)
    retain(Path.cwd() / "developer")
