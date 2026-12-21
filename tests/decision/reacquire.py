"""Reacquire one selected release's GitHub records and replay the independent reader.

Only fetch uses the network. Neither phase imports an application or runs
any file from a downloaded archive. A match never issues a release decision.
"""

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).absolute().parents[2]
RELEASES = {
    "r6": (
        "98b1f8a1608dc87f0eea60d5c25805b9879ee582200eb0499ff7392c244a4372",
        "e622f4cd2a2f13959a33a4510a006a1796a455c6",
    ),
    "r7": (
        "1168a0287955f7453325627c1d70695a2c9dce4483b9dea24c033bb5dc6d9f48",
        "7401ad6ebaa7fc51324fbec66a004ba59309ebcb",
    ),
    "r8": (
        "6906e68049a8929bf9d03fcc1c82f8c8f7b0f8fe27d469acfaf4848b0a510cfb",
        "7dde37421827058d57ae24aa291c838d573a4dab",
    ),
    "r9": (
        "c86319b728cd4824f4b82571075df116bc7b17df014953b98a2fe5603e26fe98",
        "eb28db19e760a4a5729c2cd87b154959b521aa1c",
    ),
}
COLLECTOR = "toolchain/decision_controls/collect.py"
AUDITOR = "tests/decision/audit.py"


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def digest(path):
    require(
        path.absolute() == path.resolve() and path.is_file(),
        f"expected direct file {path}",
    )
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def encode(row):
    return (
        json.dumps(
            row,
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
            allow_nan=False,
        ).encode()
        + b"\n"
    )


def load_selection(release="r6"):
    require(release in RELEASES, "unsupported control selection")
    pin, revision = RELEASES[release]
    selection = ROOT / f"docs/evidence/controls-{release}/prepared.json"
    require(digest(selection) == pin, "different control selection")
    fixed = json.loads(selection.read_bytes())
    require(
        fixed["format"] == "proven.decision.reacquire.v1"
        and fixed["target"] == revision
        and len(fixed["groups"]) == 12,
        "selection format",
    )
    for path, pin in fixed["inputs"].items():
        require(digest(ROOT / path) == pin, f"changed reader {path}")
    return fixed


def capture(directory, group, row, fetch):
    old = row["hosted"].copy()
    old.pop("captureSha256")
    old.pop("observationSha256")
    match = re.fullmatch(r"gh-([1-9][0-9]*)-1", old["runId"])
    require(match and old["group"] == group, "unexpected worker")
    key = match[1] + "-" + group
    dest = directory / key
    if fetch:
        subprocess.run(
            [
                sys.executable,
                "-IBS",
                COLLECTOR,
                "--run",
                match[1],
                "--revision",
                old["source"],
                "--group",
                group,
                "--out",
                str(dest),
            ],
            cwd=ROOT,
            check=True,
        )
    path = dest / "capture.json"
    pin = digest(path)
    current = json.loads(path.read_bytes())
    require(
        current.pop("observationSha256") == digest(dest / "observed.json"),
        "different observation bytes",
    )
    require(
        current == old and digest(dest / "decision.tar.zst") == old["archiveSha256"],
        "other archive or job",
    )
    return {
        "capture": key + "/capture.json",
        "captureSha256": pin,
        "archiveSha256": old["archiveSha256"],
        "runId": old["runId"],
        "revision": old["source"],
    }


def compare(fixed, document, index_sha):
    require(
        document["format"] == "proven.decision.matrix.v1"
        and document["status"] == "MATCH"
        and document["scope"] == "PREPARED_CONSUMERS_ONLY"
        and document["revision"] == fixed["target"]
        and document["auditorSha256"] == fixed["inputs"][AUDITOR]
        and document["indexSha256"] == index_sha
        and document["groups"].keys() == fixed["groups"].keys()
        and document["conflicts"] == {}
        and document["differences"] == {}
        and document["productSha256"] == fixed["product"],
        "different control matrix",
    )
    for name, row in fixed["groups"].items():
        result = document["groups"][name].copy()
        hosted = result.pop("hosted")
        for field in ("observationSha256", "captureSha256"):
            require(
                re.fullmatch("[0-9a-f]{64}", hosted[field]),
                "incomplete new acquisition",
            )
            hosted[field] = row["hosted"][field]
        require(
            hosted == row["hosted"]
            and hashlib.sha256(encode(result)).hexdigest() == row["replaySha256"]
            and len(result["calls"]) == row["calls"]
            and result["counts"] == row["counts"]
            and {key: value["controls"] for key, value in result["coverage"].items()}
            == row["controls"],
            f"different replay for {name}",
        )


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("phase", choices=("fetch", "verify"))
    parser.add_argument("directory", type=Path)
    parser.add_argument("--release", choices=RELEASES, default="r6")
    args = parser.parse_args()
    directory = args.directory.absolute()
    fetch = args.phase == "fetch"
    fixed = load_selection(args.release)
    if fetch:
        directory.mkdir(mode=0o700)
    groups = {
        name: capture(directory, name, row, fetch)
        for name, row in fixed["groups"].items()
    }
    index = directory / "index.json"
    request = encode(
        {
            "format": "proven.decision.index.v1",
            "revision": fixed["target"],
            "groups": groups,
        }
    )
    if fetch:
        with index.open("xb") as stream:
            stream.write(request)
        print("Prepared", len(groups), "captures", digest(index))
        return
    require(digest(index) == hashlib.sha256(request).hexdigest(), "wrong input index")
    result = subprocess.run(
        [
            sys.executable,
            "-IBS",
            AUDITOR,
            "--index",
            str(index),
            "--index-sha256",
            digest(index),
        ],
        check=True,
        stdout=subprocess.PIPE,
        cwd=ROOT,
    )
    compare(fixed, json.loads(result.stdout), digest(index))
    sys.stdout.buffer.write(result.stdout)


if __name__ == "__main__":
    os.umask(0o077)
    try:
        main()
    except (
        OSError,
        KeyError,
        TypeError,
        ValueError,
        subprocess.CalledProcessError,
    ) as err:
        sys.exit(f"Unverified control capture. {err}")
