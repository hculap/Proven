"""Import two observed static x86 client builds. Never execute either on the runner."""

import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).absolute().parent
REPO = HERE.parents[2]
sys.path.insert(0, str(REPO / "toolchain"))
import artifacts as api
from worker.ticket import acquire as ticket

WORK = REPO / "out/build"
RUN = {
    "run": 50934792607,
    "commit": "1d7f7c9ab736cbf9c083a94a4f3cdb29faef566f",
    "repository": "hculap/Proven",
    "attempt": 1,
    "branch": "feat/proven-native",
    "workflow": ".github/workflows/client-build.yml",
}
RECORDS = {
    "first": {
        "name": "client-first-1",
        "id": 17494018774,
        "size_in_bytes": 596908,
        "digest": "sha256:4c1940a15b62873921a8d8eaace6d36be72f2aee072d01ad27ab25ac6925a726",
    },
    "second": {
        "name": "client-second-1",
        "id": 17495116892,
        "size_in_bytes": 596899,
        "digest": "sha256:2109da0e9779f39c93759ef884a128216d442a7679162f45198a232fefd6e562",
    },
}
ARCHIVES = {
    "first": "842a0c05a601a9ef9da9666ddb0b7a18aea14e72135a1ba0e11277f48f7b896c",
    "second": "46155d8c1cae5d9c0280c323a980eb80507986a03470783da0010ffd96402778",
}
CLIENT = "c5ab771a1c61393e8863e073ed43a2fd4f80b252519f911fd3db9b9ff4845fee"
FILE = "tools/proven/examples/compiler-client.rs"
SOURCE = "6d2c6ff24f913351bd064c256571cd0fbc257ecde321057b32ecbbef3e47adc0"


def encoded(value):
    return (json.dumps(value, separators=(",", ":"), sort_keys=True) + "\n").encode()


def receipt():
    return encoded({
        "format": "proven.commission-client.v1",
        "run": RUN,
        "published": RECORDS,
        "archives": ARCHIVES,
        "clientSha256": CLIENT,
        "source": FILE,
        "sourceSha256": SOURCE,
        "releaseCredit": False,
    })


def fetch():
    api.require(
        api.run_info(RUN["run"], RUN["commit"], "client-build") == RUN,
        "unexpected client build",
    )
    for name, record in RECORDS.items():
        api.require(api.lookup(RUN["run"], record["name"]) == record, "client provenance")
        path = WORK / "clients" / name
        api.download(record, path)
        api.require(list(path.iterdir()) == [path / "client.tar.zst"], "client package shape")
    ticket.acquire(projected=True)


def member(path, key):
    # Inspect only pre-authorized archives with bounded input bytes, to stdout.
    return subprocess.check_output(
        ["tar", "--zstd", "-xOf", path, key], stdin=subprocess.DEVNULL,
        timeout=120, env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"},
    )


def client(root):
    api.require(api.digest(REPO / FILE) == SOURCE, "unregistered client source")
    images = []
    for name, pin in ARCHIVES.items():
        archive = root / name / "client.tar.zst"
        api.require(
            archive.resolve(strict=True) == archive and archive.stat().st_nlink == 1
            and api.digest(archive) == pin, "client build archive changed",
        )
        record = "result/evidence/"
        src = member(archive, record + "proven.sha256").splitlines()
        image = member(archive, "result/compiler-client")
        api.require(
            len(image) == 1_062_200 and hashlib.sha256(image).hexdigest() == CLIENT
            and src.count(f"{SOURCE}  {FILE}".encode()) == 1
            and member(archive, record + "source.txt") == (RUN["commit"] + "\n").encode()
            and member(archive, record + "client.sha256") == (CLIENT + "  compiler-client\n").encode()
            and api.digest(archive) == pin, "client ELF, source or receipt changed",
        )
        images.append(image)
    api.require(len(images) == 2 and images[0] == images[1], "different client rebuilds")
    return images[0]


if __name__ == "__main__":
    os.umask(0o077)
    api.require(sys.argv[1:] == ["fetch"], "expected authenticated import")
    fetch()
