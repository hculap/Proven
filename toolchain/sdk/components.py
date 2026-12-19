"""Identify the pinned Bazel repository inputs and preserve upstream notices.

Run offline after verifying repositories.sha256. Never unpack a repository
archive as a directory or execute its contents here. Retain the component
and path of each license, referencing one exact copy by content digest.
"""

import argparse
import base64
import hashlib
import json
import re
import tarfile
import tempfile
import tomllib
import zipfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
LICENSE = re.compile(
    r"(?i)^(?:copying|licen[cs]es?|notice|copyright|third[-_]party[-_]notices)(?:[-_.].*)?$"
)
KOTLIN_RULES = "3b772976fec7bdcda1d84b9d39b176589424c047eb2175bed09aac630e50af43"
KOTLIN_LICENSE = {
    "source": "https://raw.githubusercontent.com/bazelbuild/rules_kotlin/fe0d4604479990e56b075ad6ea99671af46dc172/LICENSE",
    "sha256": "cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30",
}


def sha(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def content(name, stream, notices, output):
    # The unmodified original archive is itself also shipped.
    if not LICENSE.fullmatch(Path(name).name):
        return
    # Rust ships a large aggregate COPYRIGHT.html. Stream the complete file
    # without keeping another copy in memory or trusting a member pathname.
    h = hashlib.sha256()
    with tempfile.NamedTemporaryFile(dir=output, delete=False) as tmp:
        while chunk := stream.read(1 << 20):
            h.update(chunk)
            tmp.write(chunk)
    digest = h.hexdigest()
    dest = output / digest
    if dest.exists():
        Path(tmp.name).unlink()
    else:
        Path(tmp.name).replace(dest)
        dest.chmod(0o444)
    if sha(dest) != digest:
        raise ValueError(f"changed notice {name}")
    notices.append({"archivePath": name, "sha256": digest})


def describe(file, out):
    roots = set()
    notices = []
    if zipfile.is_zipfile(file):
        kind = "zip"
        with zipfile.ZipFile(file) as archive:
            for info in archive.infolist():
                name = info.filename
                if not info.is_dir():
                    roots.add(name.split("/")[0])
                    if LICENSE.fullmatch(Path(name).name):
                        with archive.open(info) as inp:
                            content(name, inp, notices, out)
    elif tarfile.is_tarfile(file):
        kind = "tar"
        with tarfile.open(file, "r|*") as archive:
            for info in archive:
                if info.isfile():
                    roots.add(info.name.split("/")[0])
                    if LICENSE.fullmatch(Path(info.name).name):
                        with archive.extractfile(info) as inp:
                            content(info.name, inp, notices, out)
    else:
        kind = "data"
    notices.sort(key=lambda item: (item["archivePath"], item["sha256"]))
    return {"format": kind, "rootEntries": sorted(roots)[:8], "notices": notices}


def origins(base, repos):
    source = {}
    manifest = json.loads((HERE.parents[1] / "MODULE.bazel.lock").read_bytes())
    for url, digest in manifest["registryFileHashes"].items():
        source[digest] = ("registry", url)
        if url.endswith("/source.json"):
            metadata = json.loads((repos / digest / "file").read_bytes())
            for key, sri in metadata.get("patches", {}).items():
                if sri.startswith("sha256-"):
                    patch = base64.b64decode(sri[7:], validate=True).hex()
                    source[patch] = ("patch", url.removesuffix("source.json") + "patches/" + key)
            sri = metadata.get("integrity", "")
            if sri.startswith("sha256-"):
                archive = base64.b64decode(sri[7:], validate=True).hex()
                source[archive] = ("archive", metadata["url"])
    cargo = tomllib.loads((base / "upstream/antt/Cargo.lock").read_text())
    for package in cargo["package"]:
        if "checksum" in package:
            source[package["checksum"]] = ("crate", f"{package['name']}@{package['version']}")
    return source


def inventory(base: Path, dest: Path):
    repos = base / "repos/content_addressable/sha256"
    files = sorted(repos.glob("*/file"))
    expected = {
        row.split()[0] for row in (HERE / "repositories.sha256").read_text().splitlines()
        if row.endswith("/file")
    }
    if expected != {p.parent.name for p in files} or any(
        p.is_symlink() or sha(p) != p.parent.name for p in files
    ):
        raise ValueError("unapproved repository archive")
    source = origins(base, repos)
    supplemental = json.loads((HERE / "auxiliary.json").read_bytes())
    if expected - source.keys() != supplemental.keys():
        raise ValueError("unaccounted repository dependency or stale supplemental lock")
    output = dest / "notices"
    output.mkdir(parents=True, exist_ok=False)
    records = []
    for path in files:
        digest = path.parent.name
        if digest in supplemental:
            record = supplemental[digest]
            kind, origin = record["kind"], record["url"]
        else:
            kind, origin = source[digest]
        entry = {"sha256": digest, "bytes": path.stat().st_size, "kind": kind, "origin": origin}
        if digest in supplemental:
            entry["lockedBy"] = supplemental[digest]["source"]
        if kind not in {"registry", "patch"}:
            entry.update(describe(path, output))
            if digest == KOTLIN_RULES:
                # The binary distribution omits its LICENSE. The project tag
                # contains the byte-identical license already present here.
                entry["notices"].append(KOTLIN_LICENSE)
            if not entry["notices"]:
                raise ValueError(f"review licenses for {origin}")
        records.append(entry)
    for record in records:
        for notice in record.get("notices", []):
            if sha(output / notice["sha256"]) != notice["sha256"]:
                raise ValueError("missing or changed notice")
    (dest / "repository-inputs.json").write_text(json.dumps(records, sort_keys=True, indent=2) + "\n")
    print("Repository inputs", len(records), "distinct notice texts", len(list(output.iterdir())))


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("sdk_lib", type=Path)
    cli.add_argument("out", type=Path)
    args = cli.parse_args()
    inventory(args.sdk_lib, args.out)
