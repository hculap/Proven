"""Preserve original Rust dependency terms and bind the actual .crate bytes to Cargo.lock."""

import argparse
import hashlib
import json
import re
import sys
import tarfile
import tomllib
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from components import LICENSE, content, sha


def collect(root: Path, lock: Path, dest: Path):
    output = dest / "texts"
    output.mkdir(parents=True, exist_ok=False)
    units = []
    for p in tomllib.loads(lock.read_text())["package"]:
        if p.get("source") is None and p["name"] == "proven":
            continue
        if p.get("source") != "registry+https://github.com/rust-lang/crates.io-index":
            raise ValueError(f"review nonregistry dependency {p['name']}")
        unit = p["name"] + "-" + p["version"]
        if not re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9_.+-]*", unit):
            raise ValueError("unexpected registry name")
        files = list((root / "registry/cache").glob("*/" + unit + ".crate"))
        if len(files) != 1 or files[0].is_symlink() or sha(files[0]) != p["checksum"]:
            raise ValueError("missing, changed or ambiguous crate " + unit)
        notices = []
        with tarfile.open(files[0], mode="r:gz") as archive:
            pkg = tomllib.loads(
                archive.extractfile(unit + "/Cargo.toml").read().decode()
            )["package"]
            if pkg["name"] != p["name"] or pkg["version"] != p["version"]:
                raise ValueError("metadata differs from lock " + unit)
            for info in archive:
                if info.isfile() and LICENSE.fullmatch(Path(info.name).name):
                    with archive.extractfile(info) as inp:
                        content(info.name, inp, notices, output)
        if not notices or not pkg.get("license"):
            raise ValueError("review missing terms for " + unit)
        units.append(
            {
                "name": p["name"],
                "version": p["version"],
                "license": pkg["license"],
                "source": p["source"],
                "sha256": p["checksum"],
                "notices": sorted(notices, key=lambda n: n["archivePath"]),
            }
        )
    document = {"cargoLockSha256": sha(lock), "packages": units}
    encoded = (json.dumps(document, sort_keys=True, indent=2) + "\n").encode()
    (dest / "crates.json").write_bytes(encoded)
    print("Rust dependency inventory", len(units), hashlib.sha256(encoded).hexdigest())


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("cargo_home", type=Path)
    cli.add_argument("output", type=Path)
    args = cli.parse_args()
    collect(args.cargo_home, HERE.parents[1] / "tools/proven/Cargo.lock", args.output)
