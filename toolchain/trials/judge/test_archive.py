"""Re-read one retained, unaccepted preflight. Never start, grant or modify its program."""

import argparse
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).absolute().parents[3]))

from toolchain.trials.judge import comparison
from toolchain.trials.judge.records import (
    direct,
    encode,
    publication,
    read,
    require,
    sha,
)

# Installed SDK calibration gh-50572374495-1 recorded NEEDS_PURPOSE_REVIEW.
INVENTORY = "5226c1de9eae4efde7fe48b6ee46f5e31da9e7612d4e328869997cd0ed5b533a"
SDK = "44b8f2ef1f4e3c30a378df6fcbf08b44ca8bdc978f0c34726e87bde84c05aa5d"
PINS = {
    "runId": "p-2cc41cb08316d080d492f2b1ef45de45",
    "reportSha256": "9110960a1a97b05212db197df9a4a54433e3a3fca6b48d7b5c402c1c327a7e91",
    "strictRecordSha256": "68d230212fed70622691677dfc5419fc61bc12cb3225b0ac76c2d071b08cc32f",
    "elfSha256": "14c3210c6dbd8f1afecc5ba06cad17378b1a7fac2257c090daa9f86712b4cb3e",
    "openapiSha256": "7b298aec510ddf2c5e6b9bdcc012ba9bfb306c1d21829f99cc6e9a8e5cd14441",
}


def refuses(fn, *args):
    try:
        fn(*args)
    except ValueError:
        return
    raise AssertionError("altered or stale evidence accepted")


def replay(archive):
    inventory = archive / "checksums.txt"
    require(sha(inventory) == INVENTORY, "wrong calibration")
    files = {
        path: pin
        for pin, path in (
            line.split("  ", 1) for line in inventory.read_text().splitlines()
        )
    }
    result = read(archive / "evidence/result.json", files["evidence/result.json"])
    require(
        result["status"] == "NEEDS_PURPOSE_REVIEW" and result["exit"] == 6,
        "wrong external status",
    )
    root = archive / "evidence/exercise-state/guest/my-api/out" / PINS["runId"]
    sample = publication(root, PINS, SDK, "general-v1", "hello")
    for field in PINS:
        refuses(
            publication, root, {**PINS, field: "0" * 64}, SDK, "general-v1", "hello"
        )
    refuses(publication, root, PINS, SDK, "general-v1", "study-ai10")
    refuses(publication, root, PINS, SDK, "extension", "inventory")
    refuses(publication, root, PINS, "0" * 64, "general-v1", "hello")
    blocked = []
    with tempfile.TemporaryDirectory() as tmp:
        target = Path(tmp) / root.name
        # The local copy contains only direct retained data and no executable bit.
        receipt = sample.report["checks"]["checkerReceipt"]
        scope = ["bin", "generated", "source", "strict", str(Path(receipt).parent)]
        keys = [
            "openapi.json",
            "report.json",
            "inputs.json",
            "ir.json",
            "instance.json",
            "bindings.json",
            "sources.json",
        ]
        for directory in scope:
            for path in (root / directory).rglob("*"):
                if not path.is_dir():
                    keys.append(path.relative_to(root).as_posix())
        for key in keys:
            original = direct(root / key)
            require(
                files[original.relative_to(archive).as_posix()] == sha(original),
                "unsealed input",
            )
            dest = target / key
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(original.read_bytes())
        publication(target, PINS, SDK, "general-v1", "hello")
        for key in (
            "source/api.toml",
            "generated/app/src/openapi.json",
            "generated/app/src/main.rt",
            "sources.json",
            "openapi.json",
            "bin/hello",
            "bin/publication.json",
            "strict/14741822597947363263.json",
            str(Path(receipt).parent / "invocation.json"),
        ):
            path = target / key
            original = path.read_bytes()
            if key.endswith("publication.json"):
                path.write_bytes(encode({**read(path), "executable": "bin/unrelated"}))
            elif key.startswith("strict/"):
                path.write_bytes(encode({**read(path), "receipt": "stale"}))
            else:
                path.write_bytes(original + b"\n")
            refuses(publication, target, PINS, SDK, "general-v1", "hello")
            blocked.append(key)
            path.write_bytes(original)
        # One real strict run cannot stand in for two clean attempts.
        ref = {k: v for k, v in PINS.items() if k != "openapiSha256"}
        req = {
            **PINS,
            "sdkLockSha256": SDK,
            "comparison": {
                "workspace": "same",
                "clean": False,
                "elfDifference": None,
                "sha256": "0" * 64,
                "reference": dict(ref, workspace="same", clean=False),
            },
        }
        for mismatch in ("untested-clean", "reused-id", "reused-record"):
            if mismatch != "untested-clean":
                req["comparison"].update(clean=True, workspace="different")
                req["comparison"]["reference"]["clean"] = True
            if mismatch == "reused-record":
                req["comparison"]["reference"]["runId"] = "missing"
            refuses(
                comparison.prepare,
                req,
                sample,
                target.parent,
                target / "absent",
                target / "must-remain-absent",
            )
    return {
        "scope": "READ_ONLY_CALIBRATION",
        "external": result["status"],
        "run": sample.root.name,
        "tamperRefusals": blocked,
    }


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    cli.add_argument("--archive", required=True, type=Path)
    print(encode(replay(cli.parse_args().archive)).decode())
