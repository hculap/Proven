"""Put the freshly compiled, unsigned CLI into a copy of the released SDK."""

import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from toolchain.developer import pilot


def main():
    doc = pilot.config()
    pilot.require(
        pilot.read(pilot.EVIDENCE / "pilot.json") == doc
        and os.environ.get("GITHUB_ACTIONS") == "true",
        "changed source or not a hosted machine",
    )
    sdk = doc["sdk"]
    base = pilot.read(pilot.SIGNED / "manifest.json", sdk["release"]["manifestSha256"])
    pin = pilot.digest(pilot.projected(doc))
    changed = pilot.overlay(
        pilot.ORIGINAL / "prefix/releases" / base["package"] / "sdk",
        pilot.VIEW,
        {
            pilot.CLI: (
                pilot.build.CLI,
                sdk["cliSha256"],
                pilot.compiler_receipt(doc, pin),
            ),
            pilot.LOCK: (pilot.EVIDENCE / pilot.LOCK, sdk["sdkLockSha256"], pin),
            pilot.CARGO: (
                pilot.EVIDENCE / "Cargo.lock",
                pilot.OLD_CARGO,
                doc["cargoLockSha256"],
            ),
        },
    )
    print(pilot.VIEW, changed)


if __name__ == "__main__":
    os.umask(0o077)
    main()
