"""Measure immutable executable identities before starting a fresh controlled guest."""

import argparse
import json
import sys
from pathlib import Path

if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from decode import catalog, need, read
else:
    from .decode import catalog, need, read


def measure(mode, root, target):
    names = {f"/usr/bin/{p.name}": "native" for p in (root / "usr/bin").iterdir()}
    names["/operator/python/bin/python3.12"] = "python"
    names[target] = "native"
    pins = {}
    if mode == "preflight":
        # Exercise digest recognition of a deliberately opaque interpreter alias.
        names["/operator/python/bin/renamed"] = "native"
    elif mode == "exercise":
        plan = read(root / "operator/plan.json")
        pins[target] = plan["release"]["cliSha256"]
        for path, entry in plan.get("observerImages", {}).items():
            need(path.startswith("/sdk/") and path not in names, "expected a separate immutable SDK image")
            names[path] = entry["kind"]
            pins[path] = entry["sha256"]
    result = catalog(root, names)
    for image in result:
        if image["path"] in pins:
            need(image["sha256"] == pins[image["path"]], f"different image {image['path']}")
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("mode", choices=("preflight", "exercise", "standalone"))
    parser.add_argument("root", type=Path)
    parser.add_argument("target")
    args = parser.parse_args()
    print(json.dumps(measure(args.mode, args.root, args.target), sort_keys=True))
