"""Reviewed, non-domain additions to the two SDK profiles.

These are framework regression inputs. They are never supplied as the
specification, accepted patch or baseline of an independent agent trial.
"""

import json
import shutil
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]

INSERTIONS = {
    "inventory": (
        ("alpha", """
[model.UnitCard]
flag = "bool"

[route.alpha]
get = "/unit-card"
ok = "UnitCard"
access = "none"
""", {"flag": True}),
    ),
    "echo": (
        ("alpha", """
[model.UnitCard]
label = "string"

[route.alpha]
get = "/card"
ok = "UnitCard"
access = "none"
""", {"label": "alpha"}),
        ("zulu", """
[route.zulu]
post = "/card"
ok = "UnitCard"
access = "none"
""", {"label": "zulu"}),
    ),
}


def trusted(name, count, out):
    """Produce a fresh operator-owned root, never by editing an earlier stage."""
    if not 0 <= count <= len(INSERTIONS[name]):
        raise ValueError("unexpected step")
    source = REPO / "examples" / name
    if any(path.is_symlink() for path in source.rglob("*")):
        raise ValueError("indirect source file")
    shutil.copytree(source, out)
    if not count:
        return
    api = out / "api.toml"
    operations = out / "policy/bindings.json"
    catalogue = out / "policy/catalogue.json"
    policy = json.loads(operations.read_bytes())
    clients = json.loads(catalogue.read_bytes())
    for op, section, value in INSERTIONS[name][:count]:
        if op in clients["properties"] or op in policy["operations"]:
            raise ValueError("fixture overlaps an existing operation")
        with api.open("a", encoding="utf-8") as manifest:
            manifest.write(section)
        clients["properties"][op] = ["Response"]
        policy["operations"][op] = {
            "kind": "constant", "value": value,
            "assumptions": ["A02"], "tests": ["response"],
        }
    for path, obj in ((operations, policy), (catalogue, clients)):
        path.write_text(json.dumps(obj, sort_keys=True, indent=2) + "\n", encoding="utf-8")
