"""Public declaration test data for the controller's isolated generation checks.

Emit JSON Lines. These expectations are never compiler inputs. Only the exact
apiToml string in each record goes to the declaration checker.
"""

from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    __package__ = "general"

from .cases import BASE
from .expect import MANIFEST, check_declaration


def _depth_fixture(original: str, depth: int) -> tuple[str, dict]:
    # The outer Probe is the first container. A terminal scalar adds no level.
    layer = f'Layer{depth} = {{ value = "string" }}\n'
    nested = {"value": "last"}
    for index in range(depth - 1, 1, -1):
        layer += f'Layer{index} = {{ child = "Layer{index + 1}" }}\n'
        nested = {"child": nested}
    inserted = layer + '\n[model.Probe]\nstack = "Layer2"\n'
    return original.replace("[model.Probe]\n", inserted), {**BASE, "stack": nested}


def declarations() -> list[dict]:
    raw = MANIFEST.read_bytes()
    check_declaration(raw)
    original = raw.decode("utf-8")
    depth8, sample8 = _depth_fixture(original, 8)
    depth9, _ = _depth_fixture(original, 9)
    rows = []
    for name, manifest, allowed, sample in (
        ("list-cap-64", original, True, BASE),
        ("list-cap-65", original.replace("max = 64", "max = 65"), False, None),
        ("object-depth-8", depth8, True, sample8),
        ("object-depth-9", depth9, False, None),
    ):
        row = {"case": name, "apiToml": manifest,
               "sha256": hashlib.sha256(manifest.encode("utf-8")).hexdigest(), "accept": allowed}
        if allowed:
            row["echoWitness"] = sample
        rows.append(row)
    return rows


if __name__ == "__main__":
    for record in declarations():
        print(json.dumps(record, sort_keys=True, separators=(",", ":")))
