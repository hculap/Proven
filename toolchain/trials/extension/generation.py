"""T02 command adapter for a frozen extension, entered only from the trusted harness."""

import os
import shutil
import sys
import tomllib
from pathlib import Path


def declaration(path):
    return tomllib.loads((path / "api.toml").read_text())


def prior(approved, fixture, base, destination):
    """Align the disposable propagation control's one shared scalar in both historical inputs.

    U04 requires the old operations to have unchanged input types. Changing only
    the current quantity type would instead test an incompatible insertion. No
    synthetic input enters a build, grant, proof or application publication.
    """
    before = declaration(approved)
    current = declaration(fixture)
    if before == current:
        return base
    original = before["scalar"]["Quantity"]["max"]
    numeric = current["scalar"]["Quantity"]["max"]
    before["scalar"]["Quantity"]["max"] = numeric
    old = declaration(base)
    if (
        type(numeric) is not int
        or (original, numeric) != (1000000, 999983)
        or before != current
        or old["scalar"]["Quantity"]["max"] != original
    ):
        raise ValueError("unapproved propagation control")
    old["scalar"]["Quantity"]["max"] = numeric
    text = (base / "api.toml").read_text()
    key = f'Quantity = {{ base = "u32", min = 1, max = {original} }}'
    if text.count(key) != 1:
        raise ValueError("missing unique scalar")
    changed = text.replace(key, key.replace(str(original), str(numeric)))
    if tomllib.loads(changed) != old:
        raise ValueError("unrelated synthetic change")
    shutil.copytree(base, destination, copy_function=shutil.copyfile)
    (destination / "api.toml").write_text(changed)
    return destination


def command(args):
    inspector, extension, approved, base, fixture, output = map(Path, args[:6])
    first, profile, second, phase = args[6:]
    if (first, profile, second) != ("--profile", "extension", "--phase"):
        raise ValueError("wrong profile")
    if phase == "generate":
        earlier = prior(approved, fixture, base, output.parent / "synthetic-prior")
        return [extension, "generate", phase, approved, fixture, earlier, output]
    if phase not in ("declaration", "policy", "body", "assembly"):
        raise ValueError("wrong phase")
    return [inspector, approved, fixture, output, *args[6:]]


if __name__ == "__main__":
    argv = command(sys.argv[1:])
    os.execv(argv[0], argv)
