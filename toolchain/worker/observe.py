"""Profile the two Rattle steps independently, against freshly produced inputs.

No output produced by the phase timer is an input to a second step.
"""

import os
import shutil
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).absolute().parent))
import probe as p

DRIVER = p.INPUT / "profile-driver"


def one(root, row, n, threads):
    name = f"observe-{n}-{row['mnemonic']}-{threads}"
    argv = row["commandArgs"].copy()
    p.require(p.sha(root / argv[0]) == p.COMPILER, "wrong precursor")
    argv[0] = str(DRIVER)
    env = {pair["name"]: pair["value"] for pair in row["environmentVariables"]}
    folder = root / ("timer-" + name)
    folder.mkdir()
    at = argv.index("--output") + 1
    original = root / argv[at]
    output = folder / original.name
    argv[at] = str(output.relative_to(root))
    argv[argv.index("--threads") + 1] = str(threads)
    prec = p.sha(original)
    expected = row["mnemonic"] == "RattleVerdict"
    cache = Path(str(output) + ".cache")
    cache.mkdir()
    p.require(not output.exists() and not list(cache.iterdir()), "unclean phase")
    try:
        code = p.run(name, argv, root, env, strict=False)
        timings = {}
        for line in (p.RESULT / name / "stderr").read_text().splitlines():
            if line.startswith("note: observer "):
                _, _, key, value = line.split()
                p.require(
                    key not in timings
                    and int(value) >= max(timings.values(), default=0),
                    "timer drift",
                )
                timings[key] = int(value)
        current = p.sha(output) if output.is_file() else None
        report = {
            "exit": code,
            "elapsedNs": timings,
            "original": prec,
            "sha256": current,
            "all": p.files(folder),
            "releaseCredit": False,
        }
        p.record(p.RESULT / name / "profile.json", report)
        print(name, timings, "same bytes", prec == current, flush=True)
        if code:
            return False
        p.require(
            p.sha(original) == prec
            and current
            and not Path(str(output) + ".axioms").exists(),
            "bad output",
        )
        if expected:
            p.require(
                "executable" in timings and current == prec, "different executable"
            )
        else:
            with output.open("rb") as f:
                p.require(
                    "write" in timings
                    and f.readline() == b"rattle proven-observer-discard-v1 proof\n",
                    "missing incompatible discard marker",
                )
        return True
    finally:
        shutil.rmtree(folder)


def main():
    os.umask(0o077)
    p.require(
        os.getpid() == 1 and os.getuid() and sys.argv[1] == "phases", "wrong guest"
    )
    controls = p.files(p.INPUT)
    p.require(
        controls.pop("plan.json") == sys.argv[2]
        and p.parse((p.INPUT / "plan.json").read_bytes())["inputs"] == controls,
        "changed controls",
    )
    p.record(
        p.RESULT / "host.json",
        {**p.host(), **p.capacity(), "driverSha256": p.sha(DRIVER)},
    )
    p.setup()
    p.generate("starter")
    p.edit(p.APP, p.parse((p.INPUT / "edit.json").read_bytes())["edit"])
    p.generate("edited")
    p.bazel("production")
    root = (p.MODULE / "bazel-out").resolve(strict=True).parent
    p.require(
        root.name == "_main" and root.parent.name == "execroot", "unexpected root"
    )
    rows = list(p.actions(p.RESULT / "production/spawns.json"))
    p.require(
        [r["mnemonic"] for r in rows] == ["RattleTheorem", "RattleVerdict"],
        "wrong steps",
    )
    outcomes = [
        one(root, row, n, t) for n, t in enumerate((4, 12, 4, 2)) for row in rows
    ]
    p.require(all(outcomes), "failed observations")


if __name__ == "__main__":
    main()
