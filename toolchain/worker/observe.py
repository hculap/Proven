"""Study the full cost using an independent, newly built dependency universe."""

import os
import shutil
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).absolute().parent))
import probe as p

DRIVER = p.INPUT / "profile-driver"


def build(phase="production"):
    folder = p.MODULE / "trusted"
    copied = folder / "observed"
    control = folder / "BUILD.bazel"
    if phase == "production":
        folder.mkdir()
        shutil.copyfile(DRIVER, copied)
        copied.chmod(0o500)
        control.write_text(
            'genrule(name="driver", srcs=["observed"], outs=["compiler"], '
            'cmd="cp $< $@", executable=True, visibility=["//visibility:public"])\n'
        )
        shutil.copyfile(control, p.RESULT / "compiler.BUILD.bazel")
    p.require(
        p.sha(control) == p.sha(p.RESULT / "compiler.BUILD.bazel"),
        "compiler rule drift",
    )
    p.require(
        p.sha(copied) == p.sha(DRIVER) != p.COMPILER, "missing separate executable"
    )
    p.require(not list(Path("/work/cache").iterdir()), "unexpected dependency cache")
    out = p.RESULT / phase
    args = [
        "/sdk/bin/bazel",
        "--nosystem_rc",
        "--nohome_rc",
        "--batch",
        "build",
        "--define",
        "checked=off",
        "--lockfile_mode=error",
        "--jobs=4",
        "--disk_cache=",
        "--@rattle//bazel:rattle=//trusted:driver",
        f"--execution_log_json_file={out}/spawns.json",
        f"--build_event_json_file={out}/events.jsonl",
        p.TARGET,
    ]
    p.run(phase, args, p.MODULE, timeout=9600)
    p.require(p.sha(copied) == p.sha(DRIVER), "mutated driver")


def one(root, row, n, threads):
    name = f"observe-{n}-{row['mnemonic']}-{threads}"
    argv = row["commandArgs"].copy()
    p.require(p.sha(root / argv[0]) == p.sha(DRIVER), "wrong precursor")
    argv[0] = str(DRIVER)
    env = {pair["name"]: pair["value"] for pair in row["environmentVariables"]}
    env["PROVEN_PHASES"] = "1"
    if n == 1:
        env["ANTT_CACHE_DEBUG"] = "1"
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
            p.require("write" in timings and current == prec, "different new theorem")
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
    p.setup(signed_cache=False)
    phase = (p.INPUT / "experiment.txt").read_text()
    if phase in (
        "phase-03\n",
        "phase-03b\n",
        "phase-04b\n",
        "phase-05\n",
        "phase-06\n",
        "phase-07\n",
        "phase-08\n",
        "phase-09\n",
        "phase-10\n",
        "phase-11\n",
        "phase-12\n",
        "phase-13\n",
        "phase-14\n",
        "phase-15\n",
        "phase-16\n",
        "phase-17\n",
        "phase-18\n",
        "phase-19\n",
        "phase-20\n",
        "phase-21\n",
        "phase-22\n",
        "phase-23\n",
        "phase-24\n",
        "phase-25\n",
        "phase-27\n",
    ):
        import records

        return records.explore(
            p,
            DRIVER,
            build,
            use_lower=(phase == "phase-04b\n"),
            use_reader=(phase == "phase-05\n"),
            use_v3=(phase == "phase-06\n"),
            fresh=(phase in ("phase-25\n", "phase-27\n")),
            resident=(phase in ("phase-07\n", "phase-08\n", "phase-09\n", "phase-10\n", "phase-11\n", "phase-12\n", "phase-13\n", "phase-14\n", "phase-15\n", "phase-16\n", "phase-17\n", "phase-18\n", "phase-19\n", "phase-20\n", "phase-21\n", "phase-22\n", "phase-23\n", "phase-24\n", "phase-25\n", "phase-27\n")),
            decode=(phase in ("phase-08\n", "phase-09\n", "phase-11\n", "phase-12\n", "phase-15\n", "phase-17\n", "phase-19\n", "phase-20\n", "phase-21\n", "phase-22\n", "phase-23\n", "phase-24\n")),
        )
    p.generate("starter")
    p.edit(p.APP, p.parse((p.INPUT / "edit.json").read_bytes())["edit"])
    p.generate("edited")
    build()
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
