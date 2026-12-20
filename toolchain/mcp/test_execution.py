"""Replay actual A04 and publication records. No client or test oracle imports."""

import argparse
import copy
import subprocess
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).absolute().parents[2]
sys.path.insert(0, str(REPO))
from toolchain.invoke import run
from toolchain.mcp import execution as obs


def refuse(rows, run_id, elf):
    try:
        obs.journey(rows, run_id, elf)
    except ValueError:
        return
    raise AssertionError("invalid wire observation passed")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--events", type=Path, required=True, help="independent successful T04/events.jsonl"
    )
    parser.add_argument("--traced", type=Path, required=True, help="MCP failure archive 50569549198")
    args = parser.parse_args()
    passed = obs.rows(args.events.resolve(strict=True))
    run_id = passed[0]["runId"]
    elf = next(row["sha256"] for row in passed if row["event"] == "launch")
    print("live A04 log", run_id, obs.journey(passed, run_id, elf))
    refuse(passed, "another", elf)
    refuse(passed, run_id, "altered")
    for event in ("launch", "live-identity", "machine-premises", "exchange", "stop", "failure"):
        altered = copy.deepcopy(passed)
        if event == "failure":
            altered.insert(-1, {**altered[-1], "event": "failure"})
        else:
            altered = [e for e in altered if e["event"] != event]
        refuse(altered, run_id, elf)

    with tempfile.TemporaryDirectory() as tmp:
        base = Path(tmp).resolve()
        target = "evidence/mcp/execute"
        raw = target + "/work/project/out/p-4a9487ae1a151b8c1d74790f86b95590"
        events = "subset/independent/observations/T04/events.jsonl"
        names = ["state.json", "acceptance/10551284743862683098", "bin/inventory", events]
        archive = args.traced.resolve(strict=True)
        if obs.sha(archive) != "29fac024feaa1d89d49552d2d28045d6f7cbbe476d3e7f29f9406601aad430ee":
            raise ValueError("unrecognized failure archive")
        subprocess.run(
            [
                "tar",
                "--zstd",
                "-xf",
                str(archive),
                "-C",
                tmp,
                target + "/operator.json",
                *[raw + "/" + path for path in names],
            ],
            check=True,
        )
        root = base / raw
        state = obs.read(root / "state.json")
        grant = obs.read(base / target / "operator.json")
        print("actual checker receipt", obs.receipt(root, state, grant))
        refuse(obs.rows(root / events), root.name, state["proof"]["identity"])
        print("traced failure rejected", root.name)
        log = base / "sample.exec.log"
        sleeper = Path("/usr/bin/sleep")
        # No product claim. Exercise Linux process observation with two ordinary
        # children in separate sessions, just like the modern Python client.
        program = (
            "import subprocess as s\n"
            'children=[s.Popen(["/usr/bin/sleep",x],start_new_session=True) for x in ["1","1.1"]]\n'
            "raise SystemExit(sum(p.wait() for p in children))\n"
        )
        with obs.observe(sleeper, base, log):
            result = run(
                base,
                base,
                "sample",
                ["/usr/bin/python3", "-IB", "-c", program],
                seconds=10,
                env={"PATH": "/usr/bin:/bin"},
            )
        seen = obs.rows(log)
        if (
            result.code
            or len(seen) != 2
            or not all(
                row["tracerPid"] == 0 and row["executableSha256"] == obs.sha(sleeper) for row in seen
            )
        ):
            raise ValueError("missing untraced observation")
        print("sampled real separate sessions", len(seen))


if __name__ == "__main__":
    main()
