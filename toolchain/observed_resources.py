"""Replay resource measurements from the pinned B01 repeat and M1 caller.
Authenticate both captures first. Compare the output byte for byte with the
reviewed metrics. This is a measurement reader and does not issue a verdict.
"""
import argparse
import hashlib
import json
import re
from datetime import datetime
from decimal import Decimal
from pathlib import Path


PHASES = ("first", "mir0", "mir1", "mir2", "mir3", "resume", "stage2", "finish")
LOCK = "69803bd86c528fe7d1ef9f6a730bdc26268891f46a91ae5c5059076a50446ada"
M1 = "f10dfbe927020c8ae10cf6c711dc42aada80712c16b84f4aa9b81e2d36e5fdf9"
RECHECK = ("bazel --nosystem_rc --nohome_rc --batch run --define checked=off "
           "--lockfile_mode=error --jobs=4 //app:inventory.dev -- --only reserve").split()


def read(path, pin=None):
    if not path.is_file() or path.absolute() != path.resolve():
        raise ValueError(f"indirect or missing {path}")
    data = path.read_bytes()
    if not data or (pin and sha(data) != pin):
        raise ValueError(f"empty or changed {path}")
    return data


def sha(data):
    return hashlib.sha256(data).hexdigest()


def measure(directory, name, argv, indexed=None):
    def item(ext):
        file = f"{name}.{ext}"
        return read(directory / file, indexed["evidence/m1/" + file] if indexed else None)

    command, metrics, status, log, gnu = map(item, ("command.json", "metrics.json", "exit", "log", "time"))
    data = json.loads(metrics, parse_float=Decimal)
    peak, = re.findall(rb"Maximum resident set size \(kbytes\): (\d+)", gnu)
    elapsed = data["elapsedSeconds"]
    if not (
        json.loads(command)["argv"] == argv
        and b'Command being timed: "' + " ".join(argv).encode() + b'"' in gnu
        and re.findall(rb"Exit status: (\d+)", gnu) == [b"0"]
        and status.strip() == b"0"
        and data["exitCode"] == 0
        and data["timeout"] is False
        and data["logSha256"] == sha(log)
        and data["samplingPeriodSeconds"] == Decimal("0.2")
        and min(data["samples"], data["sessionSamplePeakKiB"], elapsed, int(peak)) > 0
        and (not indexed or b"inventory passes its trial, given --only reserve." in log)
    ):
        raise ValueError(f"unexpected invocation or result {name}")
    return dict(name=name, elapsedSeconds=str(elapsed), processPeakKiB=int(peak),
                sessionSamplePeakKiB=data["sessionSamplePeakKiB"], start=data["start"], end=data["end"],
                sha256=dict(command=sha(command), metrics=sha(metrics), log=sha(log), gnuTime=sha(gnu),
                            exit=sha(status)))


def replay(root):
    root = root.absolute()
    lock = json.loads(read(root / "50527820481.lock.json", LOCK))
    caller = json.loads(read(root / "50554364778.review.json", M1))
    review = root / "50554364778/review"
    sums = read(review / "checksums.txt", caller["checksumsSha256"]).decode().splitlines()
    indexed = {line[66:]: line[:64] for line in sums}
    if len(indexed) != len(sums) or lock["compilerSha256"] != caller["compilerSha256"]:
        raise ValueError("ambiguous checksum or different compiler")
    phases = [
        measure(root / "50527820481" / name, name,
                ["/home/runner/work/Proven/Proven/toolchain/reference.sh", name])
        for name in PHASES
    ]
    dev = [measure(review / "evidence/m1", key, RECHECK, indexed) for key in ("first", "warm")]
    if dev[0]["end"] > dev[1]["start"]:
        raise ValueError("recheck did not follow first invocation")
    batches = [phases[:1], phases[1:5], phases[5:6], phases[6:7], phases[7:]]
    for left, right in zip(batches, batches[1:]):
        if max(x["end"] for x in left) > min(x["start"] for x in right):
            raise ValueError("dependent bootstrap stages overlap")
    # The four MIR workers overlap. Keep the end-to-end span and the worker
    # sum separate. Transfers between the measured stages count in the span.
    wall = datetime.fromisoformat(phases[-1]["end"]) - datetime.fromisoformat(phases[0]["start"])
    return dict(
        compilerSha256=lock["compilerSha256"], bootstrapRun=lock["run"], bootstrapCommit=lock["commit"],
        recheckRun=caller["run"], recheckCommit=caller["commit"], bootstrap=phases, development=dev,
        bootstrapMs=round(1000 * wall.total_seconds()),
        bootstrapStageSumMs=round(1000 * sum(Decimal(p["elapsedSeconds"]) for p in phases)),
        recheckMs=round(1000 * Decimal(dev[1]["elapsedSeconds"])),
    )


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("input", type=Path)
    print(json.dumps(replay(cli.parse_args().input), indent=2, sort_keys=True))
