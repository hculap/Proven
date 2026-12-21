"""Entry point for the isolated installed workflow. No local or replay launches."""

import os
import shutil
import sys
import time
import traceback
from pathlib import Path

HERE = Path(__file__).absolute().parent
sys.path.insert(0, str(HERE))

from capture import save
from fixtures import Fixtures
from limits import SUITES
from observe import Clock
from probes import host, native, require, sha
from scenarios import Exercise
from subjects import (
    APP,
    BINARY,
    CONTROLS,
    ENV,
    GUEST,
    RAW,
    SDK,
    checksum,
    direct,
    files,
    identity,
    write,
)


def main(suite, pin):
    require(
        os.getpid() == 1
        and os.getuid() > 0
        and os.getgid() > 0
        and HERE == Path("/operator/tools")
        and suite in SUITES
        and checksum(pin)
        and not Path("/.git").exists()
        and not Path("/usr/bin/python3").exists()
        and not any(
            shutil.which(x, path=ENV["PATH"])
            for x in ("python", "python3", "cargo", "rustc")
        )
        and "NoNewPrivs:\t1" in Path("/proc/self/status").read_text(),
        "only in an isolated unprivileged x86-64 SDK guest",
    )
    os.umask(0o077)
    require(not list(RAW.iterdir()), "nonempty evidence directory")
    obs = {
        "format": "proven.iteration.observation.v1",
        "suite": suite,
        "planSha256": pin,
        "startedUtcNs": time.time_ns(),
        "startedNs": time.monotonic_ns(),
        "status": "FAILED",
    }
    clock = None
    try:
        private = Path("/work/controller")
        require(
            set(Path("/work").iterdir()) == {Path("/work/tmp")}
            and not list(Path("/tmp").iterdir()),
            "unexpected prior work",
        )
        for path in (GUEST, GUEST / "cache", GUEST / "home", GUEST / "tmp", private):
            path.mkdir()
        require(
            all(os.statvfs(p).f_flag & os.ST_RDONLY for p in (SDK, CONTROLS)),
            "mutable release or controls",
        )
        facts = host()
        require(
            {
                "avx",
                "avx2",
                "bmi1",
                "bmi2",
                "f16c",
                "fma",
                "movbe",
                "abm",
                "sse4_2",
                "popcnt",
                "cx16",
                "lahf_lm",
            }
            <= set(facts["flags"].split()),
            "unsupported CPU",
        )
        fixture = Fixtures(
            CONTROLS,
            pin,
            SDK / "sdk.lock.json",
            SDK / "share",
            "endpoint" if suite == "endpoint" else "domain",
        )
        require(identity(files(HERE)) == fixture.oracle, "different operator scripts")
        appliance = Path("/operator/appliance")
        require(
            fixture.resident == appliance.exists()
            and (
                not fixture.resident
                or (
                    suite in ("endpoint", "domain")
                    and (appliance / "setup.json").is_file()
                    and (appliance / "guard.py").is_file()
                )
            ),
            "plan and operator SDK profile disagree",
        )
        require(
            native(BINARY) == fixture.cli
            and native(SDK / "lib/upstream/rattle/build/rattle") == fixture.compiler
            and not files(GUEST)
            and not files(private),
            "different installed binaries or nonempty profile",
        )
        for name in fixture.documents:
            dest = RAW / "documents" / name
            dest.parent.mkdir(parents=True, exist_ok=True)
            save(dest, direct(SDK / "share", name).read_bytes())
        obs.update(
            session=fixture.session,
            release=fixture.release,
            host=facts,
            compilerSha256=fixture.compiler,
            upstreamCacheFilesSha256=identity(fixture.upstream),
            initial={"guest": files(GUEST), "private": files(private)},
            operatorFiles=files(HERE),
            documents=fixture.documents,
        )
        clock = Clock(RAW, fixture, live=True)
        measured = Exercise(clock, APP, suite).measure()
        write(RAW / "measured.json", measured)
        obs.update(
            status="INCONCLUSIVE"
            if measured["ambiguous"]
            else "OVER_BUDGET"
            if measured["overBudget"]
            else "OBSERVED",
            measuredSha256=sha(RAW / "measured.json"),
            eventsSha256=measured["eventsSha256"],
        )
        return 6 if measured["ambiguous"] else 5 if measured["overBudget"] else 0
    except (
        OSError,
        ValueError,
        TypeError,
        IndexError,
        KeyError,
        AttributeError,
        RuntimeError,
        ImportError,
        ArithmeticError,
        StopIteration,
    ) as exc:
        failed = time.monotonic_ns()
        if clock is not None:
            obs.update(
                eventsSha256=sha(clock.log),
                failedAtNs=failed,
                failedView=clock.view,
                lastObservationNs=clock.last,
                completedWindows=[
                    v
                    for v in ("baseline", "edited", "broken", "repair")
                    if (RAW / (v + ".window.json")).is_file()
                ],
            )
        with (RAW / "failure.log").open("x") as stream:
            traceback.print_exc(file=stream)
        print(f"Iteration observation failed in {suite}. {exc}", file=sys.stderr)
        return 6
    finally:
        obs.update(finishedUtcNs=time.time_ns(), finishedNs=time.monotonic_ns())
        write(RAW / "session.json", obs)


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:]))
