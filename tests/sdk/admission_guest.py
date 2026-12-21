"""Capture strict admission controls inside one dedicated GitHub-hosted guest."""

import os
import shutil
import sys
import time
import traceback
from pathlib import Path

HERE = Path(__file__).absolute().parent
sys.path.insert(0, str(HERE))

from admission_inputs import COMPILER, ERRORS, FLAGS, MODES, bind, retained
from admission_review import preflight
from capture import save
from observe import Clock
from probes import host, native, require, sha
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
    local,
    write,
)

WORK = Path("/work")
MANIFEST = Path("/operator/manifest.json")


def main(mode, plan_pin, manifest_pin, lock_pin):
    require(
        os.getpid() == 1
        and os.getuid() > 0
        and os.getgid() > 0
        and HERE == Path("/operator/tools")
        and mode in MODES
        and all(checksum(pin) for pin in (plan_pin, manifest_pin, lock_pin))
        and not Path("/.git").exists()
        and not Path("/usr/bin/python3").exists()
        and not any(
            shutil.which(x, path=ENV["PATH"])
            for x in ("python", "python3", "cargo", "rustc")
        )
        and "NoNewPrivs:\t1" in Path("/proc/self/status").read_text()
        and not list(RAW.iterdir()),
        "fresh isolated non-root Linux SDK guest required",
    )
    os.umask(0o077)
    session = {
        "format": "proven.admission.observation.v1",
        "status": "FAILED",
        "releaseCredit": False,
        "mode": mode,
        "planSha256": plan_pin,
        "manifestSha256": manifest_pin,
        "sdkLockSha256": lock_pin,
        "startedUtcNs": time.time_ns(),
        "startedNs": time.monotonic_ns(),
    }
    clock = None

    def snapshot():
        require(
            all(os.statvfs(p).f_flag & os.ST_RDONLY for p in (SDK, CONTROLS)),
            "mutable release or controls",
        )
        return bind(
            mode,
            CONTROLS,
            plan_pin,
            MANIFEST,
            manifest_pin,
            SDK / "sdk.lock.json",
            lock_pin,
            files(HERE),
            SDK / "share",
            sdk=SDK,
        )

    try:
        private = WORK / "controller"
        require(
            set(WORK.iterdir()) == {WORK / "tmp"}
            and not list(Path("/tmp").iterdir())
            and not list((WORK / "tmp").iterdir()),
            "unexpected prior work",
        )
        for path in (GUEST, GUEST / "cache", GUEST / "home", GUEST / "tmp", private):
            path.mkdir()
        facts = host()
        require(FLAGS <= set(facts["flags"].split()), "unsupported CPU")
        fixture, before = snapshot()
        require(
            native(BINARY) == fixture.cli
            and native(SDK / COMPILER) == fixture.compiler
            and not files(GUEST)
            and not files(private),
            "different installed binaries or nonempty profile",
        )
        for key in before["documents"]:
            dest = local(RAW, "documents/" + key)
            dest.parent.mkdir(parents=True, exist_ok=True)
            save(dest, direct(SDK / "share", key).read_bytes())
        write(RAW / "before.json", before)
        session.update(
            session=fixture.session,
            host=facts,
            beforeSha256=sha(RAW / "before.json"),
            initial={"guest": files(GUEST), "controller": files(private)},
        )
        clock = Clock(RAW, fixture, live=True)
        try:
            observed = preflight(clock, APP)
            write(RAW / "preflight.json", observed)
            write(RAW / "retained.json", retained(WORK, fixture))
        finally:
            _, after = snapshot()
            write(RAW / "after.json", after)
            session.update(afterSha256=sha(RAW / "after.json"))
        require(
            session["beforeSha256"] == session["afterSha256"]
            and files(RAW / "documents") == before["documents"]
            and not list(private.iterdir()),
            "changed installation, controls or operator state",
        )
        session.update(
            status="CAPTURED",
            preflightSha256=sha(RAW / "preflight.json"),
            retainedSha256=sha(RAW / "retained.json"),
            eventsSha256=observed["eventsSha256"],
        )
        return 0
    except ERRORS as exc:
        if clock is not None:
            session.update(
                eventsSha256=sha(clock.log),
                failedAtNs=time.monotonic_ns(),
                failedView=clock.view,
                lastObservationNs=clock.last,
            )
        with (RAW / "failure.log").open("x") as stream:
            traceback.print_exc(file=stream)
        print(
            f"Admission observation failed ({type(exc).__name__}) {exc}",
            file=sys.stderr,
        )
        return 6
    finally:
        session.update(finishedUtcNs=time.time_ns(), finishedNs=time.monotonic_ns())
        write(RAW / "session.json", session)


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:]))
