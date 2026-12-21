"""Independent offline diagnostic corroboration. Never emits an observer decision."""
from pathlib import Path
import json
import re
import sys
from types import SimpleNamespace

# Isolated Python deliberately excludes both the subject and the working directory.
sys.path.insert(0, str(Path(__file__).parent))
import ancestry
import commands
import launcher
import origin
import roster
import trial
from records import HEX, INDEX, RUNS, Refusal, identity, need, read, sha

ENROLLMENT = Path("/enrollment.json")
PINS = {"format", "repository", "run", "attempt", "revision", "artifact", "installedSha256", "indexSha256",
        "buildReceiptSha256", "sdkArchiveSha256", "sdkLockSha256", "controllerSourcesSha256",
        "sourceBlobsSha256", "checkInputsSha256", "cliSha256", "compilerSha256", "rattleRevision",
        "bazelSha256", "trialInputsSha256", "checkWorldSha256"}


def enroll(pin):
    need(HEX.fullmatch(pin) and sha(ENROLLMENT) == pin, "enrollment-hash")
    pins = read(ENROLLMENT)
    need(pins.keys() == PINS and pins["format"] == "proven.diagnostic-enrollment.v1"
         and all(type(pins[k]) is int and pins[k] > 0 for k in ("run", "attempt", "artifact"))
         and all(HEX.fullmatch(v) for k, v in pins.items() if k.endswith("Sha256"))
         and all(re.fullmatch("[0-9a-f]{40}", pins[k]) for k in ("revision", "rattleRevision")),
         "enrollment-fields")
    return pins


def review(pin):
    pins = enroll(pin)
    transfer = origin.archive(pins)
    need(sha(INDEX) == pins["indexSha256"], "index-hash")
    index = read(INDEX)
    files, library, setup, rules = origin.protected(index, pins)
    session, events, pending, parents, census = ancestry.replay(index, pins, files)
    captures, uncached = roster.timeline(index, events)
    gap = roster.reconcile(index, events, pending, parents, captures, uncached)
    check = trial.select(captures, gap, pins)
    inputs, incremental, cli, source = trial.snapshot(check, session, pins, files, library)
    link = RUNS / check[0]["runId"] / "check/link"
    scripts, units, closure = launcher.launchers(link, check, inputs, incremental, library, setup)
    root, restore = commands.audit(link, check, events, scripts, units, cli, library, files)
    ancestry_check = trial.observed(events, parents, check, gap, root, files)

    census.update(bazelRoots=len(captures), uncachedCompilerSpawns=sum(uncached.values()),
                  pendingByExpectedLocation=index["pendingByExpectedLocation"], pendingIdsSha256=identity(pending))
    original = dict(status=index["status"], observerExit=index["observerExit"], runnerExit=index["runnerExit"],
                    sessionExit=index["sessionExit"], observationId=index["observationId"],
                    observationSha256=index["observationSha256"], indexerSha256=index["indexerSha256"],
                    gaps=index["gaps"], pendingRetained=len(pending), releaseResult="NEEDS_PURPOSE_REVIEW")
    report = dict(format="proven.diagnostic-corroboration.v1", finding="CONSISTENT_WITH_NATIVE_TRIAL",
                  enrollmentSha256=pin, subject=pins, installed=transfer, original=original,
                  scope=dict(event=gap, command="check", target="//app:hello.tests.dev", cold=True),
                  coverage=census, trial=source, ruleSetSha256=rules,
                  compilerTrialSources=origin.trial_sources(files), upstream=restore,
                  prerequisites=closure, units=units, process=ancestry_check,
                  directMeasurement=dict(perfAncestry=True, mappingPathDeviceInode=True, compilerExecArgv=False,
                                         transientCompilerBytes=False, launcherAtExecBytes=False,
                                         gapSpawnInput=False, retainedFullSdkRehashed=False),
                  decisionsIssued=0, signed=False, approval=False, ciCredit=False, productionProof=False)
    context = SimpleNamespace(pin=pin, pins=pins, index=index, files=files, library=library, setup=setup,
                              session=session, events=events, pending=pending, parents=parents, captures=captures,
                              uncached=uncached, gap=gap, check=check, inputs=inputs, incremental=incremental,
                              cli=cli, link=link, scripts=scripts, units=units, root=root)
    return report, context


def main():
    try:
        need(len(sys.argv) == 3 and sys.argv[2] in ("review", "test"), "mode")
        report, context = review(sys.argv[1])
        code = 6
        if sys.argv[2] == "test":
            from controls import run
            report = run(context, report)
            code = 0  # Self-test outcome only.
    except Exception as exc:
        # Keep malformed data, paths and implementation details out of the public output.
        reason = str(exc) if isinstance(exc, Refusal) else "invalid-or-incomplete-input"
        report = dict(finding="REFUSED", reason=reason, decisionsIssued=0, approval=False)
        code = 2
    print(json.dumps(report, indent=2, sort_keys=True, allow_nan=False))
    return code


if __name__ == "__main__":
    sys.exit(main())

