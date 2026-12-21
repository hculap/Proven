"""Read sealed SI02 evidence offline. Never launch, generate or import a captured application."""

import argparse
import json
import re
import sys
from difflib import unified_diff
from hashlib import sha256
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(REPO / "tests/iteration-rejection"), str(REPO)]

from claims import LIMITS, MAIN, PROOF, SPEC, TARGET, cases, check_goal
from records import GUEST, WORK, logs, program, test_driver

from toolchain.actions import require
from toolchain.cli.prepare import checksums, direct, read, sha, snapshot
from toolchain.sensitivity.diagnostics import confirm_transcripts

MAP = "docs/evidence/iteration-domain/evidence.json"
MAP_SHA256 = "c2b0510d201776c5d9fac3c3be78d8b1521acf901139b09a38639f1fe481c9dc"
INTENT = "docs/reviews/iteration-intent.md"
PINS = "d13480fe809dae0e03feaf6a62094ca11f2d8b3dc257d8d51821641c3bce91b7"
BAZEL = "7f775b54bbec487efaf0f49ccda1d2ed02cd34f582edfdd6aeeec76e39ef585c"
CACHE = "0ff4d52a8e08bc9397cc7c5a391015c5a4c703d43e387e859f784c27ad0bb228"
BUILD_FILES = {
    ".bazelrc": "4a61efd03e200ad828975d7b2edebac4c9140fd7dbb299e4d49600d073f0a887",
    "MODULE.bazel": "ebebb5ca3839a19dcda0ed3601af5ccf847acbec73c3d7f23ac0c956520d45d7",
}
DOMAIN = WORK / "evidence/domain"
COMPARISON = "engine::tests::sensitivity::authorized_comparison"


def authority(view):
    require(sha(REPO / MAP) == MAP_SHA256, "unrecognized independent source map")
    study = read(REPO / MAP)
    data = study["views"][view]
    require(
        data["limit"] == LIMITS[view]
        and sha(REPO / INTENT) == study["intent"]["sha256"]
        and snapshot(REPO / "tests/iteration-domain" / view) == data["sources"],
        "unreviewed view or intent",
    )
    return study, data


def identity(evidence, view, historical=False):
    study, data = authority(view)
    shared = study["shared"]
    revision, run, attempt, platform, image = (evidence / "runner.txt").read_text().splitlines()
    require(
        re.fullmatch("[0-9a-f]{40}", revision)
        and re.fullmatch("[1-9][0-9]+", run)
        and attempt == "1"
        and platform == "ubuntu24"
        and image
        and (evidence / "variant.txt").read_text().strip() == view
        and (evidence / "run-id").read_text().strip() == f"gh-{run}-1",
        "wrong hosted identity",
    )
    frozen = checksums(evidence / "proven.sha256")
    selected = {
        INTENT: study["intent"]["sha256"],
        "toolchain/compiler.lock.json": shared["compilerLockSha256"],
        "toolchain/library.lock.json": shared["libraryLockSha256"],
        "toolchain/pins.env": PINS,
        **{f"tests/iteration-domain/{view}/{k}": v for k, v in data["sources"].items()},
        **{"runtime/" + k: v for k, v in shared["runtimeInputs"].items()},
    }
    if historical:
        require(revision == study["study"] and run == str(study["run"]), "wrong historical subject")
    else:
        selected[MAP] = MAP_SHA256
        for path in (
            "toolchain/guest.sh",
            "toolchain/iteration/domain-work.sh",
            "toolchain/iteration/domain_probe.py",
            "toolchain/history/probe.py",
            "toolchain/sensitivity/cases.py",
            "toolchain/sensitivity/probe.py",
            "toolchain/sensitivity/diagnostics.py",
            "toolchain/cli/prepare.py",
            "toolchain/actions.py",
            "toolchain/invoke.py",
            "toolchain/devtest/probe.py",
            "tools/proven/src/engine/tests.rs",
            "tools/proven/src/engine/tests/sensitivity.rs",
            "framework/runtime-tests.json",
        ):
            selected[path] = sha(REPO / path)
        for source in ("tests/iteration-rejection", "toolchain/iteration/rejection"):
            for path in (REPO / source).iterdir():
                if path.suffix in (".py", ".sh"):
                    selected[path.relative_to(REPO).as_posix()] = sha(path)
    for k, v in selected.items():
        require(sha(REPO / k) == frozen[k] == v, "different controller input " + k)
    for path in ("compiler.lock.json", "library.lock.json", "pins.env"):
        require(sha(evidence / path) == frozen["toolchain/" + path], "different toolchain pin")
    require(
        "engine-tests" in checksums(evidence / "inspect.sha256")
        and checksums(evidence / "bazel.sha256")
        == {f"home/.cache/bazelisk/downloads/sha256/{BAZEL}/bin/bazel": BAZEL},
        "different Bazel or missing test adapter",
    )
    return {"view": view, "limit": LIMITS[view], "runId": f"gh-{run}-1", "revision": revision}


def comparison(folder, host, view, stage, changed=False):
    job = {
        "trusted": str(GUEST / "tests/iteration-domain" / view),
        "reference": str(DOMAIN / "reference"),
        "candidate": str(host / ("input" if changed else "candidate")),
        "files": str(DOMAIN / "files.json"),
        "output": str(host / f"{stage}.report.json"),
    }
    if stage == "after":
        job["workspace"] = str(WORK / "admission/module")
    require(read(folder / f"{stage}.json") == job, "wrong binding inputs")
    test_driver(folder, stage, COMPARISON, {"PROVEN_COMPARISON_REQUEST": str(host / f"{stage}.json")})
    return read(folder / f"{stage}.report.json")


def build_files(folder, base):
    """Bind the contents cache to this authenticated, private build home."""
    data = (folder / ".bazelrc").read_bytes()
    exact = f"common --repo_contents_cache={base}/home/repos\n".encode()
    original = f"common --repo_contents_cache={WORK}/admission/home/repos\n".encode()
    return (
        data.count(exact) == 1
        and sha256(data.replace(exact, original)).hexdigest() == BUILD_FILES[".bazelrc"]
        and sha(folder / "MODULE.bazel") == BUILD_FILES["MODULE.bazel"]
    )


def compiler_inputs(folder, host, generated, study, case=None):
    """Check cold input scope before looking at any diagnostic or verdict."""
    link = folder / "link"
    request = read(folder / "request.json")
    lock = read(REPO / "toolchain/library.lock.json")
    trusted = study["shared"]
    engine = "authorized_guest" if case is None else "authorized_program_failure"
    test_driver(
        folder, "engine", "engine::tests::" + engine, {"PROVEN_ENGINE_REQUEST": str(host / "request.json")}
    )
    if case:
        base = Path(request["workspace"]).parent
        require(
            base.parent == WORK and re.fullmatch("rejection-" + case.name + "-[a-z0-9_]{8}", base.name),
            "unexpected private build directory",
        )
    else:
        base = WORK / "admission"
    tools = {
        "kind": "prepared",
        "upstream": str(WORK / "upstream/rattle"),
        "bazel": str(WORK / "home/.cache/bazelisk/downloads/sha256" / BAZEL / "bin/bazel"),
        "bazelSha256": BAZEL,
        "repositoryCache": str(WORK / "home/.cache/bazel/_bazel_runner/cache/repos/v1"),
    }
    expected = {
        "workspace": str(base / "module"),
        "home": str(base / "home"),
        "evidence": str(host / "link"),
        "compilerSha256": trusted["compilerSha256"],
        "libraryLock": str(GUEST / "toolchain/library.lock.json"),
        "cacheArchiveSha256": lock["cacheSha256"],
        "name": "admission",
        "tools": tools,
        "inputs": str(host / "inputs.json"),
    }
    if not case:
        expected["tests"] = str(host / "expected-tests.json")
    seal = (
        f"authorized request {sha(folder / 'request.json')} inputs {sha(folder / 'inputs.json')} "
        f"library {trusted['libraryLockSha256']}"
    )
    engine_lines = (folder / "engine.log").read_text().splitlines()
    require(
        request == expected
        and engine_lines.count(seal) == 1
        and build_files(folder, base),
        "unreviewed engine request",
    )
    inputs = {
        "app": {k[4:]: v for k, v in generated.items() if k.startswith("app/")},
        "runtime": trusted["runtimeInputs"],
    }
    require(read(folder / "inputs.json") == read(link / "inputs.json") == inputs, "wrong module inputs")
    sources = {
        f"{part}/{k}": v for part, files in inputs.items() for k, v in files.items() if k != "BUILD.bazel"
    }
    library = read(link / "upstream/receipt.json")
    logs(link, library)
    require(
        library["invocation"]["workspace"] == request["workspace"]
        and library["invocation"]["status"] == "SUCCESS"
        and library["compilerSha256"] == request["compilerSha256"]
        and library["cacheArchiveSha256"] == request["cacheArchiveSha256"]
        and library["libraryLockSha256"] == trusted["libraryLockSha256"]
        and library["executed"] == 0
        and library["reused"] == len(library["actions"]) == 56,
        "different library replay",
    )
    return request, sources, library


def positive(evidence, identity):
    view, limit = identity["view"], identity["limit"]
    study, data = authority(view)
    folder = evidence / "domain"
    generated = data["generated"]
    pins = {
        "source.json": data["sourceLedgerSha256"],
        "files.json": data["generatedLedgerSha256"],
        "closure.json": data["closureSha256"],
        "before.report.json": data["beforeSha256"],
        "inputs.json": data["native"]["applicationAndRuntimeInputsSha256"],
        "cache.json": CACHE,
    }
    require(
        all(sha(folder / k) == v for k, v in pins.items())
        and snapshot(folder / "source") == read(folder / "source.json") == data["sources"]
        and snapshot(folder / "candidate")
        == snapshot(folder / "reference")
        == generated
        == read(folder / "files.json"),
        "changed source, generated proof or binding",
    )
    witnesses = (folder / "source/specs/Witnesses.antt").read_text().strip()
    require(
        (folder / "reference" / SPEC).read_text().count(witnesses) == 1
        and (folder / "reference" / PROOF)
        .read_text()
        .count("initial-returns-clause-examples known = specs.witnesses")
        == 1
        and (folder / "reference" / MAIN).read_text().count("ensures examples { specs.Coverage }") == 1
        and data["witnesses"] == {str(n): n <= limit for n in (1, limit - 1, limit, limit + 1, 100)},
        "unconnected or different positive witnesses",
    )
    trusted = GUEST / "tests/iteration-domain" / view
    for role, source in (("reference", trusted), ("candidate", DOMAIN / "source")):
        test_driver(
            folder,
            "generate-" + role,
            "generation::generality::tests::export",
            {
                "PROVEN_G7_NATIVE": "1",
                "PROVEN_G7_POLICY": str(trusted),
                "PROVEN_G7_PROJECT": str(source),
                "PROVEN_G7_OUTPUT": str(DOMAIN / role),
            },
        )
    before = comparison(folder, DOMAIN, view, "before")
    after = comparison(folder, DOMAIN, view, "after")
    request, sources, library = compiler_inputs(folder, DOMAIN, generated, study)
    link = folder / "link"
    engine = read(link / "engine.json")
    proof, tests = engine["program"], engine["tests"]
    require(
        before["build"] is None
        and before["violation"] is None
        and before["reference"]["files"] == generated
        and after == before | {"build": {"program": proof, "tests": tests}}
        and engine["kind"] == "BUILT"
        and engine["upstream"] == library
        and proof["sources"] == sources,
        "disconnected program or binding replay",
    )
    invocation = program(link, request, proof, True)
    logs(link, tests)
    expected = read(REPO / "tests/iteration-domain" / view / "policy/unit.json")
    expected.update(read(REPO / "framework/runtime-tests.json"))
    suites = {k: sorted(v["passed"]) for k, v in tests["suites"].items()}
    digest = proof["archivedSha256"]
    require(
        expected == read(folder / "expected-tests.json")
        and expected[TARGET + "_test"] == ["admission::witnesses::response"]
        and suites == {k: sorted(v) for k, v in expected.items()}
        and tests["programInvocation"] == invocation
        and tests["programElfSha256"] == digest
        and snapshot(link / "products") == {"admission": digest, "admission.verdict": digest}
        and (link / "products/admission").read_bytes()[:4] == b"\x7fELF",
        "wrong native suites or ELF",
    )
    summary = {
        "revision": identity["revision"],
        "runId": identity["runId"],
        "variant": view,
        "status": "OBSERVED",
        "releaseCredit": False,
        "limit": limit,
        "source": pins["source.json"],
        "generated": pins["files.json"],
        "sha256": digest,
        "invocation": invocation,
        "suites": suites,
        "engine": sha(link / "engine.json"),
        "audit": sha(folder / "after.report.json"),
    }
    require(read(folder / "summary.json") == summary, "different positive record")
    return {
        "summary": sha(folder / "summary.json"),
        "verdictAndElf": digest,
        "invocation": invocation,
        "upstream": library["invocation"]["invocationId"],
        "tests": tests["invocation"]["invocationId"],
    }


def isolated_change(folder, reference, data, case):
    """Build the expected file independently, by pinned line, before any verifier launch."""
    original = (reference / MAIN).read_bytes().decode()
    lines = original.splitlines(keepends=True)
    require(
        lines[case.line - 1].count(case.original) == 1 and original.count(case.original) == 1,
        "ambiguous preimage",
    )
    changed = lines.copy()
    changed[case.line - 1] = lines[case.line - 1].replace(case.original, case.changed)
    payload = "".join(changed).encode()
    expected = data["generated"] | {MAIN: sha256(payload).hexdigest()}
    diff = "".join(unified_diff(lines, changed, fromfile="approved/" + MAIN, tofile="candidate/" + MAIN))
    require(
        snapshot(reference) == data["generated"]
        and expected != data["generated"]
        and (folder / "input" / MAIN).read_bytes() == payload
        and snapshot(folder / "input") == read(folder / "candidate.json") == expected
        and (folder / "change.diff").read_bytes() == diff.encode()
        and read(folder / "expectation.json") == case.expectation(data["limit"]),
        "unapproved or additional control edit",
    )
    return expected


def refused(evidence, view, case):
    folder = evidence / "rejection" / case.name
    host = WORK / "evidence/rejection" / case.name
    _, data = authority(view)
    require(
        sha(evidence / "domain/before.report.json") == data["beforeSha256"]
        and sha(evidence / "domain/files.json") == data["generatedLedgerSha256"],
        "untrusted comparison reference",
    )
    report = comparison(folder, host, view, "before", changed=True)
    require(
        report == read(evidence / "domain/before.report.json") | {"violation": case.violation},
        "different policy result",
    )
    return isolated_change(folder, evidence / "domain/reference", data, case)


def negative(evidence, subject, case):
    study, _ = authority(subject["view"])
    folder = evidence / "rejection" / case.name
    host = WORK / "evidence/rejection" / case.name
    generated = refused(evidence, subject["view"], case)
    link = folder / "link"
    request, sources, library = compiler_inputs(folder, host, generated, study, case)
    error = read(link / "engine.error.json")
    require(
        error["stage"] == "program"
        and error["log"] == "program/launch.log"
        and error["exitCode"] == 1
        and error["timeout"] is False
        and not any((link / path).exists() for path in ("products", "engine.json", "tests", "dev"))
        and "authenticated 1 ordinary errors" in (folder / "engine.log").read_text(),
        "unrelated failure, product or nonstandard check",
    )
    diagnostic = link / "program/diagnostics.json"
    result = read(diagnostic)
    failed, entries = result["failure"], result["diagnostics"]
    require(
        result["upstreamReceiptSha256"] == sha(link / "upstream/receipt.json")
        and failed["bodyFailed"] is False
        and type(failed["validationFailed"]) is bool
        and failed["sources"] == sources
        and failed["sites"][MAIN] == generated[MAIN]
        and failed["sites"].items() <= sources.items()
        and entries == read(link / "observed.json"),
        "unattributed rejection",
    )
    invocation = program(link, request, failed)
    goal = check_goal(case, entries)
    confirm_transcripts(folder, case, failed, entries)
    return {
        **subject,
        "case": case.name,
        "releaseCredit": False,
        "invocation": invocation,
        "upstream": library["invocation"]["invocationId"],
        "main": generated[MAIN],
        "expectation": sha(folder / "expectation.json"),
        "change": sha(folder / "change.diff"),
        "binding": sha(folder / "before.report.json"),
        "violation": case.violation,
        "inputs": sha(folder / "inputs.json"),
        "diagnostics": sha(diagnostic),
        "validationFailed": failed["validationFailed"],
        "goal": goal,
        "span": entries[0]["generatedSpan"],
    }


def complete(evidence, subject):
    root = evidence / "rejection"
    control = positive(evidence, subject)
    names = {case.name for case in cases(subject["view"])}
    require({p.name for p in root.iterdir()} - {"summary.json"} == names, "incomplete or unexpected case set")
    ids = [control["tests"], control["invocation"], control["upstream"]]
    results = {}
    for case in cases(subject["view"]):
        result = negative(evidence, subject, case)
        folder = root / case.name
        require(
            not (folder / "failure.log").exists() and read(folder / "result.json") == result,
            "changed or incomplete case " + case.name,
        )
        ids.extend((result["invocation"], result["upstream"]))
        results[case.name] = sha(folder / "result.json")
    require(len(ids) == len(set(ids)), "reused invocation")
    return {
        **subject,
        "status": "OBSERVED",
        "releaseCredit": False,
        "policyMap": MAP_SHA256,
        "controller": sha(evidence / "proven.sha256"),
        "positive": control,
        "results": results,
    }


def retained(evidence, view, revision, run, ledger):
    """The operator authenticates the archive and supplies external acquisition pins."""
    direct(evidence, True)
    manifest = evidence.parent / "checksums.txt"
    require(
        sha(manifest) == ledger
        and checksums(manifest) == {"evidence/" + k: v for k, v in snapshot(evidence).items()},
        "incomplete or wrong acquisition",
    )
    require((evidence / "controller-status.log").read_bytes() == b"", "controller changed")
    historical = (revision, run) == (None, None)
    subject = identity(evidence, view, historical)
    if historical:
        _, data = authority(view)
        require(ledger == data["evidence"]["checksumsSha256"], "wrong historical evidence")
        return {
            **subject,
            "positive": positive(evidence, subject),
            "scope": "historical positive only",
            "releaseCredit": False,
        }
    require(subject["revision"] == revision and subject["runId"] == f"gh-{run}-1", "wrong requested run")
    summary = complete(evidence, subject)
    require(read(evidence / "rejection/summary.json") == summary, "false or changed guest summary")
    return summary


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--evidence", required=True, type=Path)
    parser.add_argument("--view", required=True, choices=LIMITS)
    parser.add_argument("--checksums-sha256", required=True)
    parser.add_argument("--historical-positive", action="store_true")
    parser.add_argument("--revision")
    parser.add_argument("--run")
    args = parser.parse_args()
    require(
        (args.historical_positive and args.revision is None and args.run is None)
        or (not args.historical_positive and args.revision and args.run),
        "select exactly one profile",
    )
    print(
        json.dumps(
            retained(args.evidence.absolute(), args.view, args.revision, args.run, args.checksums_sha256),
            indent=2,
            sort_keys=True,
        )
    )
