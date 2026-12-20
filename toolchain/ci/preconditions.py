"""Issue independently measured T01 and T02 results to one sealed B15 run.

Run from out/build in the private guest, after local tests and mutation
controls and before strict reporting. The outer operator authenticates M0
and places its original m0.tar.zst in qualification-m0 before entering.
No compiler or application from that archive is run.
"""

import argparse
import os
import platform
import re
import signal
import subprocess
import sys
import tempfile
import traceback
from pathlib import Path

REPO = Path(__file__).absolute().parents[2]
sys.path.insert(0, str(REPO))

from tests.contract import cases, generation
from tests.wire import launch
from toolchain import actions, invoke
from toolchain.build import BAZEL, LOCK
from toolchain.cli.acceptance import capture
from toolchain.cli.acceptance.capture import (
    B15_SLOT,
    WORK,
    compact,
    copy,
    decode,
    digest,
    direct,
    identifier,
    put,
    read,
    require,
    save,
    sha,
    snapshot,
)
from toolchain.cli.prepare import checksums
from toolchain.m0 import classify, library, warm

EVIDENCE = WORK / "evidence"
COLD = library.WORK / "evidence"
INSPECTOR = "rust-build/debug/proven-inspect"
NET = ["//tests/library/net:sockets_test", "//tests/programs/linux/tcp:tcp_test"]


def bazel_command(folder, name, cwd, prefix, suffix, recorded):
    """Match the actual command, invocation ID and successful build event."""
    classify.metrics(folder, name, 0)
    record = read(folder / f"{name}.command.json")
    argv = record["argv"]
    head = [*BAZEL, *prefix]
    nonce = argv[len(head)]
    require(
        re.fullmatch("--invocation_id=[a-f0-9-]{36}", nonce)
        and record["cwd"] == str(cwd)
        and argv
        == [
            *head,
            nonce,
            "--execution_log_json_file=" + str(recorded / "spawns.json"),
            "--build_event_json_file=" + str(recorded / "events.jsonl"),
            *suffix,
        ],
        f"unexpected {name} command",
    )
    starts, ends, summaries = [], [], {}
    with direct(folder / "events.jsonl").open("rb") as stream:
        for line in stream:
            event = decode(line)
            if "started" in event:
                starts.append(event["started"]["uuid"])
            if "finished" in event:
                ends.append(event["finished"])
            if "testSummary" in event:
                label = event["id"]["testSummary"]["label"]
                require(label not in summaries, "repeated test summary")
                summaries[label] = event["testSummary"]
    require(
        starts == [nonce.split("=")[1]]
        and len(ends) == 1
        and ends[0]["overallSuccess"] is True
        and ends[0]["exitCode"]["name"] == "SUCCESS",
        "different or incomplete Bazel event stream",
    )
    return summaries


def tool_checks(root, compiler):
    cat = root / "tools/cat"
    outside = root / "tools/outside"
    upstream = library.WORK / "upstream/rattle"
    bazel_command(cat, "cat", upstream, ["run", *LOCK], ["//tests/programs/cat"], COLD / "tools/cat")
    metrics = classify.metrics(cat, "cat", 0)
    observed = read(cat / "observed.json")
    expected = sha(cat / "cat")
    require(
        (cat / "input").read_bytes() == (cat / "output").read_bytes() == b"hello\n"
        and read(cat / "cat.command.json")["stdinSha256"] == sha(cat / "input")
        and metrics["stdoutSha256"] == sha(cat / "output")
        and expected == sha(cat / "cat.verdict") == observed["RattleVerdict"] == observed["RattlePublish"],
        "cat execution or publication mismatch",
    )
    steps = {}
    base = "bazel-out/k8-fastbuild/bin/tests/programs/cat/cat"
    for row in actions.spawns(cat / "spawns.json"):
        if row["targetLabel"] != "//tests/programs/cat:cat":
            continue
        step = row["mnemonic"]
        actions.check_run(row)
        require(step not in steps, "duplicate cat step")
        steps[step] = row
        if step != "RattlePublish":
            require(
                actions.file_digest(row["inputs"], row["commandArgs"][0]) == compiler,
                "cat used a different compiler",
            )
    require(
        set(steps) == {"RattleBodies", "RattleTheorem", "RattleVerdict", "RattlePublish"},
        "missing cat action",
    )
    for step, ext in (("RattleTheorem", ".theorem"), ("RattleVerdict", ".verdict"), ("RattlePublish", "")):
        require(
            actions.file_digest(steps[step]["actualOutputs"], base + ext) == observed[step],
            "cat action digest mismatch",
        )
    require(
        actions.file_digest(steps["RattlePublish"]["inputs"], base + ".verdict") == expected
        and actions.file_digest(steps["RattleVerdict"]["inputs"], base + ".theorem")
        == observed["RattleTheorem"],
        "wrong cat verdict inputs",
    )
    classify.metrics(outside, "execute", 0)
    require(
        read(outside / "execute.command.json")["argv"] == [str(COLD / "tools/outside/program")],
        "different external program",
    )
    return {"cat": expected, "external": sha(outside / "program")}


def network_tests(folder):
    results = bazel_command(
        folder,
        "upstream",
        library.WORK / "upstream/rattle",
        ["test", *LOCK, "--nocache_test_results", "--test_output=all"],
        NET,
        COLD / "network-tests",
    )
    require(
        results == read(folder / "tests.json") and set(results) == set(NET), "different upstream test results"
    )
    ran = []
    for row in actions.spawns(folder / "spawns.json"):
        if row["mnemonic"] != "TestRunner":
            continue
        actions.check_run(row)
        owner = row["targetLabel"]
        argv = row["commandArgs"]
        require(owner in NET, "unrelated upstream test")
        if argv[0].endswith("/test-setup.sh"):
            require(argv[1:] == [owner[2:].replace(":", "/") + ".sh"], "wrong test executable")
            ran.append(owner)
    require(sorted(ran) == sorted(NET), "missing upstream test invocation")
    for summary in results.values():
        require(
            summary["overallStatus"] == "PASSED"
            and not summary.get("totalNumCached")
            and summary["totalRunCount"] == summary["attemptCount"] == 1,
            "failed or cached upstream test",
        )
    return results


def transcript(data, elf):
    entries = [decode(line) for line in data.splitlines()]
    require(len(entries) == 7, "incomplete TCP transcript")
    initial, address, *turns, final = entries
    pid = initial["pid"]
    require(
        type(pid) is int
        and pid > 0
        and signal.SIGPIPE not in initial["blockedAtLaunch"]
        and all(entry["pid"] == pid and entry["elf"] == elf for entry in entries),
        "TCP image or process changed",
    )
    launch.check(initial["machinePremises"])
    sockets = address["listeners"]
    require(
        len(sockets) == 1 and address["allListeners"].splitlines() == sockets and f"pid={pid}," in sockets[0],
        "unbound socket",
    )
    host = sockets[0].split()[3]
    require(
        re.fullmatch(r"127\.0\.0\.1:[1-9][0-9]{0,4}", host) and int(host.split(":")[1]) <= 65535,
        "wrong TCP address",
    )
    for sequence, item in enumerate(turns):
        idle = sequence == 2
        elapsed = item["elapsed"]
        require(
            item["turn"] == sequence
            and item["closed"] is True
            and item["send"] == ([] if idle else ["70", "71"])
            and item["payload"] == ("" if idle else b"Proven loopback\n".hex())
            and (0.45 <= elapsed < 2 if idle else 0 < elapsed < 3),
            f"wrong TCP exchange {sequence}",
        )
    require(type(final["exit"]) is int and final["exit"] == 0, "TCP process failed")
    return {
        "elf": elf,
        "pid": pid,
        "listener": host,
        "connections": len(turns),
        "timeoutSeconds": turns[2]["elapsed"],
        "transcriptSha256": digest(data),
    }


def tcp(folder):
    elf = sha(folder / "tcp/program")
    expected = COLD / "network-probe/tcp"
    argv = [
        "/usr/bin/python3",
        "-IB",
        str(library.WORK.parents[1] / "toolchain/m0/tcp_client.py"),
        str(expected / "program"),
        elf,
        str(expected),
    ]
    require(
        read(folder / "client.command.json")["argv"] == argv
        and elf == sha(folder / "tcp/program.verdict")
        and elf == read(folder / "tcp/binding.json")["archivedSha256"]
        and classify.metrics(folder, "client", 0)["stdoutSha256"] == sha(folder / "transcript.jsonl"),
        "wrong TCP verdict, invocation or output",
    )
    return transcript((folder / "transcript.jsonl").read_bytes(), elf)


def cold(archive, upstream, scratch, lock):
    """Use only the original cold archive selected by the protected lock."""
    require(sha(archive) == lock["evidenceSha256"], "wrong M0 evidence archive")
    review = scratch / "review"
    library.unpack(archive, review, ("evidence", "checksums.txt"))
    inspected = library.inspect(review, upstream, lock)
    require(all(lock[k] == value for k, value in inspected.items()), "M0 evidence differs from the lock")
    evidence = review / "evidence"
    tools = tool_checks(evidence, lock["compilerSha256"])
    suites = network_tests(evidence / "network-tests")
    probe = tcp(evidence / "network-probe")
    proof = classify.classify(review)
    require(
        proof["runId"] == inspected["runId"] and sha(archive) == lock["evidenceSha256"],
        "mixed or changed M0 inputs",
    )
    return {
        "m0": inspected["runId"],
        "commit": lock["commit"],
        "measurement": lock["measurement"],
        "archiveSha256": lock["evidenceSha256"],
        "inspection": inspected,
        "tools": tools,
        "networkTests": suites,
        "tcp": probe,
        "control": proof,
        "transport": "native",
    }


def replay(folder, lock, pin):
    """Reconstruct warm dependencies from the current executed action stream."""
    bazel_command(
        folder,
        "upstream",
        library.WORK / "external",
        ["build", *LOCK],
        ["--disk_cache=" + str(library.WORK / "upstream-cache"), *warm.TARGETS],
        COLD / "upstream",
    )
    observed = warm.provenance(lock, folder / "spawns.json")
    observed["lockSha256"] = pin
    require(compact(observed) == compact(read(folder / "reuse.json")), "different upstream replay")
    return observed


def hosted(plan):
    """Cross-check the current measured host without attributing old actions to it."""
    revision, run, attempt, image, version = direct(EVIDENCE / "runner.txt").read_text().splitlines()
    hosted_id = f"gh-{run}-{attempt}"
    require(
        revision == plan["revision"]
        and direct(EVIDENCE / "run-id").read_text().strip() == hosted_id
        and plan["image"] == f"{image}/{version}@sha256:{sha(EVIDENCE / 'guest-image.jsonl')}",
        "different operator host or revision",
    )
    settings = dict(
        line.split("=", 1)
        for line in direct(EVIDENCE / "pins.env").read_text().splitlines()
        if line and not line.startswith("#")
    )
    machine = direct(EVIDENCE / "machine.txt").read_text()
    loader = subprocess.check_output(["/lib64/ld-linux-x86-64.so.2", "--help"], text=True, env={})
    feature = "x86-64-v3 (supported, searched)"
    cpu = [
        line.split() for line in Path("/proc/cpuinfo").read_text().splitlines() if line.startswith("flags")
    ]
    require(
        platform.system() == "Linux"
        and platform.machine() == "x86_64"
        and os.geteuid() != 0
        and cpu
        and all("avx2" in line for line in cpu)
        and feature in loader
        and feature in machine
        and "avx2" in machine
        and f"Linux {platform.release()} x86_64" in machine
        and platform.python_version() == settings["PYTHON"],
        "unsupported guest or machine",
    )
    upstream = direct(WORK / "upstream", True)
    tree = subprocess.check_output(["git", "-C", upstream, "rev-parse", "HEAD^{tree}"], text=True).strip()
    require(tree == settings["RATTLE_TREE"], "wrong upstream tree")
    compiler = read(EVIDENCE / "compiler.lock.json")
    require(
        settings["RATTLE_REV"] == compiler["upstream"]
        and sha(upstream / "rattle/build/rattle") == compiler["compilerSha256"]
        and settings["BAZEL_SHA256"]
        == plan["prepared"]["bazelSha256"]
        == sha(Path(plan["prepared"]["bazel"])),
        "wrong host compiler or Bazel",
    )
    return {
        "hostedRunId": hosted_id,
        "revision": revision,
        "image": plan["image"],
        "guestKernel": platform.release(),
        "target": "Linux x86-64-v3",
        "avx2": True,
        "python": platform.python_version(),
        "upstream": settings["RATTLE_REV"],
        "tree": tree,
        "compilerSha256": compiler["compilerSha256"],
        "compilerRun": compiler["run"],
        "bazelSha256": settings["BAZEL_SHA256"],
    }


def t01(dest, plan, _state, _primary):
    lock = read(EVIDENCE / "library.lock.json")
    for name in ("library.lock.json", "compiler.lock.json", "pins.env"):
        require(sha(EVIDENCE / name) == sha(REPO / "toolchain" / name), "different host lock")
    for name in (
        "library.lock.json",
        "compiler.lock.json",
        "pins.env",
        "machine.txt",
        "runner.txt",
        "run-id",
        "guest-image.sha256",
        "proven.sha256",
        "inspect.sha256",
        "bazel.sha256",
    ):
        copy(EVIDENCE / name, dest / "host" / name)
    host = hosted(plan)
    require(
        host["compilerSha256"] == lock["compilerSha256"]
        and plan["prepared"]["archiveSha256"] == lock["cacheSha256"]
        and host["hostedRunId"] != lock["runId"],
        "unrelated M0 measurement",
    )
    save(dest / "host.json", host)
    archive = dest / "m0.tar.zst"
    copy(WORK / "qualification-m0/m0.tar.zst", archive)
    with tempfile.TemporaryDirectory(dir=WORK / "tmp") as work:
        result = cold(archive, WORK / "upstream", Path(work), lock)
    save(dest / "cold.json", result)
    logs = EVIDENCE / "upstream"
    before = snapshot(logs)
    for name in before:
        copy(logs / name, dest / "upstream" / name)
    require(before == snapshot(dest / "upstream") == snapshot(logs), "warm evidence changed")
    current = replay(dest / "upstream", lock, sha(EVIDENCE / "library.lock.json"))
    save(dest / "replay.json", current)
    return "Cold M0a, native M0b and M0c replayed. Current compiler and upstream-only proof inputs agree."


def generated(folder, run_id, source, outputs, trusted):
    """Match both actual adapter runs, controlled edits and the entire primary tree."""
    logs = folder / "T02"
    record = read(folder / "generation.json")
    metrics = classify.metrics(folder, "generation", 0)
    require(
        metrics["stdoutSha256"] == sha(folder / "generation.json")
        and record["suite"] == "T02"
        and record["profile"] == "base"
        and record["runId"] == run_id
        and record["exit"] == 0
        and record["status"] == "PASS"
        and record["failures"] == {}
        and record["prdSha256"] == cases.PRD_SHA256 == sha(REPO / "Proven-PRD.md"),
        "absent or different T02 result",
    )
    command = read(folder / "generation.command.json")
    argv = command["argv"]
    recorded = Path(argv[8])
    require(
        command["cwd"] == str(library.WORK)
        and argv
        == [
            "/usr/bin/python3",
            "-IB",
            str(library.WORK.parents[1] / "tests/contract/generation.py"),
            "--app",
            argv[4],
            "--profile",
            "base",
            "--logs",
            str(recorded),
            "--run-id",
            run_id,
            "--",
            str(library.WORK / INSPECTOR),
            str(trusted),
        ],
        "wrong generation command",
    )

    def invocation(case, attempt):
        path = Path(case.name) / str(attempt)
        trial = logs / path
        original = recorded / path
        proc = read(trial / "process.json")
        data = read(trial / "stdout.json")
        direct(trial / "stderr.log")
        expected = source.copy() if case.phase in {"generate", "policy"} else {}
        expected.update({k: digest(v.encode()) for k, v in case.files.items()})
        args = [
            *argv[-2:],
            str(original / "fixture"),
            str(original / "output"),
            "--profile",
            "base",
            "--phase",
            case.phase,
        ]
        require(
            proc["runId"] == run_id
            and proc["profile"] == "base"
            and proc["argv"] == args
            and proc["exit"] == data["exit"] == proc["expected"] == case.exit_code
            and proc["inputs"] == expected == snapshot(trial / "fixture")
            and proc["outputs"] == snapshot(trial / "output"),
            f"unrelated T02 invocation {path}",
        )
        return generation.diagnostic_keys(case, data)

    checks = list(cases.cases("base"))
    require(
        {c.name for c in checks} == record["cases"].keys() and len(record["cases"]) == len(checks),
        "missing or extra T02 cases",
    )
    for case in checks:
        one = invocation(case, 1)
        require(
            one == invocation(case, 2)
            and record["cases"][case.name]
            == {"phase": case.phase, "exit": case.exit_code, "codes": [k[1] for k in one]},
            "unstable generation diagnostic " + case.name,
        )
    base = cases.Case("identical", "generate", {}, 0)
    declaration = cases.manifest("base")
    for case, n in (
        (base, 1),
        (base, 2),
        (cases.Case("reordered", "generate", {"api.toml": cases.reorder(declaration)}, 0), 3),
        (cases.Case("propagation", "generate", {"api.toml": cases.with_quantity_change(declaration)}, 0), 4),
    ):
        invocation(case, n)
    first, second = (logs / "identical" / n / "output" for n in ("1", "2"))
    reordered = logs / "reordered/3/output"
    changed = logs / "propagation/4/output"
    require(
        record["generation"]["files"] == snapshot(first) == snapshot(second) == outputs,
        "T02 output differs from the primary generation",
    )
    require(
        generation.REQUIRED_FILES <= outputs.keys()
        and sha(first / "app/specs/Generality.antt") == sha(REPO / "framework/specs/Generality.antt")
        and read(first / "instance.json")["declaration"] == sha(first / "app/specs/G7Declaration.antt")
        and outputs["openapi.json"] == sha(REPO / "tests/contract/reference/base.openapi.json"),
        "incomplete or different primary application",
    )
    for item in (first, reordered, changed):
        generation.validate_ir(item, "base")
    semantic = ("ir.json", "openapi.json")
    require(
        record["generation"]["reordered"]
        == {k: outputs[k] for k in semantic}
        == {k: sha(reordered / k) for k in semantic}
        and record["generation"]["quantitySources"]
        == generation.check_quantity_change(first, changed, "base"),
        "different reordered semantics or quantity propagation",
    )
    return {
        "runId": run_id,
        "cases": len(checks),
        "rejections": sum(c.exit_code != 0 for c in checks),
        "processes": len(checks) * 2 + 4,
        "files": outputs,
        "command": argv,
    }


def t02(dest, plan, state, primary):
    inspector = direct(WORK / INSPECTOR)
    source = direct(primary / "source", True)
    trusted = direct(Path(plan["bundle"]) / "examples/inventory", True)
    app = direct(primary / "generated", True)
    pin = checksums(EVIDENCE / "inspect.sha256")[INSPECTOR]
    require(
        sha(inspector) == pin
        and os.access(inspector, os.X_OK)
        and snapshot(source) == plan["reviewed"]
        and snapshot(app) == state["generated"],
        "unmeasured generation adapter or unrelated primary inputs",
    )
    runner = REPO / "tests/contract/generation.py"
    result = invoke.run(
        WORK,
        dest,
        "generation",
        [
            "/usr/bin/python3",
            "-IB",
            runner,
            "--app",
            source,
            "--profile",
            "base",
            "--logs",
            dest / "T02",
            "--run-id",
            state["runId"],
            "--",
            inspector,
            trusted,
        ],
        stdout=dest / "generation.json",
        seconds=180,
        env={},
    )
    require(result.code == 0 and not result.timed_out, "independent generation suite failed")
    measured = generated(dest, state["runId"], plan["reviewed"], state["generated"], trusted)
    require(
        measured["command"][4] == str(source)
        and measured["command"][8] == str(dest / "T02")
        and sha(inspector) == pin
        and snapshot(source) == plan["reviewed"]
        and snapshot(app) == measured["files"],
        "generation measurement drift",
    )
    save(dest / "comparison.json", measured | {"inspectorSha256": pin, "runnerSha256": sha(runner)})
    return "Both complete generations agree with the sealed application. Reordering, propagation and controls passed."


def inputs(plan):
    """Controller scripts are pinned by the original operator checkout."""
    tracked = checksums(EVIDENCE / "proven.sha256")
    names = (
        "Proven-PRD.md",
        "toolchain/ci/preconditions.py",
        "toolchain/actions.py",
        "toolchain/invoke.py",
        "toolchain/build.py",
        "toolchain/artifacts.py",
        "toolchain/m0/library.py",
        "toolchain/m0/classify.py",
        "toolchain/m0/warm.py",
        "toolchain/m0/receipt.py",
        "toolchain/cli/prepare.py",
        "toolchain/cli/acceptance/capture.py",
        "toolchain/library.lock.json",
        "toolchain/host.sh",
        "tests/wire/__init__.py",
        "tests/wire/launch.py",
        "tests/contract/__init__.py",
        "tests/contract/cases.py",
        "tests/contract/generation.py",
        "tests/contract/openapi.py",
        "tests/contract/reference/base.openapi.json",
        "framework/specs/Generality.antt",
    )
    pins = {}
    for name in names:
        pins[name] = sha(REPO / name)
        require(pins[name] == tracked[name], "unmeasured controller input " + name)
        if name.startswith(("tests/", "framework/")):
            require(plan["bundleFiles"][name] == pins[name], "unrelated test authority " + name)
    capture.measured_tools(
        EVIDENCE / "guest-image.jsonl",
        plan,
        {Path("/usr/bin") / name for name in ("time", "zstd", "git", "python3.12")},
    )
    return pins


def reserve(private, run_id):
    destination = direct(private, True)
    for name in ("outside", identifier(run_id)):
        destination = destination / name
        destination.mkdir(exist_ok=True, mode=0o700)
        direct(destination, True)
    roots = {test: destination / test for test in ("T01", "T02")}
    require(
        not any(path.exists() or path.is_symlink() for path in roots.values()),
        "cannot reuse preconditions or overwrite a prior result",
    )
    for path in roots.values():
        path.mkdir(mode=0o700)
    return roots


def publish(dest, identity, ok, reason):
    require(type(ok) is bool and reason.strip(), "unknown precondition result")
    logs = snapshot(dest)
    require(logs and "result.json" not in logs, "missing or repeated precondition evidence")
    record = {**identity, "passed": ok, "complete": ok, "reason": reason, "logs": logs}
    save(dest / "result.json", record)
    require(
        read(dest / "result.json") == record
        and snapshot(dest) == logs | {"result.json": sha(dest / "result.json")},
        "precondition export changed",
    )
    print(record["id"], record["passed"], sha(dest / "result.json"), flush=True)


def qualify(slot, run_id):
    require(
        slot == B15_SLOT
        and Path.cwd() == WORK == library.WORK
        and os.environ.get("PROVEN_RUN_ID", run_id) == run_id,
        "use the isolated hosted B15 workspace and matching controller ID",
    )
    # Keep git and zstd on measured system paths even under an outer tool launcher.
    os.environ.clear()
    os.environ.update(
        capture.BASE_ENV, GIT_CONFIG_GLOBAL="/dev/null", GIT_CONFIG_NOSYSTEM="1", GIT_OPTIONAL_LOCKS="0"
    )
    original = capture.baseline(slot, run_id)
    parent, plan, state, anchor = original
    scope = capture.qualification(slot, plan, state, anchor)
    pins = inputs(plan)
    primary = parent / "work/project/out" / run_id
    roots = reserve(parent / "private", run_id)
    recorded = {}
    for test, fn in (("T01", t01), ("T02", t02)):
        dest = roots[test]
        identity = {
            "id": test,
            "runId": run_id,
            "revision": plan["revision"],
            "inputsSha256": anchor["inputsSha256"],
            "elfSha256": state["proof"]["identity"],
        }
        save(
            dest / "subject.json",
            identity
            | {
                "authoritySha256": sha(parent / "authority.json"),
                "scope": scope,
                "operator": pins,
                "controllerSha256": sha(EVIDENCE / "proven.sha256"),
                "anchorSha256": digest(compact(anchor)),
                "started": invoke.now(),
            },
        )
        try:
            reason = fn(dest, plan, state, primary)
            ok = True
        except (
            ValueError,
            KeyError,
            IndexError,
            TypeError,
            OSError,
            RuntimeError,
            subprocess.SubprocessError,
        ) as error:
            put(dest / "failure.log", traceback.format_exc().encode())
            ok, reason = False, f"{test} incomplete ({type(error).__name__}). See failure.log."
            print(reason, file=sys.stderr, flush=True)
        recorded[test] = (identity, ok, reason)
    require(
        original == capture.baseline(slot, run_id)
        and inputs(plan) == pins
        and capture.qualification(slot, plan, state, anchor) == scope,
        "changed B15 inputs",
    )
    for test, outcome in recorded.items():
        publish(roots[test], *outcome)
    return 0 if all(value[1] for value in recorded.values()) else 5


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("project", choices=[B15_SLOT])
    parser.add_argument("run_id")
    args = parser.parse_args()
    os.umask(0o077)
    raise SystemExit(qualify(args.project, identifier(args.run_id)))
