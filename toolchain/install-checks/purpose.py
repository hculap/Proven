"""Read-only launch evidence for an independent reviewer. Never issues purpose decisions."""

import argparse
import collections
import itertools
import os
import re
import subprocess
import sys
import traceback
import zipfile
from pathlib import Path

HERE = Path(__file__).absolute().parent
sys.path.insert(0, str(HERE))

import ledger
import package
import proofs
from common import (
    REPO,
    checksum,
    digest,
    direct,
    fresh,
    read,
    require,
    sha,
    write,
)

sys.path.insert(0, str(REPO / "tests/sdk"))
from observer import decode, inspect_exec

BAZEL = "/sdk/bin/bazel"
MEMBERS = (
    "embedded_tools/jdk/bin/java",
    "embedded_tools/jdk/lib/jspawnhelper",
    "linux-sandbox",
    "process-wrapper",
    "daemonize",
)
SCRIPTS = ("embedded_tools/tools/test/test-setup.sh", "embedded_tools/tools/test/generate-xml.sh")
WORKER = re.compile(r"/work/guest/cache/proven/[a-f0-9]{64}/p-[a-f0-9]{32}")
RATTLE_PATH = re.compile(r"[a-f0-9]{32}/execroot/_main/" + re.escape(proofs.RATTLE))
SOURCE_NAMES = (
    "tools/proven/Cargo.lock",
    "tools/proven/Cargo.toml",
    "tools/proven/src/bin/proven.rs",
    "tools/proven/src/engine/invoke.rs",
    "tools/proven/src/engine/dev.rs",
    "tools/proven/src/engine/dev/rejection.rs",
    "tools/proven/src/engine/dev/trial.rs",
    "tools/proven/src/engine/dev/trace.rs",
    "tools/proven/src/engine/tools.rs",
    "tools/proven/src/engine/mod.rs",
    "tools/proven/src/host/build.rs",
    "tools/proven/src/host/mod.rs",
    "tools/proven/src/host/workflow.rs",
    "tools/proven/src/host/testing.rs",
    "tools/proven/src/host/mutations.rs",
    "tools/proven/src/host/live.rs",
    "tools/proven/src/host/watch.rs",
    "tools/proven/src/host/watch/service.rs",
    "tools/proven/src/host/incremental.rs",
    "tools/proven/src/host/incremental/capture.rs",
    "tools/proven/src/host/incremental/immutable.rs",
    "tools/proven/src/host/incremental/evidence.rs",
    "tools/proven/src/host/background.rs",
    "tools/proven/src/host/background/worker.rs",
    "tools/proven/src/host/background/ledger.rs",
    "tools/proven/src/integrity.rs",
    "tools/proven/src/integrity/resident.rs",
    "tools/proven/src/integrity/resident/sealed.rs",
    "tools/proven/src/integrity/resident/development.rs",
    "tools/proven/src/integrity/resident/immutable.rs",
    "tools/proven/src/integrity/resident/immutable/notices.rs",
    "tools/proven/src/engine/iteration.rs",
    "tools/proven/src/engine/iteration/capture.rs",
    "tools/proven/src/engine/iteration/replay.rs",
    "tools/proven/src/engine/peer.rs",
    "tools/proven/src/engine/peer/identity.rs",
    "tools/proven/src/engine/peer/journal.rs",
    "tools/proven/src/engine/peer/network.rs",
    "tools/proven/src/engine/peer/protocol.rs",
    "tools/proven/src/engine/peer/serve.rs",
    "tools/proven/src/action/linked/mod.rs",
    "tools/proven/src/action/linked/execute.rs",
    "tools/proven/src/action/linked/persistent.rs",
    "tools/proven/src/action/linked/persistent_events.rs",
    "tools/proven/src/action/linked/resident.rs",
    "tools/proven/src/host/gate.rs",
    "tools/proven/src/host/policy.rs",
    "tools/proven/src/action/linked/runner.rs",
    "tools/proven/src/checker/process.rs",
    "toolchain/compiler.lock.json",
    "toolchain/library.lock.json",
    "toolchain/pins.env",
    ".bazelrc",
    ".bazelversion",
)


def source_bytes(revision, path):
    require(re.fullmatch(r"[a-f0-9]{40}", revision) and path in SOURCE_NAMES, "unbound source query")
    return subprocess.run(
        ["/usr/bin/git", "--no-replace-objects", "cat-file", "blob", revision + ":" + path],
        cwd=REPO,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        check=True,
        env={
            "PATH": "/usr/bin:/bin",
            "LC_ALL": "C",
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": "/dev/null",
            "GIT_NO_LAZY_FETCH": "1",
            "GIT_ALLOW_PROTOCOL": "",
        },
    ).stdout


def embedded(path, pin):
    """The expected self-extractor bytes do not attest a transient process image."""
    require(sha(path) == checksum(pin), "different Bazel ELF")
    with path.open("rb") as stream:
        require(stream.read(4) == b"\x7fELF", "Bazel is not an ELF")
    with zipfile.ZipFile(path) as archive:
        names = archive.namelist()
        require(len(names) == len(set(names)), "repeated self-extractor member")
        key = archive.read("install_base_key").decode("ascii")
        require(re.fullmatch("[a-f0-9]{32}", key), "unexpected install key")
        files = {}
        for name in (*MEMBERS, *SCRIPTS):
            data = archive.read(name)
            require(data and (name in SCRIPTS or data.startswith(b"\x7fELF")), "non-native helper")
            files[name] = {"sha256": digest(data), "bytes": len(data)}
    return {"bazelSha256": pin, "installBaseKey": key, "members": files}


def verified(out, receipt_pin, bazel):
    build = read(out / "build.json", receipt_pin)
    manifest = read(out / "manifest.json", build["assets"]["manifest"]["sha256"])
    source = build["identity"]["revision"]
    origin = manifest["origin"]
    require(
        build["status"] == "ASSEMBLED"
        and origin["sourceRevision"] == source == manifest["source"]["revision"]
        and build["assets"]["archive"] == manifest["archive"]
        and build["sdkLockSha256"] == manifest["sdkLockSha256"]
        and build["cliSha256"] == manifest["cliSha256"]
        and build["compilerSha256"] == origin["compilerSha256"] == proofs.PIN["compilerSha256"],
        "unrelated release",
    )
    entries = package.locks(manifest, out / "sdk.lock.json")
    package.operator_binding(build, entries=entries)
    require(entries["bin/bazel"]["sha256"] == origin["bazelSha256"], "different installed Bazel")
    inventory = embedded(bazel, origin["bazelSha256"])
    sources = {name: source_bytes(source, name) for name in SOURCE_NAMES}
    names = {name: digest(data) for name, data in sources.items()}
    require(
        names["tools/proven/Cargo.lock"] == origin["cargoLockSha256"]
        and names["toolchain/compiler.lock.json"] == origin["bootstrapLockSha256"]
        and names["toolchain/library.lock.json"] == entries["share/locks/library.lock.json"]["sha256"]
        and ("BAZEL_SHA256=" + origin["bazelSha256"]).encode() in sources["toolchain/pins.env"].splitlines()
        and all(
            inventory["members"][name]["sha256"].encode()
            in sources["tools/proven/src/action/linked/runner.rs"]
            for name in SCRIPTS
        ),
        "different protected sources, bootstrap or Bazel runner",
    )
    return {
        "buildReceiptSha256": receipt_pin,
        "revision": source,
        "package": manifest["package"],
        "archiveSha256": manifest["archive"]["sha256"],
        "cliSha256": manifest["cliSha256"],
        "sdkLockSha256": manifest["sdkLockSha256"],
        "compilerSha256": origin["compilerSha256"],
        "rattleRevision": origin["rattleRevision"],
        "expectedBazel": inventory,
        "sourceBlobs": names,
    }


def ancestry(records, commands):
    """Track process lifetimes, PID reuse and every preceding executable in a chain."""
    keys = {}
    for step, events in commands.items():
        for row in events:
            key = row["pid"], row["atNs"]
            require(key not in keys and row["eventId"].split("/")[0] == step, "duplicate event identity")
            keys[key] = row
    stack = {}
    parents = {}
    for event in records:
        pid = event["pid"]
        if event["type"] == "fork":
            require(pid not in stack, "duplicate active PID")
            stack[pid] = stack.get(event["parent"], ())
        elif event["type"] == "exit":
            stack.pop(pid, None)
        elif event["type"] == "exec":
            row = keys.pop((pid, event["atNs"]), None)
            if row is None:
                # The external, separately measured Python operator has no product event ID.
                continue
            before = stack.get(pid, ())
            current = row["eventId"]
            require(
                current not in parents
                and row["comm"] == event["comm"]
                and all(k.partition("/")[0] == current.partition("/")[0] for k in before),
                "cross-command ancestry",
            )
            parents[current] = before
            stack[pid] = (*before, current)
    require(not keys, "orphan process observations")
    return parents


def replay(out, pin):
    folder = out / "exercise"
    src = folder / "result/capture/session.json"
    archived = read(folder / "observation.json", pin)
    observed = inspect_exec.collect(folder, src, folder / "images.json")
    require(
        observed == {k: v for k, v in archived.items() if k not in {"error", "preflight", "exit"}}
        and archived["preflight"] is False
        and all(key in observed for key in ("commands", "sessionSha256", "inputHashes", "needsReview"))
        and observed["lost"] == 0,
        "altered or incomplete launch collection",
    )
    session = read(src, observed["sessionSha256"])
    require(session["mode"] == "exercise", "wrong observer mode")
    raw = decode.records(direct(folder / "events.perf").read_bytes())
    return archived, session, ancestry(raw, observed["commands"])


def spawns(folder, log, compiler):
    """Include actual spawn input fingerprints. A copied executable remains unmeasured."""
    pin = ledger.reference(folder, log)
    proof_inputs = []
    tools = {}
    harnesses = {}
    counts = collections.Counter()
    for number, row in enumerate(proofs.logs(log)):
        counts[row["mnemonic"]] += 1
        for direction in ("inputs", "actualOutputs"):
            for item in row.get(direction, []):
                path = item["path"]
                if path == proofs.RATTLE:
                    value = item["digest"]["hash"]
                    proof_inputs.append((number, direction, value))
                if (
                    item.get("digest")
                    and path.startswith((proofs.BIN + "app/", proofs.BIN + "runtime/"))
                    and path.endswith(("_test_harness", "_test_io_harness"))
                ):
                    fingerprint = checksum(item["digest"]["hash"])
                    require(
                        harnesses.setdefault(path, fingerprint) == fingerprint, "inconsistent harness bytes"
                    )
        argv = row.get("commandArgs", [])
        if argv:
            k = argv[0]
            key = k if len(k) < 512 and k.isprintable() else "digest=" + digest(k.encode())
            tools[key] = tools.get(key, 0) + 1
    for path, fingerprint in harnesses.items():
        if ".runfiles/_main/" in path:
            published = proofs.BIN + path.partition(".runfiles/_main/")[2]
            require(
                harnesses.get(published) == fingerprint, "different harness runfile or missing publication"
            )
    return {
        "log": pin,
        "mnemonics": dict(counts),
        "programs": tools,
        "harnessInputs": harnesses,
        "compilerReferences": len(proof_inputs),
        "compilerHashes": sorted({v for _, _, v in proof_inputs}),
        "compilerConflicts": [r for r in proof_inputs if r[2] != compiler],
    }


def commands(out, compiler):
    """Build the separate chronological list of launches from immutable CLI captures."""
    app = out / "exercise-state/guest/my-api/out"
    result = []
    gaps = []
    for path in sorted(app.rglob("*.command.json")):
        row = read(path)
        if not isinstance(row, dict) or row.get("executable") != BAZEL:
            continue
        cwd = Path(row["cwd"])
        worker = str(cwd.parent)
        envelope = path.with_name(path.name.removesuffix(".command.json") + ".metrics.json")
        entry = {
            "command": ledger.reference(out, path),
            "worker": worker,
            "argv": row["argv"],
            "runId": path.relative_to(app).parts[0],
        }
        if (
            not WORKER.fullmatch(worker)
            or cwd.name != "module"
            or row["environment"].get("HOME") != worker + "/home"
        ):
            gaps.append({"command": entry["command"], "reason": "unexpected build location"})
        if not envelope.is_file():
            gaps.append({"command": entry["command"], "reason": "missing launch metrics"})
            continue
        stats = read(envelope)
        entry.update(
            metrics=ledger.reference(out, envelope),
            start=stats["start"],
            finish=stats["end"],
            exit=stats["exitCode"],
            timeout=stats["timeout"],
        )
        logs = [v.split("=", 1)[1] for v in row["argv"] if v.startswith("--execution_log_json_file=")]
        if logs:
            require(len(logs) == 1, "multiple spawn streams")
            file = path.parent / "spawns.json"
            expected = ledger.EXERCISE / "out" / file.relative_to(app)
            if str(expected) != logs[0] or not file.is_file():
                gaps.append({"command": entry["command"], "reason": "missing or unrelated spawn stream"})
            else:
                try:
                    summary = spawns(out, file, compiler)
                    entry["spawns"] = summary
                    if summary["compilerConflicts"]:
                        gaps.append({"command": entry["command"], "reason": "unexpected compiler input"})
                except (KeyError, ValueError, TypeError) as error:
                    gaps.append(
                        {
                            "command": entry["command"],
                            "reason": "cannot parse spawn log: " + str(error),
                            "raw": ledger.reference(out, file),
                        }
                    )
        result.append(entry)
    result.sort(key=lambda action: proofs.timestamp(action["start"]))
    if any(
        proofs.timestamp(left["finish"]) > proofs.timestamp(right["start"])
        for left, right in itertools.pairwise(result)
    ):
        gaps.append({"reason": "concurrent command records, chronological mapping ambiguous"})
    return result, gaps


def native_path(launch, worker, bazel, compiler, declared):
    base = worker + "/home/.cache/bazel/_bazel_tester/"
    file = launch["exe"]
    if not file.startswith(base):
        return {"relation": "outside recorded worker"}
    localname = file.removeprefix(base)
    location = "install/" + bazel["installBaseKey"] + "/"
    if localname.startswith(location):
        member = localname.removeprefix(location)
        if member in MEMBERS:
            return {
                "relation": "expected Bazel install location",
                "member": member,
                "archiveSha256": bazel["members"][member]["sha256"],
            }
    if RATTLE_PATH.fullmatch(localname):
        return {"relation": "declared compiler output path", "member": proofs.RATTLE, "buildSha256": compiler}
    path = re.fullmatch(r"[a-f0-9]{32}/execroot/_main/(.+)", localname)
    if path and path[1] in declared:
        return {
            "relation": "declared Rattle test harness",
            "member": path[1],
            "buildSha256": declared[path[1]],
        }
    return {"relation": "unrecognized worker image", "workerPath": localname}


def http_launch(out, event):
    """Only the independently measured HTTP-suite child can have this association."""
    location = Path(event["exe"])
    app = ledger.EXERCISE / "out"
    if not location.is_relative_to(app):
        return None
    parts = location.relative_to(app).parts
    if len(parts) != 3 or parts[1:] != ("bin", "hello") or not re.fullmatch("p-[a-f0-9]{32}", parts[0]):
        return None
    run = out / "exercise-state/guest/my-api/out" / parts[0]
    elf = run / "bin/hello"
    proof = run / "bin/publication.json"
    observation = run / "tests/http/quickstart/observed.json"
    actual = read(observation)
    publication = read(proof)
    require(
        actual["id"] == "quickstart"
        and actual["runId"] == parts[0]
        and actual["pid"] == event["pid"]
        and actual["executedSha256"] == sha(elf) == publication["identity"]
        and actual["passed"] is True
        and publication["status"] == "PROVED"
        and actual["address"].startswith("127.0.0.1:"),
        "unrelated HTTP test image",
    )
    return {
        "relation": "matching HTTP test process and measured publication",
        "member": "published application",
        "observation": ledger.reference(out, observation),
        "elf": ledger.reference(out, elf),
        "publication": ledger.reference(out, proof),
    }


def observations(out, source, raw, session, lineage, commands, gaps):
    inventory = source["expectedBazel"]
    events = {item["eventId"]: item for group in raw["commands"].values() for item in group}
    roots = [event for event in events.values() if event["exe"] == BAZEL]
    roots.sort(key=lambda root: root["atNs"])
    require(len(roots) == len(commands) and roots, "different recorded and observed Bazel launches")
    associations = {}
    for event, command in zip(roots, commands, strict=True):
        key = event["eventId"]
        require(
            event["kind"] == "native" and event["sha256"] == inventory["bazelSha256"],
            "unexpected Bazel root identity",
        )
        associations[key] = command
        command["eventId"] = key
        command["pendingEvents"] = []
    observations = {}
    groups = collections.Counter()
    for key in raw["needsReview"]:
        event = events[key]
        chain = lineage[key]
        outer = [item for item in chain if item in associations]
        item = {"event": event, "previousExecutables": list(chain), "observedBazelAncestors": outer}
        observations[key] = item
        if (
            key.startswith("test/")
            and not outer
            and event["kind"] == "unclassified"
            and "interpreterLibrary" not in event
        ):
            app = http_launch(out, event)
            if app:
                item.update(candidate=app)
                groups[app["member"]] += 1
                continue
        if len(outer) != 1 or event["kind"] == "python" or "interpreterLibrary" in event:
            gaps.append({"eventId": key, "reason": "no single Bazel ancestor or interpreter observed"})
            groups["unresolved"] += 1
            continue
        command = associations[outer[0]]
        command["pendingEvents"].append(key)
        match = native_path(
            event,
            command["worker"],
            inventory,
            source["compilerSha256"],
            command.get("spawns", {}).get("harnessInputs", {}),
        )
        item.update(candidate=match)
        member = match.get("member")
        groups[member or "unresolved"] += 1
        if not member:
            gaps.append({"eventId": key, "reason": match["relation"]})
        elif member == "embedded_tools/jdk/bin/java" and event["pid"] != events[outer[0]]["pid"]:
            gaps.append({"eventId": key, "reason": "Java not observed as original Bazel PID"})
        elif member == proofs.RATTLE:
            proof = command.get("spawns", {})
            item["compilerPathReferences"] = proof.get("compilerReferences", 0)
            item["buildCompilerHashes"] = proof.get("compilerHashes", [])
            if source["compilerSha256"] not in item["buildCompilerHashes"]:
                gaps.append({"eventId": key, "reason": "compiler path without a matching spawn input"})
    require(set(raw["needsReview"]) == observations.keys(), "lost pending event")
    return {
        "schemaVersion": 1,
        "status": "UNREVIEWED",
        "source": source,
        "commandRoots": {
            item["name"]: {
                "argv": item["argv"],
                "status": item["status"],
                "pid": item["pid"],
                "inputsSha256": item["inputsSha256"],
            }
            for item in session["steps"]
        },
        "observationId": raw["observationId"],
        "rawInputHashes": raw["inputHashes"],
        "observerExit": raw["exit"],
        "runnerExit": raw["runnerExit"],
        "session": session["session"],
        "sessionExit": session["exit"],
        "pendingByExpectedLocation": dict(groups),
        "pending": observations,
        "launches": commands,
        "gaps": gaps,
        "limits": [
            "Independent purpose decisions are required for every pending event, including all location matches.",
            "The original perf stream records paths, process relationships, device and inode numbers. It does not record argv or hash private binaries.",
            "Independent command files are associated to ordered, non-overlapping Bazel roots. The captured file paths corroborate worker identity.",
            "Member hashes come from the pinned Bazel self-extractor. Compiler hashes come from the measured SDK and raw build inputs.",
            "Bazel can execute parallel actions. No individual spawn is inferred solely from its timestamp or a worker-relative filename.",
            "Inspect each launch and its ancestry, pinned implementation, dependencies and raw inputs. Leave unresolved launches open.",
        ],
    }


def collect(args):
    out = direct(args.exercise, True)
    source = verified(out, args.receipt_sha256, args.bazel)
    observed, session, lineage = replay(out, args.observation_sha256)
    require(source["cliSha256"] == session["binarySha256"], "different observed CLI")
    launches, gaps = commands(out, source["compilerSha256"])
    index = observations(out, source, observed, session, lineage, launches, gaps)
    index.update(
        observationSha256=args.observation_sha256,
        indexerSha256=sha(Path(__file__).absolute()),
        packageResult=ledger.reference(out, out / "result.json"),
    )
    return index


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for name in ("exercise", "bazel", "out"):
        parser.add_argument("--" + name, required=True, type=Path)
    for name in ("receipt", "observation"):
        parser.add_argument("--" + name + "-sha256", required=True, type=checksum)
    args = parser.parse_args()
    os.umask(0o077)
    try:
        require(not args.out.is_relative_to(args.exercise), "keep operator evidence separate")
        root = fresh(args.out)
        index = collect(args)
        result = write(root / "purpose-index.json", index)
        print(f"UNREVIEWED {index['observationId']} index {result}", flush=True)
        print(
            len(index["launches"]),
            "observed Bazel processes",
            len(index["pending"]),
            "pending events",
            len(index["gaps"]),
            "unresolved location or ancestry checks",
        )
        return 6 if index["gaps"] or index["runnerExit"] or index["sessionExit"] else 0
    except (
        OSError,
        ValueError,
        TypeError,
        KeyError,
        AttributeError,
        RuntimeError,
        IndexError,
        zipfile.BadZipFile,
        subprocess.CalledProcessError,
    ):
        traceback.print_exc()
        return 6


if __name__ == "__main__":
    sys.exit(main())
