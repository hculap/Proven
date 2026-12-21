"""Offline compiler cost reader for the reviewed engineering ZIPs. No release credit."""

import argparse
import hashlib
import io
import json
import math
import re
import statistics
import subprocess
import sys
import tarfile
import zipfile
from itertools import pairwise
from pathlib import Path, PurePosixPath

SOURCE = "eb28db19e760a4a5729c2cd87b154959b521aa1c"
DESCRIPTOR = "6e29c29bfef2e01393d884c4ed19f14bb592d4f814e10ee66b4d7bb4df645ed3"
RATTLE = "f33002fbf311d44a0c1d4df229dbcbed5bdb06e401a992fb12f615fdc35747e0"
RULES = "bazel-out/k8-fastbuild/bin/"
# Keyed by experiment marker. Each tuple pins push, run, job, artifact and original ZIP.
PINS = {
    "03": (
        "2f0082a3b17860ba15c8af5f69dccc9cde00315c",
        50851980854,
        156951143611,
        17460975933,
        "5b9588f5a5c77cd74bd22e4c46f63c4007e98e5eaf058f5487ecc4e40453d514",
    ),
    "01": (
        "f0d512f5d4d4d471115ff8de566b35d21d6646f5",
        50849092909,
        156941053106,
        17459322168,
        "769dafd1d26abb839f6a6daf1176ec8a8fd39ce4b430cc3c378529def43f48f8",
    ),
    "02": (
        "13245e8cd1d65cf5b51b4bcd88d9eb1465672d3b",
        50851069298,
        156947943017,
        17460096299,
        "eb5fcf77cf21108b66f1959df9637121f32c01edd5c32edbce4d8a41f39c2704",
    ),
}
MIB = 1024**2


def need(ok, why):
    if not ok:
        raise ValueError(why)


def sha(b):
    return hashlib.sha256(b).hexdigest()


def regular(path, maximum):
    need(
        path.is_file() and not path.is_symlink() and path.stat().st_size <= maximum,
        "indirect or oversized input",
    )
    return path.read_bytes()


def unique(items):
    result = dict(items)
    need(len(items) == len(result), "duplicate key")
    return result


def parse(data):
    return json.loads(data, object_pairs_hook=unique)


def pin(record):
    return sha(
        json.dumps(
            record, sort_keys=True, allow_nan=False, ensure_ascii=False, separators=(",", ":")
        ).encode()
        + b"\n"
    )


def transport(meta, subject, size):
    source, run, job, artifact, digest = subject
    r = meta["run"]
    need(
        (
            r["id"],
            r["head_sha"],
            r["head_branch"],
            r["run_attempt"],
            r["event"],
            r["actor"]["login"],
            r["triggering_actor"]["login"],
            r["repository"]["full_name"],
            r["repository"]["id"],
            r["path"],
            r["conclusion"],
        )
        == (
            run,
            source,
            "feat/proven-native",
            1,
            "push",
            "hculap",
            "hculap",
            "hculap/Proven",
            1503483368,
            ".github/workflows/iteration-cost.yml",
            "success",
        ),
        "GH run",
    )
    (j,) = meta["jobs"]["jobs"]
    need(
        (j["id"], j["name"], j["run_id"], j["run_attempt"], j["head_sha"], j["conclusion"])
        == (job, "cost", run, 1, source, "success"),
        "GH job",
    )
    need(
        [(s["number"], s["status"], s["conclusion"]) for s in j["steps"]]
        == [(i, "completed", "success") for i in [1, 2, 3, 4, 5, 6, 7, 14, 15]],
        "GH step history",
    )
    need(
        [step["name"] for step in j["steps"]]
        == [
            "Set up job",
            "Run actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1",
            "Identify the engineering revision",
            "Pin the R9 distribution",
            "Verify the offline SDK and sample inside a separate namespace",
            "Seal the observations and check all inputs",
            "Run actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9",
            "Post Run actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1",
            "Complete job",
        ],
        "GH steps",
    )
    (a,) = meta["artifacts"]["artifacts"]
    w = a["workflow_run"]
    need(
        (
            a["id"],
            a["name"],
            w["id"],
            w["head_sha"],
            w["repository_id"],
            a["size_in_bytes"],
            a["digest"],
        )
        == (artifact, "iteration-cost-1", run, source, 1503483368, size, "sha256:" + digest),
        "GH archive",
    )


def unpack(path):
    """Use the host decoder on exactly pinned bytes, never materialize any member."""
    folder = path if path.is_dir() else None
    data = regular(folder / "cost.zip" if folder else path, 32 * MIB)
    ident = sha(data)
    selection = [k for k, p in PINS.items() if p[-1] == ident]
    need(len(selection) == 1, "unreviewed ZIP digest")
    key = selection[0]
    if folder:
        meta = {
            k: parse(regular(folder / (k + ".json"), MIB)) for k in ("run", "jobs", "artifacts")
        }
        transport(meta, PINS[key], len(data))
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        (item,) = archive.infolist()
        need(item.filename == "iteration.tar.zst" and item.file_size < 32 * MIB, "ZIP structure")
        payload = archive.read(item)
    if folder and (folder / "iteration.tar.zst").exists():
        need(regular(folder / "iteration.tar.zst", 32 * MIB) == payload, "changed compressed copy")
    # The reviewed ZIP digests bound decompressed output size. No arbitrary data reaches zstd.
    raw = subprocess.run(
        ["/usr/bin/zstd", "-qdc", "--memory=128MB"],
        input=payload,
        stdout=subprocess.PIPE,
        env={"PATH": "/usr/bin:/bin"},
        timeout=120,
        check=True,
    ).stdout
    need(len(raw) < 256 * MIB, "oversized TAR")
    records = {}
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:") as archive:
        for member in archive:
            name = PurePosixPath(member.name)
            need(".." not in name.parts and not name.is_absolute(), "TAR path")
            if member.isdir():
                continue
            name = str(name)
            need(
                member.isfile() and name not in records and 0 <= member.size < 96 * MIB,
                "TAR member",
            )
            with archive.extractfile(member) as f:
                records[name] = f.read()
    if folder and (folder / "receipt").exists():
        root = folder / "receipt"
        need(root.is_dir() and not root.is_symlink(), "receipt root")
        observed = set()
        for p in root.rglob("*"):
            need(not p.is_symlink(), "indirect extracted member")
            if p.is_dir():
                continue
            name = p.relative_to(root).as_posix()
            need(
                name in records and regular(p, 96 * MIB) == records[name], "changed extracted copy"
            )
            observed.add(name)
        need(observed == records.keys(), "receipt membership")
    return key, sha(payload), records


def provenance(d, marker):
    revision, run, job, artifact, digest = PINS[marker]
    request = parse(d["request.json"])
    need(
        (request["controller"], request["run"], request["experiment"], request["releaseCredit"])
        == (revision, f"gh-{run}-1", marker, False),
        "scope",
    )
    sdk = request["sdk"]
    need(pin(sdk) == DESCRIPTOR and sdk["identity"]["revision"] == SOURCE, "descriptor")
    runner = parse(d["runner.json"])
    need(
        (runner["controller"], runner["runId"], runner["job"])
        == (revision, request["run"], "cost"),
        "runner",
    )
    host = parse(d["result/host.json"])
    need(
        host["machine"][-1] == "x86_64"
        and "avx2" in host["flags"].split()
        and host["clock"] == "CLOCK_MONOTONIC"
        and host["interfaces"] == [[1, "lo"]]
        and host["tracerPid"] == 0,
        "host",
    )
    release = sdk["release"]
    before = parse(d["before.json"])
    need(
        before == parse(d["after.json"]) and before["sourceRevision"] == SOURCE,
        "installed identity",
    )
    need(
        sha(d["installed-manifest.json"]) == sha(d["manifest.json"]) == release["manifestSha256"]
        and sha(d["installed-sigstore.json"]) == release["bundleSha256"],
        "signed material",
    )
    manifest = parse(d["manifest.json"])
    lock = parse(d["sdk.lock.json"])
    need(
        manifest["cliSha256"] == before["cliSha256"]
        and sha(d["sdk.lock.json"]) == manifest["sdkLockSha256"] == before["sdkLockSha256"]
        and lock["origin"]["compilerSha256"] == before["compilerSha256"] == RATTLE,
        "SDK contents",
    )
    for group in ("install", "guest"):
        process = parse(d[group + "/process.json"])
        need(
            process["exit"] == 0
            and all(sha(d[group + "/" + k]) == process[k + "Sha256"] for k in ("stdout", "stderr")),
            "guest capture",
        )
    pins = unique([(s[66:], s[:64]) for s in d["engineering/proven.sha256"].decode().splitlines()])
    for name in (
        ".github/workflows/iteration-cost.yml",
        "tests/sdk/probes.py",
        "toolchain/iteration/experiment.py",
        "toolchain/iteration/guest.sh",
        "toolchain/iteration/probe.py",
        "toolchain/iteration/cost.txt",
    ):
        need(sha(d["engineering/" + name]) == pins[name], "engineering source binding")
    plan = parse(d["control/plan.json"])
    need(
        plan["request"] == pin(request)
        and sha(d["control/plan.json"]) == parse(d["guest/invocation.json"])["argv"][-1],
        "guest plan",
    )
    for file, h in plan["inputs"].items():
        name = {
            "edit.json": "toolchain/cli/hello-control.json",
            "experiment.txt": "toolchain/iteration/cost.txt",
        }.get(file, file)
        need(sha(d["control/" + file]) == h == pins[name], "input projection")
    need(
        plan["inputs"]["edit.json"] == sdk["fixtureSha256"]
        and d["engineering/toolchain/iteration/cost.txt"] == (marker + "\n").encode(),
        "marker and fixture",
    )
    need(
        parse(d["result/findings.json"]) == {"failed": [], "releaseCredit": False},
        "incomplete probe",
    )
    return {
        "marker": marker,
        "controller": revision,
        "run": run,
        "job": job,
        "artifact": artifact,
        "zipSha256": digest,
        "engineeringInputsSha256": sha(d["engineering/proven.sha256"]),
        "sdk": before,
        "descriptorSha256": DESCRIPTOR,
        "capacity": {k: host[k] for k in ("available", "model", "limits") if k in host} or None,
        "releaseCredit": False,
    }


def spawns(raw, target):
    decoder = json.JSONDecoder(object_pairs_hook=unique)
    text = raw.decode()
    index = 0
    while index < len(text):
        if text[index].isspace():
            index += 1
            continue
        row, index = decoder.raw_decode(text, index)
        if row["targetLabel"] == target and row["mnemonic"] in (
            "RattleTheorem",
            "RattleVerdict",
            "RattlePublish",
        ):
            yield row["mnemonic"][6:], row


def inputs(row):
    return unique([(x["path"], x["digest"]["hash"]) for x in row["inputs"]])


def output(row, expected):
    found = []
    for f in row["actualOutputs"]:
        if f["path"] == expected:
            found.append(f["digest"])
        else:
            need(f["path"].startswith(expected + ".cache/"), "undeclared or axiom output")
    (item,) = found
    return item["hash"], int(item["sizeBytes"])


def check_build(files, name, target, cmd, batch, prior=None):
    pkg, crate = target[2:].split(":")
    root = "result/" + name + "/"
    flags = ["/sdk/bin/bazel", "--nosystem_rc", "--nohome_rc"] + (["--batch"] if batch else [])
    need(
        cmd["argv"]
        == flags
        + [
            "build",
            "--define",
            "checked=off",
            "--lockfile_mode=error",
            "--jobs=4",
            "--disk_cache=/work/cache",
            f"--execution_log_json_file=/{root}spawns.json",
            f"--build_event_json_file=/{root}events.jsonl",
            target,
        ],
        "build flags",
    )
    (finished,) = [
        x["finished"]
        for line in files[root + "events.jsonl"].splitlines()
        if "finished" in (x := parse(line))
    ]
    need(
        finished["overallSuccess"] is True and finished["exitCode"] == {"name": "SUCCESS"},
        "Bazel unsuccessful",
    )
    actions = unique(list(spawns(files[root + "spawns.json"], target)))
    needed = {"Theorem", "Verdict", "Publish"} if prior is None else {"Verdict", "Publish"}
    need(actions.keys() == needed, "missing or unexpected execution")
    base = RULES + pkg + "/" + crate
    records = {}
    for step, act in actions.items():
        need(
            not act["cacheHit"]
            and act["exitCode"] == 0
            and not act["status"]
            and act["runner"] == "processwrapper-sandbox",
            "unexecuted action",
        )
        fname = base if step == "Publish" else base + "." + step.lower()
        h, size = output(act, fname)
        records[step] = {"sha256": h, "bytes": size, "totalTime": act["metrics"]["totalTime"]}
        argv = act["commandArgs"]
        if step == "Publish":
            need(
                argv == ["/bin/bash", "-c", 'cp "$1" "$2"', "", base + ".verdict", base],
                "publication argv",
            )
        else:
            need(
                argv[:6]
                == [
                    RULES + "external/rattle+/rattle",
                    step.lower(),
                    "--crate-name",
                    crate,
                    "--output",
                    fname,
                ]
                and inputs(act)[argv[0]] == RATTLE
                and "--checked-logic" in argv
                and not {
                    "--only",
                    "--trial",
                    "--unproved",
                    "--axiom",
                    "--mir",
                    "--image",
                }.intersection(argv),
                "unexpected proof argv",
            )
    theorem = records["Theorem"] if prior is None else prior
    need(
        inputs(actions["Verdict"])[base + ".theorem"] == theorem["sha256"],
        "wrong theorem dependency",
    )
    digest = records["Verdict"]["sha256"]
    need(
        inputs(actions["Publish"]) == {base + ".verdict": digest}
        and records["Publish"]["sha256"] == digest,
        "verdict/publication mismatch",
    )
    sources = {
        x: h
        for x, h in inputs(actions.get("Theorem", {"inputs": []})).items()
        if x.startswith(pkg + "/")
    }
    if prior is None:
        if pkg == "app":
            generated = parse(
                files["result/" + ("starter" if name == "cold" else "edited") + "/files.json"]
            )
            need(
                sources == {"app/" + p: h for p, h in generated.items() if p != "BUILD.bazel"},
                "application source map",
            )
        else:
            deps = "[]" if pkg == "tiny" else '["@rattle//library/std"]'
            text = (
                'load("@rattle//bazel:rules.bzl", "rattle_binary")\n'
                + f'rattle_binary(name = "{pkg}", deps = {deps})\n'
            )
            need(files[f"result/{pkg}-source/BUILD.bazel"] == text.encode(), "comparison BUILD")
            need(
                sources == {pkg + "/src/main.rt": sha(b"fn main() {}\n")}
                and files[f"result/{pkg}-source/src/main.rt"] == b"fn main() {}\n",
                "comparison source",
            )
    libraries = sorted(
        p.split("/")[-1]
        for p in inputs(actions["Verdict"])
        if "external/rattle+/library/" in p and p.endswith(".theorem")
    )
    expected = (
        ["core"] if pkg == "tiny" else ["access", "alloc", "core", "global", "heap", "os", "std"]
    )
    need(libraries == [s + ".theorem" for s in expected], "different standard theorem set")
    return actions, {
        "actions": records,
        "standardTheorems": libraries,
        "elapsedNs": cmd["elapsedNs"],
        "theoremInputSha256": theorem["sha256"],
    }


def command(files, name):
    cmd = parse(files[f"result/{name}/command.json"])
    need(
        type(cmd["exit"]) is int
        and cmd["exit"] == 0
        and 0 < cmd["startNs"] < cmd["stopNs"]
        and cmd["stopNs"] - cmd["startNs"] == cmd["elapsedNs"],
        "process exit or monotonic interval",
    )
    for field in ("userSeconds", "systemSeconds", "majorFaults", "minorFaults"):
        need(math.isfinite(cmd[field]) and cmd[field] >= 0, "resource record")
    return cmd


def sample(d, name, cmd, reference, t, expected, mir):
    need(cmd["cwd"].endswith("/execroot/_main"), "unrecognized execution root")
    args = reference["commandArgs"].copy()
    output_pos = args.index("--output") + 1
    stem = PurePosixPath(args[output_pos]).name
    args[output_pos] = f"cost-{name}/{stem}"
    args[args.index("--threads") + 1] = str(t)
    if mir:
        args.insert(args.index("--bodies"), "--mir")
    env = unique([(x["name"], x["value"]) for x in reference["environmentVariables"]])
    need(
        cmd["argv"] == args and cmd["environment"] == env,
        "process does not match the reviewed compiler call",
    )
    path = "result/" + name + "/"
    result = parse(d[path + "output.json"])
    need(
        result["exit"] == 0 and not d[path + "stderr"] and not d[path + "stdout"],
        "unexpected proof diagnostic",
    )
    h = result["primary"]
    need(
        re.fullmatch("[a-f0-9]{64}", h) and result["all"][stem] == h and result["bytes"] > 0,
        "invalid output",
    )
    need(
        all(p == stem or p.startswith(stem + ".cache/") for p in result["all"]),
        "unreported output or axioms",
    )
    if mir:
        need(h != expected["sha256"], "MIR identified as ELF")
    else:
        need(
            (h, result["bytes"]) == (expected["sha256"], expected["bytes"]),
            "different from the Bazel output",
        )
    timing = {
        field: cmd[field]
        for field in (
            "startNs",
            "stopNs",
            "elapsedNs",
            "userSeconds",
            "systemSeconds",
            "majorFaults",
            "minorFaults",
        )
    }
    return {
        **timing,
        "sample": name,
        "threads": t,
        "outputSha256": h,
        "outputBytes": result["bytes"],
        "cacheFiles": len(result["all"]) - 1,
        "matchesBazel": None if mir else True,
    }


def statistics_for(samples, kind):
    need(bool(samples), "empty observation set")
    timings = [r["elapsedNs"] for r in samples]
    return {
        "role": kind,
        "count": len(samples),
        "minimumNs": min(timings),
        "medianNs": statistics.median(timings),
        "maximumNs": max(timings),
    }


def project(marker, files):
    """Report separate process times. Same-index sums are analytical, never elapsed builds."""
    report = provenance(files, marker)
    report["files"] = len(files)
    report["payloadBytes"] = sum(len(b) for b in files.values())
    commands = {
        name.split("/")[1]: command(files, name.split("/")[1])
        for name in files
        if re.fullmatch(r"result/[^/]+/command\.json", name)
    }
    stamps = sorted((c["startNs"], c["stopNs"], k) for k, c in commands.items())
    need(all(x[1] < y[0] for x, y in pairwise(stamps)), "overlapping or reversed samples")
    builds = report["builds"] = {}
    rows = {}
    ordinary = marker != "03"
    sampled = report["comparisons"] = {}

    def build(name, target, prior=None):
        rows[name], builds[name] = check_build(
            files, name, target, commands.pop(name), marker != "01", prior
        )

    if ordinary:
        report["outerCommandsNs"] = {
            k: commands.pop(k)["elapsedNs"] for k in ("new", "starter", "edited", "graph")
        }
        for label in ("starter", "edited"):
            need(parse(files[f"result/{label}/stdout"])["result"] == "MATCH", "generation failure")
        a, b = (parse(files[f"result/{label}/files.json"]) for label in ("starter", "edited"))
        report["changedGeneratedFiles"] = sorted(
            k for k in a.keys() | b.keys() if a.get(k) != b.get(k)
        )
        need(
            report["changedGeneratedFiles"]
            == ["specs/Lib.antt", "src/main.rt", "src/openapi.json", "src/witnesses.rt"],
            "unrelated edit",
        )
        target = "//app:hello"
        build("cold", target)
        build("warm", target)
        need(
            builds["cold"]["actions"]["Verdict"]["sha256"]
            != builds["warm"]["actions"]["Verdict"]["sha256"],
            "unchanged payload",
        )
        for rule in ("rule-fuel", "rule-baseline"):
            build(rule, target, builds["warm"]["actions"]["Theorem"])
        need(
            "--baseline" in rows["rule-baseline"]["Verdict"]["commandArgs"]
            and "--bodies" not in rows["rule-baseline"]["Verdict"]["commandArgs"],
            "not baseline",
        )
        fuel = rows["rule-fuel"]["Verdict"]["commandArgs"]
        need(fuel[fuel.index("--fuel") + 1] == "0", "not zero fuel")
        labels = ["warm"]
        variants = ["default", "zero", "baseline"] + (["mir"] if marker == "02" else [])
        threads = [12, 4, 2, 1, 4, 12] if marker == "01" else [12, 4, 2, 1]
    else:
        labels = ["tiny", "trivial"]
        variants = ["default"]
        threads = [12, 4, 4]
        for label in labels:
            build(label, f"//{label}:{label}")
    for label in labels:
        subject = sampled[label] = {}
        measured = subject["samples"] = {}
        pairs = subject["pairedSums"] = []
        for i, t in enumerate(threads):

            def slot(role, variant, i=i, t=t, label=label):
                return (
                    f"pass-{i}-{role}-{t}-{variant}"
                    if ordinary
                    else f"{label}-{i}-Rattle{role}-{t}"
                )

            n = slot("Theorem", "default")
            theorem = sample(
                files,
                n,
                commands.pop(n),
                rows[label]["Theorem"],
                t,
                builds[label]["actions"]["Theorem"],
                False,
            )
            measured.setdefault("theorem", []).append(theorem)
            for variant in variants:
                m = slot("Verdict", variant)
                key = {"zero": "rule-fuel", "baseline": "rule-baseline"}.get(variant, label)
                verdict = sample(
                    files,
                    m,
                    commands.pop(m),
                    rows[key]["Verdict"],
                    t,
                    builds[key]["actions"]["Verdict"],
                    variant == "mir",
                )
                measured.setdefault(variant, []).append(verdict)
                need(theorem["stopNs"] < verdict["startNs"], "verdict precedes theorem sample")
                pairs.append(
                    {
                        "index": i,
                        "variant": variant,
                        "threads": t,
                        "theorem": n,
                        "second": m,
                        "elapsedSumNs": theorem["elapsedNs"] + verdict["elapsedNs"],
                        "cpuSumUs": round(
                            sum(
                                s[k]
                                for s in (theorem, verdict)
                                for k in ("userSeconds", "systemSeconds")
                            )
                            * 1_000_000
                        ),
                        "executableVariant": variant != "mir",
                    }
                )
        real = [p for p in pairs if p["executableVariant"]]
        subject["summary"] = {k: statistics_for(v, k) for k, v in measured.items()}
        subject["minimumCombinedCpuUs"] = min(p["cpuSumUs"] for p in real)
        subject["minimumCombinedElapsedNs"] = min(p["elapsedSumNs"] for p in real)
    need(not commands, "unreviewed measurement")
    return report


def observe(path):
    marker, tar_sha, data = unpack(path)
    report = project(marker, data)
    report["tarZstSha256"] = tar_sha
    return marker, report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "captures",
        nargs="+",
        type=Path,
        help="one reviewed cost.zip or original capture directory per marker",
    )
    cli = parser.parse_args()
    try:
        reports = unique([observe(path) for path in cli.captures])
    except (
        OSError,
        ValueError,
        TypeError,
        KeyError,
        IndexError,
        zipfile.BadZipFile,
        tarfile.TarError,
        subprocess.SubprocessError,
    ) as error:
        print("Rejected engineering evidence", type(error).__name__, error, file=sys.stderr)
        return 6
    print(
        json.dumps(
            {
                "format": "proven.iteration.engineering.v1",
                "experiments": reports,
                "releaseCredit": False,
            },
            indent=2,
            sort_keys=True,
            allow_nan=False,
        )
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
