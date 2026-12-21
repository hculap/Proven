"""Offline, data-only, single-run commissioning replay. All inputs are read as bytes."""

import hashlib
import io
import json
import subprocess
import sys
import tarfile
import uuid
import zipfile
from collections import Counter, defaultdict
from datetime import datetime
from functools import cache
from pathlib import Path, PurePosixPath

HERE = Path(__file__).absolute().parent
sys.path.insert(0, str(HERE))
from transition import STEPS, pin, review, same

DATA = Path("50881013770")
REPO = Path.cwd()
RUN = 50881013770
ARTIFACT = 17473141020
CONTROLLER = "8b38722d31a8611ec848f71f22e86daf9621d330"
SOURCE = "12b6335d7331775f4ab22aeffd2e98461e801b5b"
ZIP = "79dfd07cbae66bc6bc6b067af99433b7c38eb022a33cbc44845b4711944f648f"
TAR = "83c44d37b54309f863a738a17f45b46682b066a0de0327c64dca661ebfc3e5a1"
SDK = "ac51f24ecfd033d1cc27f5e86c293153c99e1a84636972d736aed19b1fcceb0a"
CLI = "770cde39ee097d3eb8060e2b9eb0b57facf35bb6f36122eb2c4cc1048b88e599"
# Observed hosted-runner pins, not independently distributed system binaries.
PYTHON = "e50d468e8b0adfb05733f5b87b3cff34829c4a8c1aea50c865aa8bdfe4bb150f"
SETPRIV = "62ec0120791f3afcfb689fed52384ec2b0accc6e118a6b9a1d6fcfa7450aaf37"
# The independently reviewed pinned embedded JDK in sources.json.
JAVA = "89686531da3a4b84b66ced22d0642c930bc113a8ba70453bdffa452faa14eedf"
BAZEL = "7f775b54bbec487efaf0f49ccda1d2ed02cd34f582edfdd6aeeec76e39ef585c"
RATTLE = "f33002fbf311d44a0c1d4df229dbcbed5bdb06e401a992fb12f615fdc35747e0"
TI = "toolchain/iteration/"
PREFIX = "iteration/evidence/"
GH = "/home/runner/work/Proven/Proven"


def require(test, what):
    if not test:
        raise ValueError(what)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def digest(data, ascii_only=True):
    return sha(
        json.dumps(
            data, sort_keys=True, allow_nan=False, ensure_ascii=ascii_only, separators=(",", ":")
        ).encode()
    )


def unique(pairs):
    rows = list(pairs)
    table = dict(rows)
    require(len(rows) == len(table), "duplicate key")
    return table


def invalid(value):
    raise ValueError("unsupported value " + value)


def load(data):
    return json.loads(data, object_pairs_hook=unique, parse_constant=invalid)


def git(name, revision=CONTROLLER):
    return subprocess.check_output(
        ["/usr/bin/git", "--no-replace-objects", "cat-file", "blob", revision + ":" + name],
        cwd=REPO,
        env={"PATH": "/usr/bin:/bin", "GIT_OPTIONAL_LOCKS": "0"},
    )


def archive(folder):
    run = load((folder / "run.json").read_bytes())
    (item,) = load((folder / "artifacts.json").read_bytes())["artifacts"]
    require(
        run["id"] == RUN
        and run["run_attempt"] == 1
        and run["head_sha"] == CONTROLLER
        and run["status"] == "completed"
        and run["conclusion"] == "success"
        and item["id"] == ARTIFACT
        and item["workflow_run"]["id"] == RUN
        and item["workflow_run"]["head_sha"] == CONTROLLER
        and item["digest"] == "sha256:" + ZIP,
        "retained platform metadata",
    )
    z = (folder / "rehearsal-loopback.zip").read_bytes()
    require(sha(z) == ZIP and len(z) == item["size_in_bytes"], "ZIP")
    with zipfile.ZipFile(io.BytesIO(z)) as archive:
        same(archive.namelist(), ["iteration.tar.zst"])
        packed = archive.read("iteration.tar.zst")
    require(
        sha(packed) == TAR and (folder / "rehearsal-loopback.tar.zst").read_bytes() == packed,
        "tar.zst",
    )
    decompressed = subprocess.run(
        ["/usr/bin/zstd", "-dc"], input=packed, stdout=subprocess.PIPE, check=True, env={}
    ).stdout
    files = {}
    with tarfile.open(fileobj=io.BytesIO(decompressed), mode="r:") as tar:
        for member in tar:
            key = member.name
            path = PurePosixPath(key)
            require(
                member.isfile()
                and not path.is_absolute()
                and ".." not in path.parts
                and str(path) == key
                and key not in files
                and (key.startswith("iteration/") or key == "iteration.sha256"),
                "unexpected tar member",
            )
            files[key] = tar.extractfile(member).read()
    manifest = files.pop("iteration.sha256")
    checks = unique(
        (line[66:], pin(line[:64]))
        for line in manifest.decode().splitlines()
        if line[64:66] == "  "
    )
    require(
        len(checks) == len(manifest.splitlines())
        and checks == {n: sha(b) for n, b in files.items()},
        "manifest",
    )
    return files


def sources(e):
    def control(relative):
        return {
            name[len(relative) :]: sha(data)
            for name, data in e.items()
            if name.startswith(relative)
        }

    originals = control("engineering/")
    pins = unique((line[66:], pin(line[:64])) for line in e["inputs.sha256"].decode().splitlines())
    for name, p in originals.items():
        require(sha(git(name)) == pins[name] == p, "git mismatch " + name)
    tools = unique(
        (Path(path).name, originals[path])
        for path in (
            "tests/sdk/probes.py",
            TI + "probe.py",
            TI + "hostcost.py",
            TI + "loopback/run.py",
            TI + "loopback/peer.py",
            TI + "loopback/handoff_observer.py",
        )
    )
    helpers = {
        n: originals[TI + "appliance/" + n]
        for n in ("handoff.py", "inventory.py", "enter.py", "guard.py")
    }
    helpers["setpriv"] = SETPRIV
    # Reviewed operator bytes. The working checkout may now be a later revision.
    same(helpers["handoff.py"], "e2fe2ba6411ab33e259581fdbf155670524e0fb06fc2f4207b458d554e505743")
    same(tools["handoff_observer.py"], "bdea35c47ee40c02753c8cba7fe7577e518833b91eda63e5cf69f92240dd829d")
    same(load(e["controls.json"]), control("controls/"))
    controls = control("controls/")
    plan_sha = controls.pop("plan.json")
    plan = load(e["controls/plan.json"])
    same(plan["inputs"], controls)
    same(plan["loopbackProbe"]["tools"], tools)
    require(
        plan["session"] == "gh-50881013770-1"
        and plan["controller"] == CONTROLLER
        and plan["revision"] == SOURCE
        and plan["cliSha256"] == CLI
        and plan["sdkLockSha256"] == SDK,
        "plan identity",
    )
    for file in (".bazelversion", ".bazelrc", "MODULE.bazel", "MODULE.bazel.lock"):
        same(controls[file], sha(git(file)))
    require(e["controls/experiment.txt"] == b"loopback-01\n", "experiment")
    return plan, plan_sha, helpers, len(originals)


def custody(e, guard):
    before = load(e["before.json"])
    same(before, load(e["after.json"]))
    worker = load(e["worker.json"])
    require(
        worker["runId"] == "gh-50881013770-1"
        and worker["controller"] == CONTROLLER
        and worker["suite"] == "loopback",
        "worker",
    )
    manifest, build, artifact = (
        load(e[key + ".json"]) for key in ("manifest", "build", "artifact")
    )
    require(
        artifact["id"] == 17469326883
        and artifact["workflow_run"]["id"]
        == manifest["source"]["run"]
        == build["identity"]["run"]
        == 50872113723
        and build["signed"] is False
        and build["mode"] == "preflight"
        and build["status"] == "ASSEMBLED",
        "unsigned archive",
    )
    require(sha(e["sdk.lock.json"]) == SDK, "SDK lock")
    lock = load(e["sdk.lock.json"])
    inv = guard["inventory"]
    require(
        lock["target"] == "x86_64-linux-v3"
        and lock["format"] == 1
        and lock["origin"]["sourceRevision"]
        == before["sourceRevision"]
        == artifact["workflow_run"]["head_sha"]
        == manifest["source"]["revision"]
        == build["identity"]["revision"]
        == inv["revision"]
        == SOURCE,
        "revision",
    )
    for field, expected in (("cliSha256", CLI), ("sdkLockSha256", SDK)):
        require(manifest[field] == build[field] == before[field] == inv[field] == expected, field)
    entries = lock["entries"]
    require(not set(entries).intersection({"bin/proven", "sdk.lock.json"}), "recursive pin")
    for key, value in (("bin/proven", CLI), ("sdk.lock.json", SDK)):
        entries[key] = {"kind": "file", "sha256": value, "executable": key == "bin/proven"}
    for key, expected in (("bin/bazel", BAZEL), ("lib/upstream/rattle/build/rattle", RATTLE)):
        same(entries[key], {"kind": "file", "executable": True, "sha256": expected})
    require(
        lock["origin"]["compilerSha256"]
        == before["compilerSha256"]
        == build["compilerSha256"]
        == RATTLE
        and lock["origin"]["bazelSha256"] == BAZEL,
        "compiler or Bazel",
    )
    require(
        len(entries) == inv["members"] == before["members"]
        and digest(entries, False) == inv["inventorySha256"],
        "inventory",
    )
    same(
        dict(Counter(row["kind"] for row in entries.values())),
        {"file": inv["files"], "directory": inv["directories"], "link": inv["links"]},
    )

    def subset(prefix):
        return {
            key[len(prefix) :]: item["sha256"]
            for key, item in entries.items()
            if key.startswith(prefix) and item["kind"] == "file"
        }

    same(subset("lib/upstream-cache/ac/"), load(e["result/changed-index.json"]))
    same(load(e["guest/stderr"]), {k: guard[k] for k in ("budget", "inventory", "startedNs")})
    mount = guard["mount"].split()
    require(
        mount[3:5] == ["/", "/sdk"]
        and mount[6:10] == ["unbindable", "-", "tmpfs", "tmpfs"]
        and len(mount) == 11
        and all(k in mount[5].split(",") for k in ("ro", "nosuid", "nodev"))
        and mount[-1].startswith("ro,")
        and "rw" not in mount[-1].split(",")
        and guard["budget"]["fits"] is True,
        "mount or budget",
    )
    return subset("share/runtime/")


def handoff(e):
    plan, plan_sha, helpers, count = sources(e)
    stdout = e["guest/stdout"].splitlines()
    require(
        len(stdout) == 6
        and [line.split()[0] for line in stdout[2:5]] == [b"new", b"starter", b"edited"],
        "guest framing",
    )
    guard, armed, closed = map(load, [stdout[0], stdout[1], stdout[-1]])
    runtime = custody(e, guard)
    admission = load(e["result/admission.json"])
    tx = [load(e["result/" + phase + "/transport.json"]) for phase in STEPS]
    result = review(
        guard,
        armed,
        closed,
        admission,
        tx,
        plan_sha=plan_sha,
        plan=plan,
        helper_pins=helpers,
        python_sha=PYTHON,
        java_sha=JAVA,
        stderr_sha=sha(e["result/peer.stderr"]),
    )
    require(not e["result/peer.stderr"], "peer stderr")
    inv = load(e["guest/invocation.json"])
    process = load(e["guest/process.json"])
    same(
        inv["argv"],
        [
            "/bin/bash",
            "-p",
            GH + "/" + TI + "loopback/guest.sh",
            *[
                GH + "/out/iteration/" + d
                for d in ("work/extraction/sdk", "evidence/controls", "state", "evidence/result")
            ],
            "endpoint",
            plan_sha,
        ],
    )
    require(
        inv["cwd"] == GH
        and inv["clock"] == "CLOCK_MONOTONIC"
        and inv["environment"]["RUNNER_ENVIRONMENT"] == "github-hosted"
        and inv["environment"]["RUNNER_ARCH"] == "X64"
        and inv["environment"]["GITHUB_ACTIONS"] == "true",
        "hosted invocation",
    )
    same(process["exit"], 0)
    require(
        process["startNs"]
        < guard["startedNs"]
        < guard["copyStartedNs"]
        < guard["sealedNs"]
        < guard["finishedNs"]
        < closed["atNs"]
        < process["endNs"]
        and process["elapsedNs"] == process["endNs"] - process["startNs"],
        "guest timing",
    )
    for stream in ("stdout", "stderr"):
        same(process[stream + "Sha256"], sha(e["guest/" + stream]))
    host = load(e["result/host.json"])
    same(host["interfaces"], [[1, "lo"]])
    require(
        host["machine"] == load(e["worker.json"])["kernel"]
        and host["machine"][-1] == "x86_64"
        and host["machine"][0] == "Linux"
        and host["networkNamespace"] == result["applicationNetwork"]
        and host["tracerPid"] == 0
        and {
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
        <= set(host["flags"].split()),
        "CPU, tracing or network",
    )
    result.update(
        sources=count,
        inventory=guard["inventory"],
        outerReaped=closed["reaped"],
        innerJavaExit=tx[-1]["drain"]["drained"]["javaExit"],
        peer=admission["peer"]["ids"],
        observer=admission["observer"]["ids"],
        socketInode=tx[0]["identity"]["server"]["listener"]["inode"],
    )
    return result, admission, tx, runtime


# These control projections are in the pre-experiment hostcost.py at the
# independent baseline. Their source is compared byte-for-byte before use.
BASE = "22865b93cfcd8581a2d5f2508bd8713dd71df8f7"
CONFIG = "060db1ce816a256d28a878df4c169a62aeaa4d8240ab5c5cf71e6a2c349378f2"
GRAPH = "46ed73894734f7a547da00d280936d64c0e9a5209162629ac9300aab283b7f19"
RUNTIME_SOURCES = "9c9b2a73f1534aebba4ce1c3d661a4a2d18c108d31feb8ed40e650a8f47041c9"
LIB = "e96270f3ce687648df545eea49abd5a3cc6dcebb9c35b6e5c520cf86ec6bd71c"
PINS = {
    "cold": (
        "94a2bc4be9cbf486fb28e727ed05cc77b77422ae1d030e008ad4f474ef88a104",
        "73bedb5274f964c012ea6fda68f582f6a13fa8c3b74fe5b22a11fea1608f7a67",
    ),
    "changed": (
        "8bf372fd47d91336beb0e8a0e1ceb3bd482b0f6c8252d96831fe303dbc71b9f1",
        "5e30b2a1a194c287538d921afea9da760e7cb870d0dce10aaba81cb67d187c93",
    ),
}
BIN = "bazel-out/k8-fastbuild/bin/"
APP = BIN + "app/hello"
LIBRARY = BIN + "runtime/runtime"
COMPILER = BIN + "external/rattle+/rattle"
APP_KEYS = {APP + s for s in ("", ".rtb", ".tests.theorem", ".theorem", ".verdict")}
LIB_KEYS = {
    LIBRARY + s for s in (".rtb", ".rti", ".contracts", ".theorem", ".tests.theorem", ".typing")
}
ENV = {
    "HOME": "/work/guest/home",
    "PATH": "/sdk/bin:/usr/bin:/bin",
    "LANG": "C.UTF-8",
    "LC_ALL": "C.UTF-8",
    "TZ": "UTC",
}
PROVEN_ENV = {**ENV, "XDG_CACHE_HOME": "/work/guest/cache", "TMPDIR": "/work/guest/tmp"}


def command(e, name, expected, cwd="/work/module", environment=ENV):
    record = load(e["result/" + name + "/command.json"])
    for k, v in (("argv", expected), ("exit", 0), ("cwd", cwd), ("environment", environment)):
        require(record[k] == v and type(record[k]) == type(v), name + " " + k)
    require(record["elapsedNs"] == record["stopNs"] - record["startNs"] > 0, "client duration")
    return record


def generator(files, e, admission, tx):
    require(git("toolchain/cli/hello-control.json", BASE) == e["controls/edit.json"], "fixture")
    creation = command(
        e, "new", ["/sdk/bin/proven", "new", "my-api", "--json"], "/work/guest", PROVEN_ENV
    )
    require(
        load(e["result/new/stdout"])["result"] == "CREATED"
        and creation["startNs"] > admission["atNs"],
        "new",
    )
    callers = {}
    generated = {}
    sources = {}
    project = "iteration/state/guest/my-api/"
    for name, phase in (("starter", "cold"), ("edited", "changed")):
        cmd = command(
            e,
            name,
            ["/sdk/bin/proven", "openapi", "--check", "--json"],
            "/work/guest/my-api",
            PROVEN_ENV,
        )
        window = load(e["result/" + phase + "/window.json"])
        if name == "starter":
            require(
                creation["stopNs"] < cmd["startNs"] and window["observedSaveNs"] is None,
                "starter ordering",
            )
        else:
            require(
                load(e["result/cold/window.json"])["stopNs"]
                < window["observedSaveNs"]
                < cmd["startNs"],
                "save ordering",
            )
        require(
            cmd["stopNs"] < window["afterGenerateNs"] < tx[0 if phase == "cold" else 2]["sentNs"],
            "generation ordering",
        )
        report = load(e["result/" + name + "/stdout"])
        require(
            report["command"] == "openapi"
            and report["result"] == "MATCH"
            and report["exit"] == 0
            and report["data"]["checked"] is True
            and report["data"]["file"] == "out/" + report["runId"] + "/openapi.json",
            "OpenAPI",
        )
        root = project + "out/" + report["runId"] + "/"
        for row in report["artifacts"]:
            same(sha(files[root + row["path"]]), row["sha256"])

        def subset(component, root=root):
            path = root + component + "/"
            return {k[len(path) :]: sha(data) for k, data in files.items() if k.startswith(path)}

        source_map = files[root + "sources.json"]
        require(source_map == files[root + "generated/sources.json"], "changed source map")
        assembly = unique((a["source"]["path"], a) for a in load(source_map)["assembly"])
        same(
            sorted(assembly),
            sorted(
                (
                    "tests/caller.rt",
                    "proofs/Lib.antt",
                    "specs/Contract.antt",
                    "specs/Witnesses.antt",
                    "state/EmptyState.rt",
                )
            ),
        )
        for key, row in assembly.items():
            src, dest = row["source"], row["generated"]
            raw = files[root + "source/" + key]
            assembled = files[root + "generated/" + dest["path"]].splitlines(keepends=True)
            require(
                sha(raw) == row["sha256"]
                and src["column"]
                == src["endColumn"]
                == dest["column"]
                == dest["endColumn"]
                == src["line"]
                == 1
                and src["endLine"] == len(raw.splitlines()) + 1
                and raw == b"".join(assembled[dest["line"] - 1 : dest["endLine"] - 1]),
                "source assembly " + key,
            )
        caller = assembly["tests/caller.rt"]
        same(caller["generated"]["path"], "app/src/witnesses.rt")
        callers[phase] = caller["sha256"]
        sources[name] = subset("source")
        generated[phase] = subset("generated/app")
        same(generated[phase], load(e["result/" + name + "/files.json"]))
        require(
            digest(generated[phase]) == PINS[phase][0] == window["sourcesSha256"],
            "generated source identity",
        )
    changes = load(e["controls/edit.json"])["edit"]
    same(
        sorted(changes),
        sorted(
            k
            for k in set(sources["starter"]) | set(sources["edited"])
            if sources["starter"].get(k) != sources["edited"].get(k)
        ),
    )
    for path, change in changes.items():
        same(sources["starter"][path], change["before"])
        same(sources["edited"][path], sha(change["text"].encode()))
        same(sha(files[project + path]), sources["edited"][path])
    return generated, sorted(changes), callers


def client(e, tx):
    events = {}
    seen = set()
    active = tx[0]["identity"]["server"]
    previous = 0
    for t in tx:
        phase = t["name"]
        root = "result/" + phase + "/"
        dest = "/result/" + phase + "/"
        require(
            sha(e[root + "command.json"]) == t["commandSha256"] and e[root + "stdout"] == b"",
            "transport command or output",
        )
        prefix = ["/sdk/bin/bazel", "--nosystem_rc", "--nohome_rc"]
        if phase == "shutdown":
            cmd = command(e, phase, prefix + ["shutdown"])
        else:
            graph = phase.endswith("-graph")
            raw = e[root + "events.jsonl"]
            require(t["eventsSha256"] == sha(raw), "transport BEP")
            records = [load(line) for line in raw.splitlines()]
            (start,) = [row["started"] for row in records if "started" in row]
            (finish,) = [row["finished"] for row in records if "finished" in row]
            (canonical,) = [
                row["structuredCommandLine"]
                for row in records
                if row.get("structuredCommandLine", {}).get("commandLineLabel") == "canonical"
            ]
            token = start["uuid"]
            require(
                str(uuid.UUID(token)) == token
                and uuid.UUID(token).version == 4
                and token not in seen,
                "invocation",
            )
            seen.add(token)
            mode = "aquery" if graph else "build"
            target = "deps(//app:hello)" if graph else "//app:hello"
            base = [
                *prefix,
                mode,
                "--define",
                "checked=off",
                "--lockfile_mode=error",
                "--jobs=4",
                "--spawn_strategy=sandboxed",
                "--invocation_id=" + token,
                "--build_event_json_file=" + dest + "events.jsonl",
                "--disk_cache=/work/cache",
            ]
            suffix = (
                [
                    "--include_commandline",
                    "--include_param_files",
                    "--output=jsonproto",
                    "--output_file=" + dest + "program.json",
                ]
                if graph
                else ["--execution_log_json_file=" + dest + "spawns.json", "--noexecution_log_sort"]
            )
            cmd = command(e, phase, [*base, *suffix, target])
            require(
                start["workingDirectory"] == start["workspaceDirectory"] == cmd["cwd"]
                and start["buildToolVersion"] == "9.3.1"
                and start["command"] == mode
                and start["serverPid"] == str(active["pid"])
                and finish["exitCode"] == {"name": "SUCCESS"}
                and finish["overallSuccess"] is True,
                "BEP identity",
            )
            sections = unique((r["sectionLabel"], r) for r in canonical["sections"])
            same(sections["command"]["chunkList"]["chunk"], [mode])
            same(sections["residual"]["chunkList"]["chunk"], [target])
            options = defaultdict(list)
            for data in sections["command options"]["optionList"]["option"]:
                options[data["optionName"]].append(data.get("optionValue"))
            required = {
                "invocation_id": token,
                "lockfile_mode": "error",
                "jobs": "4",
                "repository_disable_download": "1",
                "sandbox_default_allow_network": "false",
                "incompatible_strict_action_env": "1",
                "spawn_strategy": "sandboxed",
                "disk_cache": "/work/cache",
                "build_event_json_file": dest + "events.jsonl",
            }
            if graph:
                required.update(
                    output="jsonproto",
                    include_param_files="1",
                    include_commandline="1",
                    output_file=dest + "program.json",
                )
            else:
                required.update(
                    execution_log_json_file=dest + "spawns.json", execution_log_sort="0"
                )
            require(
                set(options["define"]) == {"checked=off"}
                and not {"remote_cache", "remote_executor", "output_groups"} & set(options),
                "unexpected options",
            )
            for key, expected in required.items():
                require(options[key] == [expected], "BEP " + key)
            published = None
            if not graph:
                (target_row,) = [r for r in records if "completed" in r]
                same(
                    target_row["id"]["targetCompleted"],
                    {"label": target, "configuration": {"id": CONFIG}},
                )
                same(
                    target_row["completed"],
                    {
                        "success": True,
                        "outputGroup": [{"name": "default", "fileSets": [{"id": "0"}]}],
                    },
                )
                (named,) = [
                    r["namedSetOfFiles"] for r in records if r["id"].get("namedSet") == {"id": "0"}
                ]
                (file,) = named["files"]
                require(
                    "/".join(file["pathPrefix"] + [file["name"]]) == APP
                    and file["uri"].endswith("/execroot/_main/" + APP),
                    "BEP publication",
                )
                published = pin(file["digest"])
            lo, hi = int(start["startTimeMillis"]), int(finish["finishTimeMillis"])
            require(previous < lo <= hi, "BEP order")
            previous = hi
            meta = {
                "pid": active["pid"],
                "uuid": token,
                "startMs": lo,
                "stopMs": hi,
                "elapsedNs": cmd["elapsedNs"],
                "externalMinusBepNs": cmd["elapsedNs"] - (hi - lo) * 1000000,
                "clientStartupMs": int(options["startup_time"][0]),
                "commandWaitMs": int(options["command_wait_time"][0]),
                "timing": [
                    r["buildMetrics"].get("timingMetrics", {})
                    for r in records
                    if "buildMetrics" in r
                ],
            }
            events[phase] = (meta, published)
        require(
            t["sentNs"] <= cmd["startNs"] < cmd["stopNs"] <= t["receivedNs"], "client time ordering"
        )
    return events


def graph(raw, summary):
    data = load(raw)
    indices = {
        k: unique((row["id"], row) for row in data[k])
        for k in ("pathFragments", "artifacts", "depSetOfFiles", "targets", "configuration")
    }

    @cache
    def path(i):
        rec = indices["pathFragments"][i]
        return path(rec["parentId"]) + "/" + rec["label"] if rec.get("parentId") else rec["label"]

    @cache
    def expand(i):
        row = indices["depSetOfFiles"][i]
        result = set(row.get("directArtifactIds", []))
        for dep in row.get("transitiveDepSetIds", []):
            result.update(expand(dep))
        return result

    def names(ids):
        return unique(
            (path(item["pathFragmentId"]), item.get("isTreeArtifact", False))
            for item in (indices["artifacts"][n] for n in ids)
        )

    plans = {}
    params = []
    for action in data["actions"]:
        owner = indices["targets"][action["targetId"]]["label"]
        mnemonic = action["mnemonic"]
        if action.get("paramFiles"):
            params.append([owner, mnemonic, action["paramFiles"]])
        if not mnemonic.startswith("Rattle"):
            continue
        (name,) = names([action["primaryOutputId"]])
        require(
            name not in plans
            and indices["configuration"][action["configurationId"]]["checksum"] == CONFIG
            and not action.get("paramFiles"),
            "action graph ownership",
        )
        incoming = set()
        for i in action.get("inputDepSetIds", []):
            incoming.update(expand(i))
        plans[name] = {
            "label": owner,
            "mnemonic": mnemonic,
            "key": action["actionKey"],
            "args": action["arguments"],
            "env": action.get("environmentVariables", []),
            "platform": action["executionPlatform"],
            "properties": sorted(action.get("executionInfo", []), key=lambda p: p["key"]),
            "inputs": names(incoming),
            "outputs": names(action["outputIds"]),
        }
    require(
        len(data["actions"]) == 749
        and len(params) == 3
        and len(plans) == 194
        and digest([plans, sorted(params, key=digest)]) == GRAPH,
        "foreign graph",
    )
    same(
        summary,
        {
            "actions": len(data["actions"]),
            "paramFiles": len(params),
            "proofPlans": len(plans),
            "proofsAndParamsSha256": GRAPH,
            "sha256": sha(raw),
        },
    )
    return plans


def spawns(raw):
    decoder = json.JSONDecoder(object_pairs_hook=unique, parse_constant=invalid)
    text = raw.decode()
    cursor = 0
    while cursor < len(text):
        if text[cursor].isspace():
            cursor += 1
            continue
        row, cursor = decoder.raw_decode(text, cursor)
        yield row


def artifacts(rows, expected):
    require(
        all(
            row["digest"]["hashFunctionName"] == "SHA-256" and not row.get("symlinkTargetPath")
            for row in rows
        ),
        "non-hashable file",
    )
    values = unique((r["path"], pin(r["digest"]["hash"])) for r in rows)
    files = {key for key, tree in expected.items() if not tree}
    trees = tuple(key + "/" for key, tree in expected.items() if tree)
    require(
        files <= values.keys() and all(path.startswith(trees) for path in values.keys() - files),
        "unbound tree member",
    )
    return values


def union(intervals):
    elapsed = 0
    end = 0
    for start, stop in sorted(intervals):
        elapsed += max(0, stop - max(start, end))
        end = max(stop, end)
    return elapsed * 1_000_000


def execute(e, phase, events, generated, runtime, tx, library):
    cold = phase == "cold"
    root = "result/" + phase + "/"
    win = load(e[root + "window.json"])
    query = events[phase + "-graph"][0]
    build, published = events[phase]
    same(win["query"], query)
    same(win["build"], build)
    live = tx[0]["identity"]["server"]
    same(
        win["server"],
        {"pid": live["pid"], "started": str(live["task"]["start"]), "exeSha256": JAVA},
    )
    require(
        win["cold"] is cold
        and win["directQueryFile"] is True
        and win["sortedLog"] is False
        and win["releaseCredit"] is False
        and win["runtimeOrigin"] == "cold"
        and win["runtimeSourcesSha256"] == digest(runtime) == RUNTIME_SOURCES,
        "window metadata",
    )
    require(
        win["generation"] == ("starter" if cold else "edited")
        and tx[1 if cold else 3]["identity"]["atNs"]
        < win["stopNs"]
        < tx[2 if cold else 4]["sentNs"],
        "window coverage",
    )
    plans = graph(e["result/" + phase + "-graph/program.json"], win["graph"])
    expected = APP_KEYS | LIB_KEYS if cold else APP_KEYS
    windows = {}
    records = {}
    labels = {}
    upstream = 0
    used = set()
    for row in spawns(e[root + "spawns.json"]):
        same(row["exitCode"], 0)
        require(row["status"] == "", "spawn status")
        if row["targetLabel"].startswith("@@"):
            require(
                cold
                and row["runner"] == "disk cache hit"
                and row["cacheHit"] is True
                and all(p.startswith(BIN + "external/") for p in row["listedOutputs"]),
                "unexpected external",
            )
            upstream += 1
            continue
        (key,) = expected.intersection(row["listedOutputs"])
        plan = plans[key]
        require(
            key not in records
            and row["runner"] == "processwrapper-sandbox"
            and row["cacheHit"] is False
            and row["targetLabel"] == plan["label"]
            and row["mnemonic"] == plan["mnemonic"]
            and row["commandArgs"] == plan["args"]
            and sorted(row["listedOutputs"]) == sorted(plan["outputs"]),
            "spawn does not match planned action",
        )
        same(
            unique((v["name"], v["value"]) for v in row["environmentVariables"]),
            unique((v["key"], v.get("value", "")) for v in plan["env"]),
        )
        incoming = artifacts(row["inputs"], plan["inputs"])
        outgoing = artifacts(row["actualOutputs"], plan["outputs"])
        if key != APP:
            require(
                row["commandArgs"][0] == COMPILER and incoming[COMPILER] == RATTLE,
                "compiler changed",
            )
        if key in (APP + ".rtb", APP + ".theorem", APP + ".tests.theorem"):
            same(incoming["app/src/witnesses.rt"], generated["src/witnesses.rt"])
        for path, value in incoming.items():
            if path.startswith("app/"):
                same(value, generated[path[4:]])
                used.add(path[4:])
            if path.startswith("runtime/"):
                same(value, runtime[path[8:]])
        records[key] = {
            "inputs": digest(incoming),
            "outputs": digest(outgoing),
            "primary": outgoing[key],
            "products": {
                path: outgoing[path] for path, is_tree in plan["outputs"].items() if not is_tree
            },
            "consumed": {
                path: value for path, value in incoming.items() if path.startswith((APP, LIBRARY))
            },
        }
        labels[key] = row["mnemonic"]
        metrics = row["metrics"]
        stamp = datetime.fromisoformat(metrics["startTime"])
        require(
            stamp.tzinfo is not None and metrics["executionWallTime"].endswith("s"), "missing clock"
        )
        begin = round(stamp.timestamp() * 1000)
        end = begin + round(float(metrics["executionWallTime"][:-1]) * 1000)
        require(build["startMs"] <= begin <= end <= build["stopMs"] + 1, "spawn window")
        windows[key] = [begin, end]
    require(
        set(records) == expected and used == set(generated) - {"BUILD.bazel"},
        "action or generated file coverage",
    )
    same(win["windowsMs"], windows)
    program = {k: records[k] for k in APP_KEYS}
    same(win["program"], program)
    require(digest(program) == PINS[phase][1], "unrelated app bytes")
    if cold:
        library = {k: records[k] for k in LIB_KEYS}
        same(win["runtime"], library)
        require(digest(library) == LIB, "unrelated runtime")
    else:
        require(win["runtime"] is None and digest(library) == LIB, "foreign warm runtime")
    owners = unique(
        (path, (key, value))
        for key, node in (library | program).items()
        for path, value in node["products"].items()
    )
    for key, node in records.items():
        for path, value in node["consumed"].items():
            producer, original = owners[path]
            require(
                value == original
                and (
                    (not cold and producer in LIB_KEYS)
                    or windows[producer][1] <= windows[key][0] + 1
                ),
                "broken dependency",
            )
    verdict = program[APP + ".verdict"]
    same(
        verdict["consumed"],
        {
            k: (program | library)[k]["primary"]
            for k in (APP + ".rtb", APP + ".theorem", LIBRARY + ".rtb", LIBRARY + ".typing")
        },
    )
    same(program[APP]["consumed"], {APP + ".verdict": verdict["primary"]})
    require(program[APP]["primary"] == verdict["primary"] == published, "publication mismatch")
    elapsed = win["stopNs"] - win["afterGenerateNs"]
    since_save = None if cold else win["stopNs"] - win["observedSaveNs"]
    all_ns = union(windows.values())
    compiler_ns = union(it for key, it in windows.items() if key != APP)
    pair = build["elapsedNs"] + query["elapsedNs"]
    require(
        0 < compiler_ns <= all_ns <= build["elapsedNs"] and elapsed >= pair,
        "inconsistent elapsed times",
    )
    for field, value in {
        "externalNs": elapsed,
        "sinceSaveNs": since_save,
        "allSpawnUnionNs": all_ns,
        "compilerSpawnUnionNs": compiler_ns,
        "buildOutsideSpawnsNs": build["elapsedNs"] - all_ns,
        "queryPlusBuildOutsideCompilerNs": pair - compiler_ns,
        "queryPlusBuildOutsideSpawnsNs": pair - all_ns,
        "preparationAndReviewNs": elapsed - pair,
        "afterGenerateOutsideCompilerNs": elapsed - compiler_ns,
        "sinceSaveOutsideCompilerNs": None if cold else since_save - compiler_ns,
    }.items():
        same(win[field], value)
    return {
        "graph": win["graph"],
        "upstreamDiskHits": upstream,
        "freshProgramActions": len(program),
        "freshRuntimeActions": len(LIB_KEYS) if cold else 0,
        "actions": {k[len(BIN) :]: v for k, v in labels.items()},
        "sourcesSha256": digest(generated),
        "actionRecordSha256": digest(program),
        "runtimeRecordSha256": digest(library),
        "verdictAndPublicationSha256": published,
        "theoremSha256": program[APP + ".theorem"]["primary"],
        "testTheoremSha256": program[APP + ".tests.theorem"]["primary"],
        "invocations": [query["uuid"], build["uuid"]],
        "elapsedAfterGenerationNs": elapsed,
        "sinceSaveNs": since_save,
        "compilerSpawnUnionNs": compiler_ns,
        "queryElapsedNs": query["elapsedNs"],
        "buildElapsedNs": build["elapsedNs"],
        "externalNs": elapsed,
    }, library


def replay(folder):
    files = archive(folder)
    e = {n[len(PREFIX) :]: v for n, v in files.items() if n.startswith(PREFIX)}
    controls = git(TI + "hostcost.py", BASE)
    require(
        controls == e["engineering/" + TI + "hostcost.py"]
        and all(
            token.encode() in controls
            for token in (CONFIG, GRAPH, RUNTIME_SOURCES, LIB, *PINS["cold"], *PINS["changed"])
        ),
        "independent controls",
    )
    result, admission, tx, runtime = handoff(e)
    generated, changes, callers = generator(files, e, admission, tx)
    events = client(e, tx)
    cold, library = execute(e, "cold", events, generated["cold"], runtime, tx, None)
    warm, _ = execute(e, "changed", events, generated["changed"], runtime, tx, library)
    require(
        cold["verdictAndPublicationSha256"] != warm["verdictAndPublicationSha256"],
        "unchanged publication",
    )
    summary = load(e["result/findings.json"])
    same(
        summary,
        {
            "format": result["format"],
            "releaseCredit": False,
            "commands": list(STEPS),
            "cold": cold["externalNs"],
            "changed": warm["sinceSaveNs"],
            "server": load(e["result/cold/window.json"])["server"],
            "planSha256": result["planSha256"],
        },
    )
    return {
        "capture": {
            "run": RUN,
            "artifact": ARTIFACT,
            "controller": CONTROLLER,
            "controlSource": BASE,
            "zipSha256": ZIP,
            "tarZstSha256": TAR,
            "membersInManifest": len(files),
        },
        "transition": result,
        "editedFiles": changes,
        "callerSourceSha256": callers,
        "cold": cold,
        "changed": warm,
        "releaseCredit": False,
    }


if __name__ == "__main__":
    if len(sys.argv) > 2:
        REPO = Path(sys.argv[2])
    print(
        json.dumps(
            replay(Path(sys.argv[1]) if len(sys.argv) > 1 else DATA), indent=2, sort_keys=True
        )
    )
