"""Read-only post-run consistency checks for the disposable witness study."""

import hashlib
import json
import re
import stat
import sys
import uuid
from pathlib import Path

sys.path.insert(0, "/tools")
import hostcost as h
import probe as p
from probes import digest, local, parse, require, sha

RESULT = Path("/result")
BINARY = h.APP
THEOREM = BINARY + ".theorem"
TESTS = BINARY + ".tests.theorem"
VERDICT = BINARY + ".verdict"
CORE = h.PROGRAM | {BINARY + ".rtg"}
ORDER = ("original-1", "ordinary-1", "original-2", "ordinary-2", "original-3", "ordinary-3")
GRAPH = "3fdade149357e464d908db93d754a25876151be60fac1fb5a38a91bf6ac406e7"
SDK_INDEX = "51df4f7cd4a32ddf1922e5912d1e3409038ef753669b310d3d10411bee955cfe"
JDK = "89686531da3a4b84b66ced22d0642c930bc113a8ba70453bdffa452faa14eedf"
ORDINARY = "eacc1a1e186b3487f7826b493e618a46ca925754e9711117cd69282e655ae2aa"
ARGS = ["/sdk/bin/bazel", "--nosystem_rc", "--nohome_rc"]
PROVEN = ["/sdk/bin/proven", "openapi", "--check", "--json"]


def regular(path, maximum=128 << 20):
    m = path.lstat()
    require(
        stat.S_ISREG(m.st_mode)
        and path.resolve(strict=True) == path
        and m.st_nlink == 1
        and m.st_size <= maximum,
        "unbounded or aliased " + str(path),
    )
    return m


def document(path):
    regular(path)
    return parse(path.read_bytes())


def checked(command, argv, env, cwd, since):
    require(
        command["argv"] == argv
        and command["cwd"] == cwd
        and command["environment"] == env
        and type(command["exit"]) is int
        and command["exit"] == 0
        and since <= command["startNs"] < command["stopNs"]
        and command["elapsedNs"] == command["stopNs"] - command["startNs"],
        "substituted command",
    )
    return command["stopNs"]


def invocation(name, seen, since, query, *, sorted_log=False):
    mode = "aquery" if query else "build"
    folder = RESULT / (name + "-graph" if query else name)
    cmd = document(folder / "command.json")
    regular(folder / "events.jsonl")
    regular(folder / "stderr")
    regular(folder / "stdout")
    [identifier] = [x.split("=", 1)[1] for x in cmd["argv"] if x.startswith("--invocation_id=")]
    token = uuid.UUID(identifier)
    require(
        identifier not in seen and str(token) == identifier and token.version == 4,
        "repeated invocation",
    )
    seen.add(identifier)
    words = [
        *ARGS,
        mode,
        "--define",
        "checked=off",
        "--lockfile_mode=error",
        "--jobs=4",
        "--spawn_strategy=sandboxed",
        "--invocation_id=" + identifier,
        f"--build_event_json_file={folder}/events.jsonl",
        "--disk_cache=/work/cache",
    ]
    if query:
        words.extend(
            [
                "--include_commandline",
                "--include_param_files",
                "--output=jsonproto",
                f"--output_file={folder}/program.json",
                "deps(//app:hello)",
            ]
        )
    else:
        words.append(f"--execution_log_json_file={folder}/spawns.json")
        if not sorted_log:
            words.append("--noexecution_log_sort")
        words.append("//app:hello")
    stop = checked(cmd, words, p.ENV, "/work/module", since)
    report = h.events(folder, mode, identifier, cmd, "//app:hello", name == "cold", sorted_log)
    return folder, report, stop


def query_build(name, seen, since, *, sorted_log=False):
    graph, q, stop = invocation(name, seen, since, True)
    raw = graph / "program.json"
    regular(raw, 8 << 20)
    require(sha(raw) == GRAPH and (graph / "stdout").stat().st_size == 0, "different graph")
    plan, info = h.plan(raw.read_bytes())
    folder, b, stop = invocation(name, seen, stop, False, sorted_log=sorted_log)
    regular(folder / "spawns.json")
    summary = document(folder / "window.json")
    require(
        summary["releaseCredit"] is False
        and summary["query"] == q
        and summary["build"] == b
        and summary["graph"] == {**info, "sha256": GRAPH}
        and q["pid"] == b["pid"] == summary["server"]["pid"]
        and summary["server"]["exeSha256"] == JDK
        and q["stopMs"] <= b["startMs"],
        "command, clock or daemon drift",
    )
    return folder, summary, plan, stop


def generation(name, since):
    folder = RESULT / name
    regular(folder / "stdout")
    regular(folder / "stderr")
    command = document(folder / "command.json")
    first = name == "new"
    words = ["/sdk/bin/proven", "new", "my-api", "--json"] if first else PROVEN
    clock = checked(
        command,
        words,
        {**p.ENV, "TMPDIR": "/work/guest/tmp", "XDG_CACHE_HOME": "/work/guest/cache"},
        "/work/guest" if first else "/work/guest/my-api",
        since,
    )
    if not first:
        sources = document(folder / "files.json")
        require(
            digest(sources) == (h.STARTER if name == "starter" else h.EDITED)[0], "generation drift"
        )
    return clock


def check_sources(name, reference, ordinary):
    meta = document(RESULT / (name + "-inputs.json"))
    generated = document(RESULT / ("generate-" + name) / "files.json")
    require(
        meta["releaseCredit"] is False
        and meta["original"] == generated
        and digest(generated) == h.EDITED[0]
        and digest(meta["actual"]) == (ORDINARY if ordinary else h.EDITED[0]),
        "substituted source roster",
    )
    source = RESULT / ("source-" + name)
    require(
        source.resolve(strict=True) == source
        and all(
            not child.is_symlink() and (child.is_file() or child.is_dir())
            for child in source.rglob("*")
        ),
        "unexpected source link",
    )
    require(set(p.files(source)) == set(generated), "unexpected files")
    for rel, key in generated.items():
        path = local(source, rel)
        original = local(reference, rel)
        regular(path, 1 << 20)
        regular(original, 1 << 20)
        require(sha(original) == key, "different original file")
        before = original.read_bytes()
        if rel == "src/witnesses.rt":
            prefix = b"use crate::*;\n\n"
            require(
                before.startswith(prefix)
                and hashlib.sha256(before[len(prefix) :]).hexdigest() == meta["callerSha256"],
                "different caller",
            )
        if ordinary:
            if rel == "src/witnesses.rt":
                before = before.replace(
                    b"#[test]\nfn response()", b"#[never_panics]\npub fn response()"
                )
            if rel == "src/main.rt":
                before = before.replace(b"#[cfg(test)]\nmod witnesses;", b"mod witnesses;")
        require(
            path.read_bytes() == before and sha(path) == meta["actual"][rel],
            "unexpected source edit",
        )
    require(
        digest(document(RESULT / (name + "-index.json"))) == SDK_INDEX,
        "different action cache mappings",
    )
    return source


def entries(files):
    result = {}
    for item in files:
        key = item["path"]
        data = item["digest"]
        pin, n = data["hash"], int(data["sizeBytes"])
        require(
            0 <= n <= 1 << 30
            and re.fullmatch("[a-f0-9]{64}", pin)
            and item
            == {
                "path": key,
                "digest": {"hash": pin, "sizeBytes": str(n), "hashFunctionName": "SHA-256"},
                "isTool": key == h.COMPILER,
                "symlinkTargetPath": "",
            }
            and key not in result
            and Path(key).as_posix() == key
            and not key.startswith("/")
            and ".." not in Path(key).parts,
            "foreign artifact",
        )
        result[key] = (pin, n)
    return result


def summarize(rows, plan, source, runtime):
    expected = set(h.PROGRAM)
    current, products, inputs, windows = {}, {}, {}, {}
    for row in rows:
        [key] = expected.intersection(row["listedOutputs"])
        expected.remove(key)
        node = plan[key]
        require(
            row["runner"] == "processwrapper-sandbox"
            and row["cacheHit"] is False
            and row["exitCode"] == 0
            and type(row["exitCode"]) is int
            and row["status"] == ""
            and row["commandArgs"] == node["args"]
            and row["mnemonic"] == node["mnemonic"]
            and row["targetLabel"] == node["label"]
            and sorted(row["listedOutputs"]) == sorted(node["outputs"])
            and row["environmentVariables"]
            == [{"name": e["key"], "value": e["value"]} for e in node["env"]],
            "unexpected spawn",
        )
        got = entries(row["inputs"])
        made = entries(row["actualOutputs"])
        require(key == BINARY or got[h.COMPILER][0] == p.COMPILER, "unapproved compiler")
        for path, pair in made.items():
            require(
                path not in products
                and (
                    path in node["outputs"]
                    and not node["outputs"][path]
                    or key + ".cache" in node["outputs"]
                    and path.startswith(key + ".cache/")
                ),
                "unexpected output",
            )
            products[path] = pair
        inputs[key] = got
        current[key] = {
            "inputs": digest({k: v[0] for k, v in got.items()}),
            "outputs": digest({k: v[0] for k, v in made.items()}),
            "primary": made[key][0],
            "consumed": {k: v[0] for k, v in got.items() if k.startswith((h.RUNTIME, BINARY))},
            "products": {k: made[k][0] for k, is_tree in node["outputs"].items() if not is_tree},
        }
        windows[key] = h.window(row)
    require(
        not expected and products[BINARY] == products[VERDICT],
        "missing proof or foreign publication",
    )
    h.join(current, runtime, windows, False)
    invariant = {}
    for label, items in inputs.items():
        other = {}
        for path, pair in items.items():
            if path.startswith("app/"):
                real = local(source, path[4:])
                require(pair == (sha(real), regular(real).st_size), "wrong generated input")
                other[path] = "source"
            elif path.startswith(BINARY):
                require(pair == products[path], "unrelated proof or publication")
                other[path] = "current"
            else:
                other[path] = pair
        invariant[label] = digest(other)
    return current, products, windows, digest(invariant)


def binaries(folder, products):
    saved = {}
    target = folder / "products"
    require(
        {x.name for x in target.iterdir()} == {Path(k).name for k in CORE}, "wrong saved products"
    )
    for path in CORE:
        name = Path(path).name
        file = target / name
        info = regular(file, 64 << 20)
        require(
            not info.st_mode & 0o111 and products[path] == (sha(file), info.st_size),
            "product mismatch",
        )
        if path in (BINARY, VERDICT):
            with file.open("rb") as stream:
                header = stream.read(20)
            require(
                header[:7] == b"\x7fELF\x02\x01\x01"
                and header[16:18] in (b"\x02\0", b"\x03\0")
                and header[18:20] == b">\0",
                "foreign executable",
            )
        saved[name] = {"sha256": sha(file), "bytes": info.st_size}
    return saved


def review():
    host = document(RESULT / "host.json")
    require(
        host["machine"][-1] == "x86_64"
        and host["clock"] == "CLOCK_MONOTONIC"
        and host["interfaces"] == [[1, "lo"]]
        and type(host["tracerPid"]) is int
        and host["tracerPid"] == 0
        and "avx2" in host["flags"].split(),
        "unsupported guest",
    )
    findings = document(RESULT / "findings.json")
    require(
        findings["releaseCredit"] is False
        and findings["failed"] == []
        and tuple(findings.get("order", ())) == ORDER
        and len(findings["samples"]) == len(ORDER),
        "truncated run",
    )
    seen = set()
    clock = generation("starter", generation("new", 0))
    cold, base, plan, clock = query_build("cold", seen, clock)
    current, runtime, windows = h.check_actions(
        cold / "spawns.json", plan, h.STARTER[1], True, p.COMPILER
    )
    h.join(current, runtime, windows, True)
    require(
        current == base["program"] and runtime == base["runtime"] and windows == base["windowsMs"],
        "wrong baseline",
    )
    reference = RESULT / "source-original-1"
    output = []
    fixed = None
    for name in ORDER:
        ordinary = name.startswith("ordinary")
        clock = generation("generate-" + name, clock)
        app = check_sources(name, reference, ordinary)
        folder, summary, plan, clock = query_build(name, seen, clock)
        current, products, windows, shape = summarize(
            h.spawns(folder / "spawns.json"), plan, app, runtime
        )
        if fixed is None:
            fixed = shape
        require(
            shape == fixed and (ordinary or digest(current) == h.EDITED[1]),
            "different action scope or edited control",
        )
        saved = binaries(folder, products)
        duration = {k: hi - lo for k, (lo, hi) in windows.items()}
        overlap = max(
            0,
            min(windows[THEOREM][1], windows[TESTS][1])
            - max(windows[THEOREM][0], windows[TESTS][0]),
        )
        build = summary["build"]
        require(
            summary["name"] == name
            and summary["ordinary"] is ordinary
            and summary == findings["samples"][len(output)]
            and summary["products"] == saved
            and summary["program"] == current
            and summary["server"] == base["server"]
            and summary["sourcesSha256"] == digest(p.files(app))
            and summary["windowsMs"] == windows
            and summary["durationMs"] == duration
            and summary["proofOverlapMs"] == overlap
            and summary["spawnsSha256"] == sha(folder / "spawns.json")
            and summary["eventsSha256"] == sha(folder / "events.jsonl")
            and summary["spawnUnionMs"] == h.union(windows.values())
            and all(
                build["startMs"] <= lo <= hi <= build["stopMs"] + 1 for lo, hi in windows.values()
            ),
            "inconsistent recorded measurement",
        )
        output.append(
            {
                "name": name,
                "graphNs": summary["query"]["elapsedNs"],
                "buildNs": build["elapsedNs"],
                "theoremMs": duration[THEOREM],
                "testsMs": duration[TESTS],
                "verdictMs": duration[VERDICT],
                "overlapMs": overlap,
                "testsBytes": products[TESTS][1],
                "elfSha256": products[BINARY][0],
                "programSha256": digest(current),
            }
        )
    require(
        len(seen) == 14
        and all(len({x["programSha256"] for x in output[index::2]}) == 1 for index in (0, 1)),
        "replayed invocation or inconsistent results",
    )
    pairwise = [
        {
            "original": a["name"],
            "ordinary": b["name"],
            "equal": {key: a["products"][key] == b["products"][key] for key in a["products"]},
        }
        for a, b in zip(findings["samples"][::2], findings["samples"][1::2], strict=True)
    ]
    require(
        pairwise == findings["pairwise"]
        and findings["repeatable"] == {"original": True, "ordinary": True},
        "different equality summary",
    )
    return {
        "releaseCredit": False,
        "cpu": host["model"],
        "available": host["available"],
        "server": base["server"],
        "scopeSha256": fixed,
        "observations": output,
        "pairwise": pairwise,
    }


if __name__ == "__main__":
    print(json.dumps(review(), sort_keys=True, indent=2))
