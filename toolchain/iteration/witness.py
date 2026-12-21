"""One disposable, unsigned Hello comparison. Never issue an application result."""

import os
import shutil
import stat
from pathlib import Path

import hostcost as h
from probes import digest, local, native, parse, replace, require, sha

# Raw graph and scope from 50864639562, result/direct{,-graph}. The program
# preimage is also fixed by hostcost.EDITED and the unchanged release fixture.
GRAPH = "3fdade149357e464d908db93d754a25876151be60fac1fb5a38a91bf6ac406e7"
INPUTS = "80e19534facf8376ce318a7041ffb33a99329681771324c6fb604bd9e5018c85"
PROJECTED = "eacc1a1e186b3487f7826b493e618a46ca925754e9711117cd69282e655ae2aa"
JAVA = "89686531da3a4b84b66ced22d0642c930bc113a8ba70453bdffa452faa14eedf"
ORDER = ("original-1", "ordinary-1", "original-2", "ordinary-2", "original-3", "ordinary-3")
MAIN = "src/main.rt"
WITNESS = "src/witnesses.rt"
EDITS = {
    MAIN: (b"#[cfg(test)]\nmod witnesses;\n\n", b"mod witnesses;\n\n"),
    WITNESS: (b"#[test]\nfn response() {", b"#[never_panics]\npub fn response() {"),
}
APP = h.APP
TESTS = APP + ".tests.theorem"
THEOREM = APP + ".theorem"
VERDICT = APP + ".verdict"
CORE = h.PROGRAM | {APP + ".rtg"}
CACHE = tuple(k + ".cache/" for k in (TESTS, THEOREM, VERDICT))


def generate(p, name, ordinary):
    p.generate("generate-" + name)
    root = p.MODULE / "app"
    original = p.files(root)
    require(digest(original) == h.EDITED[0], "unexpected edited application")
    caller = local(p.APP, "tests/caller.rt")
    require(
        local(root, WITNESS).read_bytes() == b"use crate::*;\n\n" + caller.read_bytes(),
        "different generated caller",
    )
    if ordinary:
        for component, (before, after) in EDITS.items():
            path = local(root, component)
            data = path.read_bytes()
            require(data.count(before) == 1, "wrong witness preimage")
            replace(path, data.replace(before, after))
    found = p.files(root)
    require(digest(found) == (PROJECTED if ordinary else h.EDITED[0]), "unexpected projection")
    archived = p.RESULT / ("source-" + name)
    shutil.copytree(root, archived, copy_function=shutil.copyfile)
    require(p.files(archived) == found, "source copy drift")
    p.record(
        p.RESULT / (name + "-inputs.json"),
        {
            "original": original,
            "actual": found,
            "callerSha256": sha(caller),
            "releaseCredit": False,
        },
    )
    return found


def reset(p, name):
    """As in hostcost.measure, detach application outputs and all disk action mappings."""
    root = h.root_of(p)
    app = root / h.BIN / "app"
    index, seed = Path("/work/cache/ac"), Path("/sdk/lib/upstream-cache/ac")
    for folder, label in ((app, "before-"), (index, "index-")):
        old = p.GUEST / (label + name)
        require(
            folder.resolve(strict=True) == folder and folder.is_dir() and not os.path.lexists(old),
            "unexpected previous tree",
        )
        folder.rename(old)
    shutil.copytree(seed, index, copy_function=shutil.copyfile)
    for folder in [index, *index.iterdir()]:
        require(folder.is_dir() and not folder.is_symlink(), "invalid index directory")
        folder.chmod(0o700)
    measured = p.files(index)
    require(measured and measured == p.files(seed), "foreign upstream action index")
    p.record(p.RESULT / (name + "-index.json"), measured)
    return app


def inventory(entries):
    files = h.unique((item["path"], item["digest"]["hash"]) for item in entries)
    for item in entries:
        path, meta = item["path"], item["digest"]
        require(
            meta["hashFunctionName"] == "SHA-256"
            and item["symlinkTargetPath"] == ""
            and item["isTool"] is (path == h.COMPILER)
            and len(files[path]) == 64
            and bytes.fromhex(files[path]).hex() == files[path]
            and 0 <= int(meta["sizeBytes"]) <= 1 << 30,
            "different file metadata",
        )
    return files


def inspect(rows, plan, sources, runtime, compiler, standard):
    remaining = set(h.PROGRAM)
    current, windows, products, inputs = {}, {}, {}, {}
    for row in rows:
        [key] = remaining.intersection(row["listedOutputs"])
        remaining.remove(key)
        node = plan[key]
        require(
            row["runner"] == "processwrapper-sandbox"
            and row["cacheHit"] is False
            and type(row["exitCode"]) is int
            and row["exitCode"] == 0
            and row["status"] == ""
            and row["targetLabel"] == node["label"]
            and row["mnemonic"] == node["mnemonic"]
            and row["commandArgs"] == node["args"]
            and sorted(row["listedOutputs"]) == sorted(node["outputs"])
            and sorted((e["name"], e["value"]) for e in row["environmentVariables"])
            == sorted((e["key"], e.get("value", "")) for e in node["env"]),
            "missing fresh comparable proof action",
        )
        incoming, produced = inventory(row["inputs"]), inventory(row["actualOutputs"])
        require(
            key == APP or incoming[h.COMPILER] == compiler == incoming[node["args"][0]],
            "different compiler",
        )
        inputs[key] = incoming
        for path, pin in produced.items():
            require(
                path not in products
                and (
                    path in node["outputs"]
                    and not node["outputs"][path]
                    or path.startswith(key + ".cache/")
                    and key + ".cache" in node["outputs"]
                ),
                "spurious or duplicate output",
            )
            products[path] = pin
        current[key] = {
            "inputs": digest(incoming),
            "outputs": digest(produced),
            "primary": produced[key],
            "consumed": {k: v for k, v in incoming.items() if k.startswith((APP, h.RUNTIME))},
            "products": {k: produced[k] for k, tree in node["outputs"].items() if not tree},
        }
        windows[key] = h.window(row)
    require(not remaining, "omitted proof action")
    h.join(current, runtime, windows, False)
    # Pin all non-application bytes to the separately checked standard sample.
    # Every current application edge must instead match this invocation's producer.
    invariant = {}
    for key, artifacts in inputs.items():
        fixed = {}
        for path, pin in artifacts.items():
            if path.startswith("app/"):
                require(pin == sources[path[4:]], "foreign source")
                fixed[path] = "source"
            elif path.startswith(APP):
                require(pin == products[path], "foreign product")
                fixed[path] = "product"
            else:
                fixed[path] = pin
        invariant[key] = digest(fixed)
    if standard:
        require(digest(current) == h.EDITED[1], "changed edited control")
    require(digest(invariant) == INPUTS, "different source roster or non-app dependency")
    return current, windows, products


def observe_tree(p, folder, app):
    """Keep Bazel's own runfiles visible without dereferencing any runfiles entries."""
    manifest, regular, metadata = {}, {}, set()
    aux = {"hello.repo_mapping", "hello.runfiles_manifest", "hello.runfiles"}
    for path in sorted(app.rglob("*")):
        key = path.relative_to(app).as_posix()
        info = path.lstat()
        require(len(manifest) < 1024 and len(key) <= 1024, "unbounded tree")
        kind = stat.S_IFMT(info.st_mode)
        item = {"type": kind, "mode": stat.S_IMODE(info.st_mode), "links": info.st_nlink}
        if stat.S_ISLNK(kind):
            item["target"] = os.readlink(path)
        elif stat.S_ISREG(kind):
            require(info.st_nlink == 1 and info.st_size <= 64 << 20, "unsafe artifact")
            item.update(sha256=sha(path), bytes=info.st_size)
        else:
            require(stat.S_ISDIR(kind), "unexpected artifact type")
        if key.split("/", 1)[0] in aux:
            metadata.add(key)
        elif stat.S_ISREG(kind):
            regular[key] = item["sha256"]
        manifest[key] = item
    p.record(folder / "output-tree.json", {"entries": manifest, "metadata": sorted(metadata),
                                         "releaseCredit": False})
    for key, item in manifest.items():
        if stat.S_ISLNK(item["type"]):
            require(key in metadata and key.startswith("hello.runfiles/"), "aliased product")
    return regular


def save_products(p, folder, root, products):
    app = root / h.BIN / "app"
    require(app.resolve(strict=True) == app, "aliased products")
    prefix = h.BIN + "app/"
    require(
        {prefix + k: v for k, v in observe_tree(p, folder, app).items()} == products
        and all(k in CORE or k.startswith(CACHE) for k in products)
        and native(root / APP) == products[APP] == products[VERDICT]
        and sha(root / h.COMPILER) == p.COMPILER,
        "unexpected artifact inventory",
    )
    target = folder / "products"
    target.mkdir()
    saved = {}
    for key in sorted(CORE):
        source = local(root, key)
        meta = source.stat()
        require(stat.S_ISREG(meta.st_mode) and meta.st_size <= 64 << 20, "unexpected product")
        dest = target / source.name
        shutil.copyfile(source, dest)
        dest.chmod(0o400)
        require(sha(dest) == sha(source) == products[key], "changed artifact")
        saved[source.name] = {"sha256": products[key], "bytes": meta.st_size}
    return saved


def sample(p, name, prior, used):
    ordinary = name.startswith("ordinary-")
    sources = generate(p, name, ordinary)
    app = reset(p, name)
    query = h.invoke(p, name + "-graph", "aquery", False, True, False)
    graph = p.RESULT / (name + "-graph") / "program.json"
    require(
        sha(graph) == GRAPH
        and graph.resolve(strict=True) == graph
        and (graph.parent / "stdout").stat().st_size == 0,
        "different graph",
    )
    nodes, info = h.plan(graph.read_bytes())
    require(
        not app.is_symlink() and (not app.exists() or not list(app.iterdir())),
        "restored application output",
    )
    build = h.invoke(p, name, "build", False, True, False)
    folder = p.RESULT / name
    pid = build["pid"]
    live = Path("/proc", str(pid))
    identity = {
        "pid": pid,
        "started": (live / "stat").read_text().rsplit(") ", 1)[1].split()[19],
        "exeSha256": sha(live / "exe"),
    }
    require(
        identity == prior["server"] and query["pid"] == pid and identity["exeSha256"] == JAVA,
        "changed Bazel server",
    )
    for row, directory in ((query, graph.parent), (build, folder)):
        command = parse((directory / "command.json").read_bytes())
        require(
            row["uuid"] not in used
            and command["environment"] == p.ENV
            and command["elapsedNs"] == command["stopNs"] - command["startNs"] > 0,
            "replayed or substituted command",
        )
        used.add(row["uuid"])
    current, windows, products = inspect(
        h.spawns(folder / "spawns.json"), nodes, sources, prior["runtime"], p.COMPILER, not ordinary
    )
    require(
        all(build["startMs"] <= lo <= hi <= build["stopMs"] + 1 for lo, hi in windows.values())
        and p.files(p.MODULE / "app") == sources
        and digest(p.files(p.MODULE / "runtime")) == h.RUNTIME_SOURCES,
        "source or clock drift",
    )
    saved = save_products(p, folder, h.root_of(p), products)
    overlap = max(
        0, min(windows[THEOREM][1], windows[TESTS][1]) - max(windows[THEOREM][0], windows[TESTS][0])
    )
    result = {
        "name": name,
        "ordinary": ordinary,
        "releaseCredit": False,
        "sourcesSha256": digest(sources),
        "products": saved,
        "server": identity,
        "graph": {**info, "sha256": sha(graph)},
        "query": query,
        "build": build,
        "windowsMs": windows,
        "proofOverlapMs": overlap,
        "durationMs": {k: hi - lo for k, (lo, hi) in windows.items()},
        "spawnUnionMs": h.union(windows.values()),
        "program": current,
        "spawnsSha256": sha(folder / "spawns.json"),
        "eventsSha256": sha(folder / "events.jsonl"),
    }
    p.record(folder / "window.json", result)
    return result


def experiment(p):
    require(
        (p.INPUT / "experiment.txt").read_bytes() == b"witness-01\n"
        and p.TARGET == "//app:hello"
        and native(Path("/sdk/bin/bazel")) == h.BAZEL
        and sha(Path("/sdk/lib/upstream/rattle/build/rattle")) == p.COMPILER,
        "wrong pilot",
    )
    done = []
    phase = "cold"
    try:
        p.generate("starter")
        prior = h.measure(p, "cold", "starter", None, h.STARTER, True, False, None)
        observe_tree(p, p.RESULT / "cold", h.root_of(p) / h.BIN / "app")
        used = {prior["query"]["uuid"], prior["build"]["uuid"]}
        p.edit(p.APP, parse((p.INPUT / "edit.json").read_bytes())["edit"])
        for phase in ORDER:
            done.append(sample(p, phase, prior, used))
        require(
            len(used) == 14 and native(Path("/sdk/bin/bazel")) == h.BAZEL,
            "wrong command count or Bazel",
        )
        pairs = [
            {
                "original": a["name"],
                "ordinary": b["name"],
                "equal": {key: a["products"][key] == b["products"][key] for key in a["products"]},
            }
            for a, b in zip(done[::2], done[1::2], strict=True)
        ]
        stable = {
            kind: len({digest(row["program"]) for row in done if row["ordinary"] == is_ordinary})
            == 1
            for kind, is_ordinary in (("original", False), ("ordinary", True))
        }
    except Exception as error:
        p.record(
            p.RESULT / "findings.json",
            {
                "failed": [phase],
                "error": type(error).__name__,
                "samples": done,
                "releaseCredit": False,
            },
        )
        raise
    p.record(
        p.RESULT / "findings.json",
        {
            "failed": [name for name, ok in stable.items() if not ok],
            "order": ORDER,
            "samples": done,
            "pairwise": pairs,
            "repeatable": stable,
            "releaseCredit": False,
        },
    )
    require(all(stable.values()), "inconsistent repeated products")
