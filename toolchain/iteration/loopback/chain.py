"""Fresh application actions and independent upstream and runtime origins.

This private probe commissions the command and evidence path only. All application
results come from the original compiler. Every measured edit invokes a new
generation, aquery and build. No HTTP, release authority or speed claim.
"""

import hashlib
import shutil
import time
import uuid
from pathlib import Path

import hostcost as h
import probe as p
from probes import digest, edit, local, parse, require, sha


def rebase_index(label):
    output = h.root_of(p) / h.BIN / "app"
    require(output.resolve(strict=True) == output and output.is_dir(), "missing app")
    output.rename(p.GUEST / ("before-" + label))
    # Never carry forward disk mappings, even during byte-identical repair.
    index = Path("/work/cache/ac")
    require(
        index.resolve(strict=True) == index and index.is_dir(), "invalid action index"
    )
    index.rename(p.GUEST / ("before-ac-" + label))
    seed = Path("/sdk/lib/upstream-cache/ac")
    shutil.copytree(seed, index, copy_function=shutil.copyfile)
    for folder in [index, *index.iterdir()]:
        require(folder.is_dir() and not folder.is_symlink(), "invalid cache layout")
        folder.chmod(0o700)
    original = p.files(seed)
    require(original and p.files(index) == original, "different upstream index")
    p.record(p.RESULT / (label + ".index.json"), original)


def restore_keys():
    # The seven libraries contribute 49 Rattle actions. The dedicated
    # checked_linux_logic target also restores both logic checks, four
    # declarations and the bootstrap rule. None is application work.
    prefix = "@@rattle+//"
    keys = {("Genrule", prefix + ":bootstrapped")}
    for label in ("compiler_logic", "linux_logic", "logic", "stated_logic"):
        keys.add(("Action", prefix + "bazel:" + label))
    for label in ("checked_logic", "checked_linux_logic"):
        keys.add(("RattleLogic", prefix + "bazel:" + label))
    for name in ("core", "os", "access", "heap", "global", "alloc", "std"):
        target = f"{prefix}library/{name}:{name}"
        for action in ("Bodies", "Contracts", "Interface", "Object", "Typing", "Theorem"):
            keys.add(("Rattle" + action, target))
        keys.add(("RattleTheorem", target + ".tests"))
    return keys


def check_restore(entries):
    require(
        len(entries) == 56
        and {(row["mnemonic"], row["targetLabel"]) for row in entries} == restore_keys()
        and all(
            row["cacheHit"] is True
            and row["runner"] == "disk cache hit"
            and type(row["exitCode"]) is int
            and row["exitCode"] == 0
            and row["status"] == ""
            for row in entries
        ),
        "expected the pinned upstream-only disk restore",
    )


def call(operator, label):
    request = uuid.uuid4()
    expected = 1 if label == "broken" else 0
    graph = label.endswith("-graph")
    folder = p.RESULT / label
    command = [
        "/sdk/bin/bazel",
        "--nosystem_rc",
        "--nohome_rc",
        "aquery" if graph else "build",
        "--define",
        "checked=off",
        "--lockfile_mode=error",
        "--jobs=4",
        "--spawn_strategy=sandboxed",
        "--invocation_id=" + str(request),
        f"--build_event_json_file={folder}/events.jsonl",
        "--disk_cache=/work/cache",
    ]
    if graph:
        command += [
            "--include_commandline",
            "--include_param_files",
            "--output=jsonproto",
            f"--output_file={folder}/program.json",
            "deps(//app:hello)",
        ]
    else:
        command += [
            f"--execution_log_json_file={folder}/spawns.json",
            "--noexecution_log_sort",
        ]
        if label == "upstream":
            command += ["@rattle//library/std", "@rattle//bazel:checked_linux_logic"]
        else:
            command.append("//app:hello")
    require(
        operator.run(label, command, p.MODULE) == expected, "different command result"
    )
    process = parse((folder / "command.json").read_bytes())
    events = [
        parse(data) for data in (folder / "events.jsonl").read_bytes().splitlines()
    ]
    [finished] = [row["finished"] for row in events if "finished" in row]
    require(
        finished["exitCode"].get("code", 0) == expected
        and finished.get("overallSuccess", False) is (expected == 0)
        and finished["exitCode"]["name"]
        == ("BUILD_FAILURE" if expected else "SUCCESS"),
        "BEP completion did not match process",
    )
    if label == "upstream":
        check_restore(list(h.spawns(folder / "spawns.json")))
    elif not expected:
        h.events(
            folder,
            command[3],
            str(request),
            process,
            "//app:hello",
            label.startswith("baseline"),
            False,
        )
    return folder


def refusal(folder, actions, source, runtime, *, project="hello", worker=False):
    compiler = p.COMPILER
    if worker:
        import worker_observer

        require(project == "hello", "unexpected compiler program")
        compiler = worker_observer.CLIENT
    app = h.app_path(project)
    log = (folder / "stderr").read_bytes()
    out = h.root_of(p) / h.BIN / "app"
    require(
        b"error: this hole needs " in log
        and b"app/proofs/Lib.antt:9:41" in log
        and b"initial-returns-clause-examples known = ?" in log
        and not any(
            (out / rel).exists()
            for rel in (project, project + ".verdict", project + ".verdict.axioms")
        ),
        "missing attributed proof refusal or unexpected output",
    )
    rows = list(h.spawns(folder / "spawns.json"))
    pending = {app + ext for ext in (".rtb", ".tests.theorem", ".theorem")}
    prior = {k: v for row in runtime.values() for k, v in row["products"].items()}
    require(len(rows) == len(pending), "wrong number of attempts during rejection")
    for row in rows:
        [key] = pending.intersection(row["listedOutputs"])
        pending.remove(key)
        node = actions[key]
        body = key.endswith(".rtb")
        inputs = h.files(row["inputs"])
        require(
            row["runner"] in ("linux-sandbox", "processwrapper-sandbox")
            and row["cacheHit"] is False
            and row["commandArgs"] == node["args"]
            and row["targetLabel"] == node["label"]
            and row["mnemonic"] == node["mnemonic"]
            and inputs[h.COMPILER] == compiler
            and row["exitCode"] == (0 if body else 1)
            and all(prior[k] == v for k, v in inputs.items() if k.startswith(h.RUNTIME))
            and all(
                source[k[4:]] == v for k, v in inputs.items() if k.startswith("app/")
            )
            and (
                body
                or (
                    inputs["app/proofs/Lib.antt"] == source["proofs/Lib.antt"]
                    and key not in h.files(row["actualOutputs"])
                )
            ),
            "different failed execution",
        )


def check_hole(baseline, source):
    # The registered negative reverses the greeting edit before opening
    # a proof. Its expected input is the first view except for that hole.
    # This file digest also occurs in the independently observed installed
    # rejection 50883023610 and the worker control 50869296119.
    proof = "proofs/Lib.antt"
    hole = "ac48423d2ba86996d41551f0c29afe480e29509d5018eef02d2be08de4bb7aa6"
    require(
        digest(baseline) == h.EDITED[0]
        and baseline[proof] != hole
        and source == {**baseline, proof: hole},
        "unrelated generation change",
    )


def exercise(operator, view, expected, saved, runtime):
    if runtime:
        rebase_index(view)
    p.generate("generate-" + view, sealed=True)
    source = p.files(p.MODULE / "app")
    snapshot = {"app": source, "runtime": p.files(p.MODULE / "runtime")}
    require(digest(snapshot["runtime"]) == h.RUNTIME_SOURCES, "runtime changed")
    if expected:
        require(digest(source) == expected[0], "generation changed")
    else:
        baseline = parse((p.RESULT / "baseline.inputs.json").read_bytes())["app"]
        check_hole(baseline, source)
    p.record(p.RESULT / (view + ".inputs.json"), snapshot)
    folder = call(operator, view + "-graph")
    actions, graph = h.plan((folder / "program.json").read_bytes())
    if not runtime:
        call(operator, "upstream")
    else:
        directory = h.root_of(p) / h.BIN / "app"
        require(
            not directory.exists() or not list(directory.iterdir()),
            "unexpected outputs",
        )
    folder = call(operator, view)
    products = {}
    if expected:
        cold = runtime is None
        current, fresh, times = h.check_actions(
            folder / "spawns.json", actions, expected[1], cold, p.COMPILER
        )
        if cold:
            runtime = fresh
        joined = h.join(current, runtime, times, cold)
        root = h.root_of(p)
        require(
            all(sha(root / k) == v for k, (_, v) in joined.items())
            and not (root / (h.APP + ".verdict.axioms")).exists()
            and sha(root / h.COMPILER) == p.COMPILER,
            "wrong verdict or runtime",
        )
        for name in ("hello", "hello.verdict"):
            path = root / h.BIN / "app" / name
            dst = folder / name
            require(
                not dst.exists() and path.resolve(strict=True) == path, "reused product"
            )
            shutil.copyfile(path, dst)
            products[name] = sha(dst)
        require(len(set(products.values())) == 1, "wrong executable")
    else:
        refusal(folder, actions, source, runtime)
    require(
        all(p.files(p.MODULE / k) == v for k, v in snapshot.items()),
        "workspace moved during commands",
    )
    done = time.monotonic_ns()
    report = {
        "savedNs": saved,
        "completedNs": done,
        "elapsedNs": done - saved,
        "graph": graph,
        "products": products,
        "view": view,
        "releaseCredit": False,
    }
    p.record(folder / "receipt.json", report)
    return report, runtime


def experiment(operator, data, pin):
    import peer

    require(
        data["sealedSdk"] == {"format": "proven.sealed-sdk.v1", "releaseCredit": False}
        and data["sealedSdk"]["releaseCredit"] is False
        and data["releaseCredit"] is False
        and data["signed"] is False,
        "unsigned sealed engineering profile required",
    )
    p.setup()
    control = parse((p.INPUT / "edit.json").read_bytes())
    env = dict(
        p.ENV, TMPDIR=str(p.GUEST / "tmp"), XDG_CACHE_HOME=str(p.GUEST / "cache")
    )
    env["PROVEN_SEALED_SDK"] = "1"
    p.run("new", ["/sdk/bin/proven", "new", "my-api", "--json"], p.GUEST, env)
    # Match the order of the independent endpoint exercise. No starter build
    # or generation of a later view before its own save.
    reverse = {
        k: {
            "before": hashlib.sha256(change["text"].encode()).hexdigest(),
            "text": local(p.APP, k).read_bytes().decode(),
        }
        for k, change in control["edit"].items()
    }
    history = {}
    runtime = None
    operator.peer.check()
    for view, expected in (
        ("baseline", h.EDITED),
        ("edited", h.STARTER),
        ("broken", None),
        ("repair", h.EDITED),
    ):
        if view == "baseline":
            edit(p.APP, control["edit"])
        elif view == "edited":
            edit(p.APP, reverse)
        elif view == "broken":
            edit(p.APP, control["edit"])
            edit(p.APP, control["broken"])
        else:
            name = "proofs/Lib.antt"
            edit(
                p.APP,
                {
                    name: {
                        "before": hashlib.sha256(
                            control["broken"][name]["text"].encode()
                        ).hexdigest(),
                        "text": original,
                    }
                },
            )
        saved = time.monotonic_ns()
        if view == "baseline":
            original = (p.APP / "proofs/Lib.antt").read_text()
        history[view], runtime = exercise(operator, view, expected, saved, runtime)
    operator.run("shutdown", [*peer.START, "shutdown"], p.MODULE)
    require(tuple(operator.completed) == peer.CHAIN, "incomplete chain")
    p.record(
        p.RESULT / "findings.json",
        {
            "format": data["loopbackProbe"]["format"],
            "releaseCredit": False,
            "commands": operator.completed,
            "history": history,
            "planSha256": pin,
        },
    )
