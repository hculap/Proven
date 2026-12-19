"""The executable parts of B01, B02 and B03. Run inside toolchain/offline.sh."""

from __future__ import annotations

import argparse
import difflib
import json
import shutil
import sys
import traceback
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[1]))
from toolchain.actions import (
    LIBRARY_STEPS,
    PINNED,
    action_digest,
    check_environment,
    check_run,
    file_digest,
    flags,
    logic_sources,
    require,
    spawns,
    tree_digest,
    unique,
)
from toolchain.build import BAZEL, LOCK, build, logging, runnable
from toolchain.invoke import run, sha, write
from toolchain.m0 import receipt


def module_files(module):
    return {
        f.relative_to(module).as_posix(): sha(f)
        for f in module.rglob("*")
        if f.is_file()
        and not f.is_symlink()
        and not f.relative_to(module).parts[0].startswith("bazel-")
    }


def success(status):
    require(status.code == 0, f"command exited {status.code}")


def run_binary(folder):
    program = runnable(folder)
    success(run(folder, folder, "execute", [program], seconds=8, env={}))
    require(sha(program) == sha(folder / "program.verdict"), "executable replaced")


def cat(work, folder, compiler):
    """Follow §04.4 literally, including feeding the compiled binary through bazel run."""
    root = work / "upstream/rattle"
    target = "//tests/programs/cat"
    folder.mkdir()
    (folder / "input").write_bytes(b"hello\n")
    success(
        run(
            root,
            folder,
            "analysis",
            [
                *BAZEL,
                "aquery",
                *LOCK,
                "--include_commandline",
                "--include_param_files",
                "--output=jsonproto",
                f"deps({target})",
            ],
            stdout=folder / "aquery.json",
        )
    )
    success(
        run(
            root,
            folder,
            "cat",
            [*BAZEL, "run", *LOCK, *logging(folder), target],
            stdin=folder / "input",
            stdout=folder / "output",
        )
    )
    require(
        (folder / "output").read_bytes() == b"hello\n",
        "cat did not echo the exact input",
    )
    prefix = root / "bazel-bin/tests/programs/cat"
    for file in ("cat", "cat.verdict"):
        shutil.copyfile(prefix / file, folder / file)
    digest = sha(folder / "cat")
    require(digest == sha(folder / "cat.verdict"), "cat/verdict mismatch")
    observed = {}
    consumed = {}
    for spawn in spawns(folder / "spawns.json"):
        if (
            spawn["mnemonic"] in ("RattleTheorem", "RattleVerdict", "RattlePublish")
            and spawn["targetLabel"] == target + ":cat"
        ):
            check_run(spawn)
            output = (
                "bazel-out/k8-fastbuild/bin/tests/programs/cat/cat"
                + {
                    "RattleTheorem": ".theorem",
                    "RattleVerdict": ".verdict",
                    "RattlePublish": "",
                }[spawn["mnemonic"]]
            )
            step = spawn["mnemonic"]
            check_environment(spawn["environmentVariables"], step)
            expected = (
                [output] if step == "RattlePublish" else [output, output + ".cache"]
            )
            require(sorted(spawn["listedOutputs"]) == expected, "cat output mismatch")
            argv = spawn["commandArgs"]
            if step != "RattlePublish":
                require(
                    argv[0] == "bazel-out/k8-fastbuild/bin/rattle",
                    "unexpected upstream compiler",
                )
                require(
                    file_digest(spawn["inputs"], argv[0]) == compiler,
                    "wrong upstream compiler",
                )
            if step == "RattleVerdict":
                dependency = output.removesuffix(".verdict") + ".theorem"
                require(dependency in argv, "cat theorem absent")
                consumed["RattleTheorem"] = file_digest(spawn["inputs"], dependency)
            elif step == "RattlePublish":
                require(
                    argv
                    == [
                        "/bin/bash",
                        "-c",
                        'cp "$1" "$2"',
                        "",
                        output + ".verdict",
                        output,
                    ],
                    "wrong cat publication",
                )
                consumed["RattleVerdict"] = file_digest(
                    spawn["inputs"], output + ".verdict"
                )
            require(step not in observed, "duplicate cat step")
            observed[spawn["mnemonic"]] = file_digest(spawn["actualOutputs"], output)
    require(
        observed["RattleVerdict"] == observed["RattlePublish"] == digest
        and "RattleTheorem" in observed,
        "incomplete cat spawns",
    )
    require(all(observed[k] == v for k, v in consumed.items()), "wrong cat input edges")
    write(folder / "observed.json", observed)


def standard_library(work, folder, compiler):
    """Populate an isolated, transportable developer cache of upstream steps alone."""
    folder.mkdir()
    cache = work / "library-cache"
    require(not cache.exists(), "cache already populated")
    targets = ["@rattle//library/std", "@rattle//bazel:checked_linux_logic"]
    success(
        run(
            work / "external",
            folder,
            "stdlib",
            [
                *BAZEL,
                "build",
                *LOCK,
                *logging(folder),
                "--disk_cache=" + str(cache),
                *targets,
            ],
        )
    )
    library_evidence(
        folder,
        compiler,
        spawns(work / "evidence/hash-spawns.jsonl"),
        spawns(folder / "spawns.json"),
    )


def library_evidence(folder, compiler, hash_actions, actions):
    """Reconstruct upstream proof edges from actual cold executions."""
    observed, logic = {}, {}
    proof_outputs, files, uses = set(), {}, {}
    sources = {}
    for event in hash_actions:
        check_run(event)
        path = unique(event["listedOutputs"], "logic hash output")
        require(path not in files, "duplicate logic hash")
        files[path] = file_digest(event["actualOutputs"], path)
    required = {
        path
        for path in PINNED["proofActions"]
        if not path.endswith((".tests.contracts", ".tests.linked-theorem"))
    }
    for event in actions:
        if not event["mnemonic"].startswith("Rattle"):
            continue
        require(
            event["targetLabel"].startswith("@@rattle+//"),
            "foreign library cache entry",
        )
        require(event["mnemonic"] != "RattleTake", "precomputed proof")
        check_run(event)
        if event["mnemonic"] in ("RattleBodies", "RattleInterface"):
            for path in event["listedOutputs"]:
                if path.endswith((".rtb", ".rti", ".rtc")):
                    require(path not in files, "duplicate upstream code output")
                    files[path] = file_digest(event["actualOutputs"], path)
        if event["mnemonic"] in LIBRARY_STEPS:
            step = event["mnemonic"]
            check_environment(event["environmentVariables"], step)
            args = event["commandArgs"]
            out = unique(flags(args, "--output"), "library output")
            require(out not in proof_outputs, "multiple producers of " + out)
            proof_outputs.add(out)
            products = [out]
            if step == "RattleContracts":
                products.extend(out + ext for ext in (".layouts", ".below", ".records"))
            if step != "RattleLogic":
                products.append(out + ".cache")
            require(
                sorted(event["listedOutputs"]) == sorted(products),
                "incorrect library outputs " + out,
            )
            require(
                PINNED["proofActions"].get(out)
                == action_digest(event["targetLabel"], event["mnemonic"], args),
                "unexpected library proof " + out,
            )
            require(
                file_digest(
                    event["inputs"],
                    "bazel-out/k8-fastbuild/bin/external/rattle+/rattle",
                )
                == compiler,
                "library compiler mismatch",
            )
            if step == "RattleLogic":
                logic[out] = tree_digest(event["actualOutputs"], out)
                sources[out] = logic_sources(event["inputs"])
                hashes = unique(flags(args, "--logic-hashes"), "logic hashes")
                uses[out, hashes] = file_digest(event["inputs"], hashes)
                if out.endswith("/checked_linux_logic"):
                    base = out.removesuffix("checked_linux_logic") + "checked_logic"
                    uses[out, base] = tree_digest(event["inputs"], base)
            else:
                for path in products:
                    if not path.endswith(".cache"):
                        files[path] = file_digest(event["actualOutputs"], path)
                base = unique(flags(args, "--checked-logic"), "library logic input")
                uses[out, base] = tree_digest(event["inputs"], base)
                if step == "RattleTheorem":
                    observed[out] = files[out]
                for item in event["inputs"]:
                    path = item["path"]
                    if path.startswith("bazel-out/") and path.endswith(
                        (
                            ".contracts",
                            ".theorem",
                            ".contracts.layouts",
                            ".contracts.records",
                            ".contracts.below",
                        )
                    ):
                        uses[out, path] = file_digest([item], path)
    require(
        proof_outputs == required,
        "library proof coverage mismatch " + str(sorted(required ^ proof_outputs)),
    )
    for (consumer, path), value in uses.items():
        require(
            value == (logic | files).get(path),
            f"missing producer or different bytes {path} -> {consumer}",
        )
    write(
        folder / "proof-edges.json",
        [
            {"producer": path, "consumer": step, "value": digest}
            for (step, path), digest in sorted(uses.items())
        ],
    )
    write(folder / "proof-products.json", files)
    write(folder / "logic.json", logic)
    write(folder / "logic-sources.json", sources)
    write(folder / "theorems.json", observed)


def tools(work, folder, compiler):
    cat(work, folder / "cat", compiler)
    standard_library(work, folder / "library", compiler)
    root = work / "external"
    success(build(root, folder / "outside", "//:program", compiler))
    run_binary(folder / "outside")
    check_dependencies(work, folder / "outside")


def check_dependencies(work, bundle):
    folder = work / "evidence/tools"
    binding = json.loads((bundle / "binding.json").read_bytes())
    linked = binding["verdictInputs"]
    require(
        binding["logicInputs"]
        == json.loads((folder / "library/logic.json").read_bytes()),
        "unbound logic",
    )
    require(
        binding["logicSources"]
        == json.loads((folder / "library/logic-sources.json").read_bytes()),
        "different logic sources",
    )
    products = json.loads((folder / "library/proof-products.json").read_bytes())
    for consumer, inputs in binding["libraryInputs"].items():
        for path, digest in inputs.items():
            require(
                products.get(path) == digest,
                f"unbound library input {path} -> {consumer}",
            )
    executed = json.loads((folder / "library/theorems.json").read_bytes())
    for name, value in linked.items():
        if "/external/rattle+/" in name:
            require(executed.get(name) == value, "different dependency theorem " + name)


def network_tests(work, folder):
    targets = [
        "//tests/library/net:sockets_test",
        "//tests/programs/linux/tcp:tcp_test",
    ]
    success(
        run(
            work / "upstream/rattle",
            folder,
            "upstream",
            [
                *BAZEL,
                "test",
                *LOCK,
                "--nocache_test_results",
                "--test_output=all",
                *logging(folder),
                *targets,
            ],
        )
    )
    summaries = {}
    with (folder / "events.jsonl").open() as stream:
        for line in stream:
            event = json.loads(line)
            if "testSummary" in event:
                ident = event["id"]["testSummary"]["label"]
                summaries[ident] = event["testSummary"]
    write(folder / "tests.json", summaries)
    for target in targets:
        require(summaries[target]["overallStatus"] == "PASSED", "test failed " + target)
        require(
            not summaries[target].get("totalNumCached"),
            "cached upstream test " + target,
        )


def network_probe(work, folder, compiler):
    bundle = folder / "tcp"
    success(build(work / "external", bundle, "//tcp:tcp_probe", compiler))
    check_dependencies(work, bundle)
    program = runnable(bundle)
    success(
        run(
            work,
            folder,
            "client",
            [
                sys.executable,
                "-IB",
                HERE / "tcp_client.py",
                program,
                sha(program),
                bundle,
            ],
            seconds=30,
            stdout=folder / "transcript.jsonl",
        )
    )


def copies(module, folder):
    expected = module_files(module / "numeric")
    files = {"faulty": "return x;", "syntax": "return ; ]", "repeat": "return y;"}
    for name, replacement in files.items():
        dst = module / name
        shutil.copytree(module / "numeric", dst)
        path = dst / "src/main.rt"
        original = path.read_text()
        require(original.count("return y;") == 1, "ambiguous probe edit")
        new = original.replace("return y;", replacement)
        path.write_text(new)
        (folder / f"{name}.diff").write_text(
            "".join(
                difflib.unified_diff(
                    original.splitlines(True),
                    new.splitlines(True),
                    "numeric/src/main.rt",
                    name + "/src/main.rt",
                )
            )
        )
        observed = module_files(dst)
        require(set(observed) == set(expected), "changed file set")
        require(
            [k for k in expected if expected[k] != observed[k]]
            == ([] if name == "repeat" else ["src/main.rt"]),
            "wrong probe change",
        )
        shutil.copytree(dst, folder / (name + "-input"))


def proof(work, folder, compiler):
    root = work / "external"
    copies(root, folder)
    success(build(root, folder / "positive", "//numeric:proof_probe", compiler))
    check_dependencies(work, folder / "positive")
    run_binary(folder / "positive")
    results = {}
    for name in ("faulty", "syntax", "repeat"):
        status = build(root, folder / name, f"//{name}:proof_probe", compiler)
        results[name] = status.code
    write(folder / "exits.json", results)
    require(results["repeat"] == 0, "unchanged control failed")
    check_dependencies(work, folder / "repeat")
    run_binary(folder / "repeat")
    for name in ("faulty", "syntax"):
        require(results[name] == 1, f"expected Bazel build failure for {name}")
    # Deliberately interrupt a fresh Bazel invocation. It does not get to
    # run a binary and receives no credit as a rejected semantic change.
    status = run(
        root,
        folder,
        "interrupted",
        [*BAZEL, "build", *LOCK, "//numeric:proof_probe"],
        seconds=0.05,
    )
    require(status.timed_out, "timeout control did not time out")
    for name in ("cold", "warm"):
        success(
            run(
                root,
                folder,
                name,
                [
                    *BAZEL,
                    "run",
                    *LOCK,
                    "//numeric:proof_probe.dev",
                    "--",
                    "--only",
                    "larger",
                ],
            )
        )
    # Attribution requires reading the real faulty and syntax logs. This
    # experiment emits observations only, never automatic goal acceptance.


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "phase", choices=["tools", "network-tests", "network-probe", "proof"]
    )
    parser.add_argument("compiler_sha")
    parser.add_argument("--run-id", required=True)
    parser.add_argument("--tools-receipt")
    args = parser.parse_args()
    work = Path.cwd()
    folder = work / "evidence" / args.phase
    folder.mkdir(exist_ok=False)
    compiler = work / "upstream/rattle/build/rattle"
    require(
        not compiler.is_symlink() and sha(compiler) == args.compiler_sha,
        "untrusted compiler",
    )
    require(
        (work / "evidence/run-id").read_text().strip() == args.run_id,
        "wrong M0 identity",
    )
    write(
        folder / "identity.json",
        {
            "phase": args.phase,
            "runId": args.run_id,
            "compiler": args.compiler_sha,
            "toolsReceipt": args.tools_receipt,
        },
    )
    if args.phase != "tools":
        receipt.verify(work, args.run_id, args.compiler_sha, args.tools_receipt)
    try:
        if args.phase == "tools":
            tools(work, folder, args.compiler_sha)
        elif args.phase == "network-tests":
            network_tests(work, folder)
        elif args.phase == "network-probe":
            network_probe(work, folder, args.compiler_sha)
        else:
            proof(work, folder, args.compiler_sha)
        require(sha(compiler) == args.compiler_sha, "compiler changed")
    except Exception:
        (folder / "exception.log").write_text(traceback.format_exc())
        (folder / "status").write_text("ERROR\n")
        raise
    (folder / "status").write_text("OBSERVED\n" if args.phase == "proof" else "PASS\n")
    if args.phase == "tools":
        print("B01 tools receipt", receipt.seal(work, args.run_id, args.compiler_sha))


if __name__ == "__main__":
    main()
