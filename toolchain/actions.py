"""Audit a single-crate Rattle program built against the pinned std.

The analysis graph identifies configured edges. The execution log has process
results and input/output hashes. Neither can replace the other. These checks
require the program, its validation theorem and its publication to run here.
The caller owns immutable snapshots, trusted tool selection and upstream caches.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
from collections import defaultdict
from datetime import datetime
from functools import cache
from pathlib import Path


class EvidenceError(ValueError):
    """No acceptable binding between inputs, a full verdict and the executable."""


def require(ok, message):
    if not ok:
        raise EvidenceError(message)


def sha(path: Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def unique(items, description):
    matches = list(items)
    require(len(matches) == 1, f"expected one {description}, found {len(matches)}")
    return matches[0]


def flags(args, key):
    """All values of a repeated switch in the pinned action grammar."""
    return [args[i + 1] for i, word in enumerate(args) if word == key]


def index(items):
    result = {item["id"]: item for item in items}
    require(len(result) == len(items), "duplicate graph ID")
    return result


# Upstream library/{core,alloc,std}/BUILD.bazel at 3237c149. No app
# exclusion is permitted. Rattle rejects use of uncovered items at verdict.
EXCLUSIONS = {
    "core": [
        "any-outline-unproved",
        "mem-unproved",
        "object-unproved",
        "slice-disjoint-unproved",
    ],
    "alloc": ["alloc-unproved", "object-unproved", "vec-unproved"],
    "std": [
        "error-unproved",
        "object-unproved",
        "rc-object-counts-unproved",
        "string-unproved",
        "sync-arc-object-counts-unproved",
    ],
}
STDLIB = ("core", "os", "access", "global", "alloc", "heap", "std")
PRIMARY = ("RattleTheorem", "RattleVerdict", "RattlePublish")
BLOCKED = {"--unproved", "--axiom", "--only", "--foreign", "--no-check", "--partial"}


# Captured independently of the application in the external/cat-like program
# preflight. Compare all library proof commands, including dormant test plans.
PINNED = json.loads(Path(__file__).with_name("stdlib.json").read_bytes())
EDGES = json.loads(Path(__file__).with_name("edges.json").read_bytes())
LIBRARY_STEPS = {"RattleLogic", "RattleTheorem", "RattleContracts", "RattleTyping"}
MALLOC = {
    "GLIBC_TUNABLES": "glibc.malloc.top_pad=67108864:glibc.malloc.hugetlb=1:glibc.malloc.tcache_count=1000"
}


def expected_environment(step):
    return {} if step == "RattlePublish" else MALLOC


def check_environment(rows, step):
    pairs = [(r.get("key", r.get("name")), r["value"]) for r in rows]
    require(
        len(pairs) == len(dict(pairs)) and dict(pairs) == expected_environment(step),
        "unexpected environment on " + step,
    )


def external(path):
    return path.startswith(("bazel-out/k8-fastbuild/bin/external/", "external/"))


def action_digest(owner, mnemonic, args):
    return hashlib.sha256(
        json.dumps([owner, mnemonic, args], separators=(",", ":")).encode()
    ).hexdigest()


def pairs(option, items):
    return [word for value in items for word in (option, value)]


class Plan:
    def __init__(self, data, label):
        require(
            re.fullmatch(r"//([a-zA-Z0-9_/-]*):[a-zA-Z0-9_]+", label), "invalid target"
        )
        self.label = label
        self.package, self.name = label[2:].split(":")
        require(
            all(p not in ("", ".", "..") for p in Path(self.package).parts)
            and not self.package.startswith("/"),
            "invalid package",
        )
        target = index(data["targets"])
        fragments = index(data["pathFragments"])
        sets = index(data["depSetOfFiles"])

        @cache
        def path(fragment):
            row = fragments[fragment]
            prefix = path(row["parentId"]) + "/" if row.get("parentId") else ""
            return prefix + row["label"]

        artifacts = index(data["artifacts"])
        self.files = {i: path(v["pathFragmentId"]) for i, v in artifacts.items()}

        def artifact(key):
            return self.files[key], artifacts[key].get("isTreeArtifact", False)

        @cache
        def contents(key):
            row = sets[key]
            return frozenset(row.get("directArtifactIds", ())).union(
                *(contents(i) for i in row.get("transitiveDepSetIds", ()))
            )

        self.nodes = defaultdict(list)
        self.paths = {}
        self.outputs = {}
        library_edges = {}
        for node in data["actions"]:
            mnemonic = node["mnemonic"]
            owner = target[node["targetId"]]["label"]
            if not mnemonic.startswith("Rattle"):
                continue
            require(mnemonic != "RattleTake", "precomputed proof substituted")
            self.nodes[owner, mnemonic].append(node)
            args = node["arguments"]
            for arg in args:
                require(
                    arg.split("=")[0] not in BLOCKED, f"forbidden action option {arg}"
                )
                require(
                    "checked.sh" not in arg and "/build/checked/" not in arg,
                    "checked substitution",
                )
            skips = flags(args, "--unproved-module")
            upstream = re.fullmatch(r"@@rattle\+//library/(\w+):\1(?:\.tests)?", owner)
            expected = (
                EXCLUSIONS.get(upstream[1], [])
                if upstream and mnemonic == "RattleTheorem"
                else []
            )
            require(
                skips == expected, f"unexpected module coverage for {owner} {mnemonic}"
            )
            env = node.get("environmentVariables", [])
            check_environment(env, mnemonic)
            require(not node.get("paramFiles"), "unrecognized Rattle parameter file")
            inputs = frozenset().union(
                *(contents(i) for i in node.get("inputDepSetIds", ()))
            )
            key = node["actionKey"]
            require(key not in self.paths, "duplicate Rattle action key")
            self.paths[key] = {self.files[i] for i in inputs}
            require(len(self.paths[key]) == len(inputs), "overlapping input paths")
            self.outputs[key] = sorted(artifact(i) for i in node["outputIds"])
            if mnemonic != "RattlePublish":
                require(
                    "bazel-out/k8-fastbuild/bin/external/rattle+/rattle"
                    in self.paths[key],
                    "compiler missing from inputs " + owner + " " + mnemonic,
                )
            if owner.startswith("@@rattle+//"):
                name = self.output(node)
                require(name not in library_edges, "repeated upstream producer")
                library_edges[name] = action_digest(
                    owner,
                    mnemonic,
                    [
                        args,
                        sorted(map(artifact, inputs)),
                        self.outputs[key],
                        env,
                    ],
                )
            else:
                require(owner in (label, label + ".tests"), "unexpected Rattle owner")
                if mnemonic in EDGES["application"]:
                    deps = sorted(
                        artifact(i) for i in inputs if external(self.files[i])
                    )
                    require(
                        action_digest("external", mnemonic, deps)
                        == EDGES["application"][mnemonic],
                        "changed external inputs on " + mnemonic,
                    )

        require(
            library_edges == EDGES["rattle"], "upstream action dependencies changed"
        )

        measured = {}
        for (owner, mnemonic), items in self.nodes.items():
            if owner.startswith("@@rattle+//") and mnemonic in LIBRARY_STEPS:
                for node in items:
                    key = self.output(node)
                    require(key not in measured, "repeated library action")
                    measured[key] = action_digest(owner, mnemonic, node["arguments"])
        require(
            measured == PINNED["proofActions"],
            "unexpected standard library proof graph",
        )
        self.program = [self.one(label, phase) for phase in PRIMARY]
        theorem, verdict, publish = self.program
        self.validation = self.one(
            label + ".tests", "RattleTheorem", suffix=".tests.theorem"
        )
        self.program.append(self.validation)
        self.bodies = self.one(label, "RattleBodies")
        self.program.append(self.bodies)
        require(
            len({x["configurationId"] for x in self.program}) == 1,
            "configuration mismatch",
        )
        require(
            len({x["actionKey"] for x in self.program}) == len(self.program),
            "duplicate action key",
        )
        ta, va, pa = [x["arguments"] for x in (theorem, verdict, publish)]
        self.compiler = ta[0]
        self.binary = self.output(publish)
        end = str(Path(self.package) / self.name)
        require(
            re.fullmatch(r"bazel-out/[^/]+/bin/" + re.escape(end), self.binary),
            "wrong ELF output",
        )
        self.bin_root = self.binary.removesuffix(end)
        self.tool_root = self.bin_root + "external/rattle+/"
        require(self.compiler == self.tool_root + "rattle", "unexpected prover")
        require(
            ta[:2] == [self.compiler, "theorem"]
            and va[:2] == [self.compiler, "verdict"],
            "wrong steps",
        )
        for action, suffix, logic in (
            (theorem, ".theorem", "checked_logic"),
            (verdict, ".verdict", "checked_linux_logic"),
            (self.validation, ".tests.theorem", "checked_logic"),
        ):
            args = action["arguments"]
            # Per proofs.bzl _run_step, the compiler trusts a cache next to
            # its result. Declaring the tree output makes Bazel empty it.
            filename = self.output(action)
            require(
                self.outputs[action["actionKey"]]
                == [(filename, False), (filename + ".cache", True)],
                "missing or extra proof output on " + filename,
            )
            require(
                args[0] == self.compiler and flags(args, "--crate-name") == [self.name],
                "wrong crate or compiler",
            )
            require(
                flags(args, "--output")
                == [self.output(action)]
                == [self.binary + suffix],
                "wrong proof output",
            )
            require(
                flags(args, "--checked-logic") == [self.tool_root + "bazel/" + logic],
                "wrong checked logic",
            )
            require(
                (self.tool_root + "bazel/" + logic) in self.inputs(action),
                "missing logic edge",
            )
        require(
            "--tests" not in ta and "--tests" in self.validation["arguments"],
            "wrong test closure",
        )
        require("--tests" not in va and "--if-io-tests" not in va, "test-only verdict")
        require(
            pa
            == [
                "/bin/bash",
                "-c",
                'cp "$1" "$2"',
                "",
                self.binary + ".verdict",
                self.binary,
            ],
            "unexpected publish action",
        )
        require(
            {self.output(verdict)} == self.inputs(publish)
            and self.outputs[publish["actionKey"]] == [(self.binary, False)],
            "missing verdict to publish edge",
        )
        self.check_bodies()
        require(
            {f for f in self.inputs(verdict) if not external(f)}
            == {self.output(theorem), self.output(self.bodies)},
            "wrong application bodies or theorem to verdict edge",
        )
        linked = [self.tool_root + f"library/{lib}/{lib}.theorem" for lib in STDLIB] + [
            self.output(theorem)
        ]
        require(
            [v for v in va if v.endswith(".theorem")] == linked, "wrong theorem closure"
        )
        require(set(linked) <= self.inputs(verdict), "missing theorem to verdict edge")
        for lib, expected in zip(STDLIB, linked):
            owner = f"@@rattle+//library/{lib}:{lib}"
            dependency = self.one(owner, "RattleTheorem")
            require(self.output(dependency) == expected, f"{lib} theorem disconnected")
        self.linked = linked
        self.check_grammar(theorem)
        self.check_grammar(self.validation)
        self.check_grammar(verdict)
        require(
            not any(p.endswith(".verdict.axioms") for p in self.files.values()),
            "axiom artifact declared",
        )

    def check_bodies(self):
        body = self.binary + ".rtb"
        export = self.binary + ".rtg"
        direct = [self.tool_root + f"library/{name}/{name}" for name in ("core", "std")]
        expected = [
            self.compiler,
            "bodies",
            "--crate-name",
            self.name,
            "--threads",
            "1",
            "--output",
            body,
            *pairs("--interface", [lib + ".rti" for lib in direct]),
            *pairs("--codegen-interface", [lib + ".rtc" for lib in direct]),
            "--export-output",
            export,
            str(Path(self.package) / "src/main.rt"),
        ]
        require(
            self.bodies["arguments"] == expected
            and self.output(self.bodies) == body
            and self.outputs[self.bodies["actionKey"]]
            == [(body, False), (export, False)],
            "unexpected body producer",
        )

    def check_grammar(self, node):
        """Compare every application option, including logic and interfaces."""
        test = node is self.validation
        verdict = node is self.program[1]
        step = "verdict" if verdict else "theorem"
        prefix = self.tool_root
        logic = list(PINNED["logic"])
        if verdict:
            logic.append("RattleLinuxHost=external/rattle+/logic/linux/host/src")
        libs = [prefix + f"library/{lib}/{lib}" for lib in STDLIB]
        checked = "checked_linux_logic" if verdict else "checked_logic"
        hashes = "linux_logic.hashes" if verdict else "logic.hashes"
        argv = node["arguments"]
        expected = [self.compiler, step, "--crate-name", self.name]
        if test:
            expected.append("--tests")
        expected.extend(
            [
                "--output",
                self.output(node),
                "--threads",
                "12",
                "--logic-hashes",
                prefix + "bazel/" + hashes,
                *pairs("--logic", logic),
                "--checked-logic",
                prefix + "bazel/" + checked,
            ]
        )
        if verdict:
            expected.extend(
                pairs("--bodies", [lib + ".rtb" for lib in [*libs, self.binary]])
            )
            expected.extend(self.linked)
        else:
            expected.extend(pairs("--interface", [libs[0] + ".rti", libs[-1] + ".rti"]))
            expected.extend(pairs("--contracts", [lib + ".contracts" for lib in libs]))
            for option in ("--antt", "--spec"):
                expected.extend(pairs(option, flags(argv, option)))
            expected.extend(["--untracked", str(Path(self.package) / "src/main.rt")])
        require(argv == expected, f"unexpected {step} arguments on {self.output(node)}")

    def one(self, label, step, suffix=""):
        return unique(
            (a for a in self.nodes[label, step] if self.output(a).endswith(suffix)),
            label + " " + step,
        )

    def inputs(self, action):
        return self.paths[action["actionKey"]]

    def output(self, action):
        require(
            action["primaryOutputId"] in action["outputIds"], "invalid primary output"
        )
        return self.files[action["primaryOutputId"]]

    def sources(self, root):
        """Require complete source, specification and proof membership."""
        expected = {}
        for folder in ("src", "specs", "lemmas", "proofs"):
            for path in sorted((root / self.package / folder).rglob("*")):
                require(not path.is_symlink(), f"symlink in checked crate: {path}")
                if path.is_file():
                    expected[path.relative_to(root).as_posix()] = sha(path)
        entry = str(Path(self.package) / "src/main.rt")
        require(entry in expected, "missing main.rt")
        self.runtime_files = {
            f for f in expected if Path(f).relative_to(self.package).parts[0] == "src"
        }
        require(
            {f for f in self.inputs(self.bodies) if not external(f)}
            == self.runtime_files,
            "body source closure mismatch",
        )
        for action in (self.program[0], self.validation):
            inputs = self.inputs(action)
            args = action["arguments"]
            require(
                set(expected) == {f for f in inputs if not external(f)},
                f"missing declared inputs: {sorted(set(expected) - inputs)}",
            )
            require(args[-1] == entry, "wrong crate root")
            spec, proofs = set(), set()
            for filename in expected:
                f = Path(filename).relative_to(self.package)
                if f.parts[0] in ("specs", "lemmas"):
                    spec.add(filename)
                elif f.parts[0] == "proofs":
                    proofs.add(filename)
                    if f.parts[1] in ("Impls.antt", "Impls"):
                        spec.add(filename)
            for flag, files in [("--spec", spec), ("--antt", proofs)]:
                wanted = []
                for filename in files:
                    f = Path(filename).relative_to(self.package)
                    name = f.relative_to(f.parts[0]).as_posix()
                    if f.parts[0] == "lemmas":
                        name = "Lemmas/" + name
                    if f.parts[0] == "proofs" and flag == "--spec":
                        name = "../" + f.as_posix()
                    wanted.append(name + "=" + filename)
                require(
                    sorted(flags(args, flag)) == sorted(wanted),
                    f"{flag} closure mismatch",
                )
        return expected


def spawns(log):
    """Bazel 9.3.1 concatenates pretty-printed JSON objects with no separator."""
    decoder = json.JSONDecoder()
    with log.open(encoding="utf-8") as inp:
        pending = ""
        while True:
            chunk = inp.read(1 << 20)
            pending += chunk
            start = 0
            while start < len(pending):
                while start < len(pending) and pending[start].isspace():
                    start += 1
                if start == len(pending):
                    break
                try:
                    record, start_next = decoder.raw_decode(pending, start)
                except json.JSONDecodeError:
                    if not chunk:
                        raise
                    break
                require(isinstance(record, dict), "malformed spawn")
                yield record
                start = start_next
            if not chunk:
                return
            pending = pending[start:]


def file_digest(records, file):
    record = unique((r for r in records if r["path"] == file), file)
    digest = record["digest"]
    require(
        digest["hashFunctionName"] == "SHA-256"
        and re.fullmatch("[a-f0-9]{64}", digest["hash"]),
        "missing SHA-256 for " + file,
    )
    return digest["hash"]


def tree_digest(records, directory):
    """Bazel records the files of a directory artifact under its path."""
    items = {}
    for record in records:
        name = record["path"]
        if name == directory or name.startswith(directory + "/"):
            require(name not in items, "repeated tree entry")
            items[name] = file_digest([record], name)
    require(items, "missing tree artifact " + directory)
    encoded = json.dumps(items, sort_keys=True, separators=(",", ":")).encode()
    return {"count": len(items), "sha256": hashlib.sha256(encoded).hexdigest()}


def matching_files(records, names):
    """Hash each requested file once. Do not silently drop missing inputs."""
    items = {}
    for row in records:
        name = row["path"]
        if name in names:
            require(name not in items, "duplicate input " + name)
            items[name] = file_digest([row], name)
    require(
        names == items.keys(), "missing inputs " + str(sorted(names - items.keys())[:5])
    )
    return items


def logic_sources(records):
    names = {row["path"] for row in records if row["path"].startswith("external/")}
    require(names, "no upstream logic inputs")
    items = matching_files(records, names)
    encoded = json.dumps(items, sort_keys=True, separators=(",", ":")).encode()
    return {"count": len(items), "sha256": hashlib.sha256(encoded).hexdigest()}


def check_run(record):
    require(
        record["exitCode"] == 0 and not record["status"],
        "spawn did not complete successfully",
    )
    require(record["cacheHit"] is False, "cached spawn cannot prove execution")
    require(
        record["runner"]
        in ("processwrapper-sandbox", "linux-sandbox", "local", "standalone"),
        "unexpected runner " + record["runner"],
    )
    require("startTime" in record["metrics"], "no process start time")


def execution(plan, log, sources, compiler_sha):
    # These actions must be present in THIS invocation even for a warm recheck.
    needed = {plan.output(node): node for node in plan.program}
    found = {}
    evidence = []
    observed = defaultdict(int)
    library_inputs = {}
    raw_logic = {}
    for record in spawns(log):
        step = record["mnemonic"]
        observed[step] += 1
        if step.startswith("Rattle"):
            require(step != "RattleTake", "took a precomputed proof")
            for arg in record["commandArgs"]:
                require(arg.split("=")[0] not in BLOCKED, "unexpected argument " + arg)
                require("checked.sh" not in arg, "substituted prover")
        for out in set(record["listedOutputs"]).intersection(needed):
            require(out not in found, "multiple producers of " + out)
            node = needed[out]
            check_run(record)
            require(step == node["mnemonic"], "wrong producer of " + out)
            check_environment(record["environmentVariables"], step)
            declared = [name for name, _ in plan.outputs[node["actionKey"]]]
            require(
                sorted(record["listedOutputs"]) == declared,
                "unexpected declared execution outputs on " + out,
            )
            label = plan.label + (".tests" if node is plan.validation else "")
            require(
                record["targetLabel"] == label, "wrong target " + record["targetLabel"]
            )
            require(
                record["commandArgs"] == node["arguments"],
                "execution arguments differ for " + out,
            )
            if step != "RattlePublish":
                require(
                    file_digest(record["inputs"], plan.compiler) == compiler_sha,
                    "wrong compiler hash",
                )
                trees = set(flags(node["arguments"], "--checked-logic"))
                expected_files = plan.inputs(node) - trees
                recorded_files = matching_files(record["inputs"], expected_files)
                for row in record["inputs"]:
                    path = row["path"]
                    require(
                        path in expected_files
                        or any(path == t or path.startswith(t + "/") for t in trees),
                        "undeclared spawn input " + path,
                    )
                library_inputs[out] = {
                    k: v
                    for k, v in recorded_files.items()
                    if k.startswith(plan.tool_root) and k != plan.compiler
                }
                if trees:
                    tree = unique(trees, "logic tree")
                    digest = logic_sources(record["inputs"])
                    require(
                        raw_logic.setdefault(tree, digest) == digest,
                        "mixed logic sources",
                    )
            if step == "RattleTheorem":
                for path, digest in sources.items():
                    require(
                        file_digest(record["inputs"], path) == digest,
                        "changed theorem input " + path,
                    )
            if step == "RattleBodies":
                for path in plan.runtime_files:
                    require(
                        file_digest(record["inputs"], path) == sources[path],
                        "changed body input " + path,
                    )
            found[out] = record
            evidence.append(
                {
                    "actionKey": node["actionKey"],
                    "target": label,
                    "mnemonic": step,
                    "configuration": node["configurationId"],
                    "output": out,
                    "declared": declared,
                    "sha256": file_digest(record["actualOutputs"], out),
                    "runner": record["runner"],
                    "cacheHit": record["cacheHit"],
                    "exitCode": record["exitCode"],
                    "metrics": record["metrics"],
                }
            )
    require(
        set(found) == set(needed),
        f"missing executions: {sorted(set(needed) - set(found))}",
    )
    theorem, verdict, publish = [plan.output(a) for a in plan.program[:3]]
    for parent, child in (
        (theorem, verdict),
        (plan.output(plan.bodies), verdict),
        (verdict, publish),
    ):
        require(
            file_digest(found[parent]["actualOutputs"], parent)
            == file_digest(found[child]["inputs"], parent),
            "different bytes on edge " + parent + " to " + child,
        )
    closure = {p: file_digest(found[verdict]["inputs"], p) for p in plan.linked}
    logic = {}
    for output in (theorem, verdict, plan.output(plan.validation)):
        record = found[output]
        directory = unique(
            flags(record["commandArgs"], "--checked-logic"), "checked logic"
        )
        tree = tree_digest(record["inputs"], directory)
        require(logic.setdefault(directory, tree) == tree, "mixed checked logic")
    v = file_digest(found[verdict]["actualOutputs"], verdict)
    require(
        file_digest(found[publish]["actualOutputs"], publish) == v,
        "publication changed verdict",
    )
    return {
        "executed": sorted(evidence, key=lambda x: x["output"]),
        "spawnCounts": dict(observed),
        "verdictInputs": closure,
        "logicInputs": logic,
        "logicSources": raw_logic,
        "libraryInputs": library_inputs,
        "verdictSha256": v,
        "publishedSha256": v,
    }


def events(log, target, *, disk_cache=None, original_log=None):
    canonical = []
    finishes = []
    starts = []
    with log.open() as stream:
        for line in stream:
            event = json.loads(line)
            command = event.get("structuredCommandLine", {})
            if command.get("commandLineLabel") == "canonical":
                canonical.append({v["sectionLabel"]: v for v in command["sections"]})
            if "finished" in event:
                finishes.append(event["finished"])
            if "started" in event:
                starts.append(event["started"])
    start = unique(starts, "Bazel invocation")
    finish = unique(finishes, "Bazel completion")
    require(
        finish.get("overallSuccess") and finish["exitCode"]["name"] == "SUCCESS",
        "build failed",
    )
    args = unique(canonical, "canonical command line")
    require(args["command"]["chunkList"]["chunk"] == ["build"], "expected build")
    require(
        args["residual"]["chunkList"]["chunk"] == [target],
        "build requested a different target",
    )
    options = defaultdict(list)
    for opt in args["command options"]["optionList"]["option"]:
        options[opt["optionName"]].append(opt.get("optionValue", ""))
    require(
        options["define"] and set(options["define"]) == {"checked=off"},
        "expected checked=off",
    )
    require(options["lockfile_mode"] == ["error"], "mutable resolution")
    require(not options["output_groups"], "partial output request")
    require(
        options["disk_cache"] == ([] if disk_cache is None else [str(disk_cache)]),
        "unexpected disk cache",
    )
    require(
        not options["remote_executor"] and not options["remote_cache"],
        "external build or cache",
    )
    require(set(options["run_validations"]) <= {"1", "true"}, "validation disabled")
    require(start["buildToolVersion"] == "9.3.1", "unexpected Bazel release")
    recorded = log if original_log is None else original_log
    require(
        options["execution_log_json_file"] == [str(recorded.with_name("spawns.json"))]
        and options["build_event_json_file"] == [str(recorded)],
        "cross-run log path",
    )
    return {
        "workspace": start["workspaceDirectory"],
        "invocationId": start["uuid"],
        "bazel": start["buildToolVersion"],
        "start": start["startTime"],
        "finish": finish["finishTime"],
        "status": finish["exitCode"]["name"],
    }


def audit(
    root, bundle, target, compiler_sha, *, original=None, measured_upstream=False
):
    """Reconcile a live workspace, or an archive with independently pinned worker paths."""
    require((bundle / "build.exit").read_text().strip() == "0", "Bazel did not exit 0")
    original_root, original_bundle = (
        (root.resolve(), bundle.resolve()) if original is None else original
    )
    cache = original_root.parent / "upstream-cache" if measured_upstream else None
    result = events(
        bundle / "events.jsonl",
        target,
        original_log=original_bundle / "events.jsonl",
        disk_cache=cache,
    )

    def read(name):
        return json.loads((bundle / name).read_bytes())

    command = read("build.command.json")
    probe = read("analysis.command.json")
    require(
        command["cwd"] == probe["cwd"] == result["workspace"] == str(original_root),
        "different execution workspace",
    )
    bazel = ["bazel", "--nosystem_rc", "--nohome_rc", "--batch"]
    locked = ["--define", "checked=off", "--lockfile_mode=error", "--jobs=4"]
    require(
        command["argv"]
        == [
            *bazel,
            "build",
            *locked,
            *(["--disk_cache=" + str(cache)] if cache is not None else []),
            "--invocation_id=" + result["invocationId"],
            "--execution_log_json_file=" + str(original_bundle / "spawns.json"),
            "--build_event_json_file=" + str(original_bundle / "events.jsonl"),
            target,
        ],
        "different Bazel invocation",
    )
    require(
        probe["argv"]
        == [
            *bazel,
            "aquery",
            *locked,
            "--include_commandline",
            "--include_param_files",
            "--output=jsonproto",
            "deps(" + target + ")",
        ],
        "different graph invocation",
    )
    metrics = read("build.metrics.json")
    require(
        metrics["exitCode"] == 0
        and not metrics["timeout"]
        and metrics["logSha256"] == sha(bundle / "build.log"),
        "inconsistent process record",
    )
    analysis = read("analysis.metrics.json")
    require(
        analysis["exitCode"] == 0
        and not analysis["timeout"]
        and analysis["logSha256"] == sha(bundle / "analysis.log")
        and (bundle / "analysis.exit").read_text().strip() == "0"
        and analysis["stdoutSha256"] == sha(bundle / "aquery.json"),
        "unbound analysis graph",
    )
    require(
        datetime.fromisoformat(analysis["end"])
        <= datetime.fromisoformat(metrics["start"]),
        "out-of-order graph",
    )
    plan = Plan(read("aquery.json"), target)
    sources = plan.sources(root)
    result.update(execution(plan, bundle / "spawns.json", sources, compiler_sha))
    if measured_upstream:
        # All local steps must still execute. An extra cached step is a
        # controller violation here, even if it wasn't used by this target.
        for row in spawns(bundle / "spawns.json"):
            require(row["cacheHit"] is False, "unexpected fresh-build cache hit")
        result["measuredUpstream"] = str(cache)
    require(read("sources.json") == sources, "source manifest changed")
    lower = datetime.fromisoformat(result["start"])
    upper = datetime.fromisoformat(result["finish"])
    require(
        datetime.fromisoformat(metrics["start"])
        <= lower
        <= upper
        <= datetime.fromisoformat(metrics["end"]),
        "build event outside measured process lifetime",
    )
    for action in result["executed"]:
        require(
            lower <= datetime.fromisoformat(action["metrics"]["startTime"]) <= upper,
            "execution belongs to a different invocation",
        )
    for name in ("program.verdict", "program"):
        path = bundle / name
        require(
            not path.is_symlink() and sha(path) == result["verdictSha256"],
            "wrong archive bytes: " + name,
        )
        with path.open("rb") as stream:
            header = stream.read(20)
        require(
            header[:6] == b"\x7fELF\x02\x01" and header[18:] == b"\x3e\x00",
            "not x86-64 ELF",
        )
    require(not (bundle / "program.verdict.axioms").exists(), "unaccounted axiom list")
    result.update(
        {
            "target": target,
            "compilerSha256": compiler_sha,
            "archivedSha256": sha(bundle / "program"),
            "sources": sources,
            "exclusions": EXCLUSIONS,
            "axioms": [],
            "justification": "No axiom flags in the pinned graph or executed Rattle actions. The pinned rule declares an axiom output only for nonempty declarations in an ordinary binary.",
            "logs": {
                k: sha(bundle / k)
                for k in (
                    "aquery.json",
                    "events.jsonl",
                    "spawns.json",
                    "build.exit",
                    "build.log",
                    "sources.json",
                    "analysis.log",
                    "analysis.command.json",
                    "analysis.metrics.json",
                    "build.command.json",
                    "build.metrics.json",
                )
            },
        }
    )
    return result


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("target")
    cli.add_argument("bundle", type=Path)
    cli.add_argument("compiler_sha")
    opts = cli.parse_args()
    print(
        json.dumps(
            audit(Path.cwd(), opts.bundle, opts.target, opts.compiler_sha),
            sort_keys=True,
            indent=2,
        )
    )
