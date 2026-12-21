"""Reconstruct the two diagnostic scripts and verify their complete runfile closure."""
from collections import Counter, defaultdict
from datetime import datetime
import functools
import re

from records import (BIN, COMPILER, E, HEX, RULES, digest, identity, keyed, need, one, raw,
                     read, relative, same, sha, stream, unique)
from roster import RUN_NAMES

CHECKED = BIN + "external/rattle+/bazel/checked_logic"
BOOTSTRAP = "external/rattle+/build/rattle"
SETUP = "external/bazel_tools/tools/genrule/genrule-setup.sh"
FAST = "060db1ce816a256d28a878df4c169a62aeaa4d8240ab5c5cf71e6a2c349378f2"
# Reviewed hello graph argument vectors for the two authoring units.
THEOREMS = ("21a3a41b62465afd4d5272b40af24bd19278d1f0af680eece17ccafa288885f5",
            "479b72efe116e43ffa82d9d63c521a5a9f073565349a35f943a14fb318a332f3")


class Graph:
    def __init__(self, doc):
        self.targets = keyed(doc["targets"])
        self.classes = keyed(doc["ruleClasses"])
        self.files = keyed(doc["artifacts"])
        self.groups = keyed(doc["depSetOfFiles"])
        self.nodes = keyed(doc["pathFragments"])
        self.configs = keyed(doc["configuration"])
        self.actions = defaultdict(list)
        self.artifacts = unique((self.path(n), n) for n in self.files)
        for node in doc["actions"]:
            if node.get("primaryOutputId"):
                self.actions[self.path(node["primaryOutputId"])].append(node)

    @functools.cache
    def fragment(self, number):
        node = self.nodes[number]
        label = relative(node["label"])
        need("/" not in label, "fragment-component")
        return (self.fragment(node["parentId"]) + "/" if node.get("parentId") else "") + label

    def path(self, number):
        return self.fragment(self.files[number]["pathFragmentId"])

    @functools.cache
    def ids(self, number):
        group = self.groups[number]
        values = set(group.get("directArtifactIds", []))
        for child in group.get("transitiveDepSetIds", []):
            values.update(self.ids(child))
        return values

    def paths(self, ids):
        return unique((self.path(n), self.files[n].get("isTreeArtifact", False)) for n in ids)

    def action(self, primary):
        node = one(self.actions[primary], "ambiguous-graph-action")
        config = self.configs[node["configurationId"]]
        need(config["checksum"] == FAST and config["mnemonic"] == "k8-fastbuild" and
             not config.get("isTool") and HEX.fullmatch(node["actionKey"]) and
             node["primaryOutputId"] in node["outputIds"], "graph-configuration")
        incoming = set().union(*(self.ids(n) for n in node["inputDepSetIds"]))
        return (self.targets[node["targetId"]], node, self.paths(incoming), self.paths(node["outputIds"]))


def artifacts(entries, planned):
    data = {}
    for entry in entries:
        name, d = relative(entry["path"]), entry["digest"]
        need(name not in data and not entry.get("symlinkTargetPath") and
             d["hashFunctionName"] == "SHA-256" and HEX.fullmatch(d["hash"]), "spawn-digest")
        data[name] = d["hash"]
    leaves = {n for n, tree in planned.items() if not tree}
    trees = planned.keys() - leaves
    need(leaves <= data.keys(), "missing-dependency")
    found = {one((n for n in trees if name.startswith(n + "/")), "unexpected-dependency")
             for name in data.keys() - leaves}
    need(trees == found, "empty-tree")
    return data


def locked_source(entries, name):
    """Resolve relative SDK link metadata in memory, never against the local filesystem."""
    todo = ("lib/upstream/rattle/" + relative(name)).split("/")
    parts, seen = [], set()
    while todo:
        component = todo.pop(0)
        if component == "..":
            need(len(parts) > 2, "sdk-link-escape")
            parts.pop()
            continue
        need(component not in ("", "."), "sdk-link-component")
        path = "/".join([*parts, component])
        entry = entries[path]
        if entry["kind"] == "link":
            need(path not in seen and len(seen) < 32, "sdk-link-cycle")
            seen.add(path)
            todo = entry["target"].split("/") + todo
        elif todo:
            need(entry["kind"] == "directory", "sdk-link-parent")
            parts.append(component)
        else:
            need(entry["kind"] == "file", "sdk-source-file")
            return entry["sha256"]
    need(False, "sdk-link-missing")


def closure(graph, rows, capture, inputs, lib, entries, setup):
    # The first command builds the launcher dependencies. Cached metrics can refer
    # to the original producer and do not imply execution in this process tree.
    data, outputs, actions = {}, set(), {}
    cold = Counter()
    compiler_sizes = set()
    compiler_inputs = 0
    for row in rows:
        primary = one((k for k in row["listedOutputs"] if k in graph.actions), "spawn-primary")
        target, node, deps, products = graph.action(primary)
        remote = row["cacheHit"] is True
        need(primary not in actions and row["targetLabel"] == target["label"] and
             row["mnemonic"] == node["mnemonic"] and row["commandArgs"] == node["arguments"]
             and sorted(row["listedOutputs"]) == sorted(products) and row["exitCode"] == 0
             and row["status"] == "" and row["runner"] == ("disk cache hit" if remote else "processwrapper-sandbox"),
             "dependency-action")
        env = unique((p["name"], p["value"]) for p in row.get("environmentVariables", []))
        same(env, unique((p["key"], p["value"]) for p in node.get("environmentVariables", [])),
             "dependency-environment")
        if not remote:
            start = datetime.fromisoformat(row["metrics"]["startTime"])
            need(row["cacheHit"] is False and row["targetLabel"] == "//runtime:runtime" and
                 row["commandArgs"][0] == COMPILER and datetime.fromisoformat(capture["start"]) <= start <=
                 datetime.fromisoformat(capture["finish"]), "runtime-action")
            cold[row["mnemonic"]] += 1
        inbound = artifacts(row["inputs"], deps)
        outbound = artifacts(row["actualOutputs"], products)
        need(not (outputs & outbound.keys()) and not (inbound.keys() & outbound.keys()), "output-collision")
        for key, pin in (inbound | outbound).items():
            need(data.setdefault(key, pin) == pin, "dependency-drift")
        outputs.update(outbound)
        actions[primary] = dict(target=target["label"], mnemonic=node["mnemonic"], key=node["actionKey"],
                                argv=identity(node["arguments"]), inputs=identity(deps), outputs=identity(products))
        if primary == COMPILER:
            need(node["mnemonic"] == "Genrule" and target["label"] == "@@rattle+//:bootstrapped" and
                 node["arguments"] == ["/bin/bash", "-c", f"source {SETUP}; cp {BOOTSTRAP} {COMPILER}"] and
                 inbound == {SETUP: setup, BOOTSTRAP: lib["compilerSha256"]} and
                 outbound == {COMPILER: lib["compilerSha256"]}, "bootstrap-copy")
        if COMPILER in inbound:
            compiler_inputs += 1
        for item in row["inputs"] + row["actualOutputs"]:
            if item["path"] in (BOOTSTRAP, COMPILER):
                compiler_sizes.add(item["digest"]["sizeBytes"])
    size = one(compiler_sizes, "compiler-length-conflict")
    need(size.isdigit() and int(size) > 0 and data[COMPILER] == lib["compilerSha256"]
         and compiler_inputs + 1 == capture["spawns"]["compilerReferences"] and
         cold == {"RattleContracts": 1, "RattleInterface": 1}, "compiler-spawn-coverage")
    # Authenticate source trees and all unproduced leaves against measured locks.
    products = lib["library"]["proof-products.json"]
    logic = {k: v for k, v in data.items() if k.startswith(CHECKED + "/")}
    sources = {k: data[k] for k in graph.action(CHECKED)[2] if k.startswith("external/")}
    for label, files in (("logic.json", logic), ("logic-sources.json", sources)):
        same(dict(count=len(files), sha256=identity(files)), lib["library"][label][CHECKED], "logic-closure")
    for path, value in data.items():
        if path in products:
            need(products[path] == value, "library-input")
        elif path in outputs or path == SETUP:
            continue
        elif path.startswith("external/rattle+/"):
            need(locked_source(entries, path.removeprefix("external/rattle+/")) == value, "sdk-source")
        elif path.startswith("external/rattle++call_table+call_table/"):
            need(sources[path] == value, "call-table-input")
        else:
            need(path.startswith("runtime/") and inputs["runtime"][path[8:]] == value, "runtime-source")
    need(COMPILER in actions and CHECKED in actions and len(actions) == 13 and compiler_inputs == 11,
         "dependency-profile")
    need(identity(actions) == "180c73aa875f371ccabd10afce153149df28c82bfd542b75257c9fbbf16af6e6",
         "reviewed-dependency-graph")
    return data, dict(compilerBytes=int(size), compilerInputs=compiler_inputs, compilerOutputs=1,
                      cachedActions=len(actions) - sum(cold.values()), uncachedActions=dict(cold),
                      graphActionsSha256=identity(actions), logicFiles=len(logic), logicSources=len(sources))


def short(path):
    name = relative(path).removeprefix(BIN)
    return "../" + name[9:] if name.startswith("external/") else name


def runfile(path):
    name = short(path)
    return name[3:] if name.startswith("../") else "_main/" + name


def words(var, values):
    return [word for value in values for word in (var, value)]


def quote(values):
    need(all(re.fullmatch(r"[a-zA-Z0-9._+/=-]+", v) for v in values), "unexpected-argument")
    return " ".join("'" + value + "'" for value in values)


def script(template, args, index):
    # Reconstruct dev.bzl's _SCRIPT text, including Starlark brace and quote rules.
    name = RUN_NAMES[index].removesuffix(".dev")
    need(identity(args) == THEOREMS[index] and args[:4] == [COMPILER, "theorem", "--crate-name", "hello"]
         and ("--tests" in args) == bool(index) and args[-2:] == ["--untracked", "app/src/main.rt"]
         and all(flag not in args for flag in ("--axiom", "--unproved-module", "--processor", "--only")),
         "unsupported-theorem")

    def options(flag):
        return [args[n + 1] for n, word in enumerate(args) if word == flag]

    need(options("--output") == [BIN + "app/" + name + ".theorem"]
         and options("--checked-logic") == [CHECKED], "theorem-output")
    hashes = short(one(options("--logic-hashes"), "logic-hashes"))
    common = ["--trial", "--crate-name", "hello"]
    if index:
        common.append("--tests")
    common += ["--logic-hashes", hashes, "--checked-logic", short(CHECKED)]
    common += words("--logic", [key + "=" + short(value)
                                for key, value in (v.split("=", 1) for v in options("--logic"))])
    for flag in ("--interface", "--codegen-interface", "--contracts"):
        common += words(flag, [short(v) for v in options(flag)])
    records = [v + ".records" for v in options("--contracts")]
    common += words("--records", [short(v) for v in records])
    fields = dict(common=quote(common), hashes=quote([hashes]), name="hello",
                  proofs=" " + quote(words("--antt", options("--antt"))), rattle=short(COMPILER),
                  root=quote([args[-1]]), specs=quote(words("--spec", options("--spec"))))
    for key, value in fields.items():
        template = template.replace("{" + key + "}", value)
    return template.replace("{{", "{").replace("}}", "}").encode(), records


def reconstruct(graph, deps, inputs, unit, index, template):
    name = RUN_NAMES[index]
    base = name.removesuffix(".dev")
    primary = BIN + "app/" + base + ".theorem"
    target, node, paths, products = graph.action(primary)
    need(target["label"] == "//app:" + base and node["mnemonic"] == "RattleTheorem"
         and graph.classes[target["ruleClassId"]]["name"] == ("_library" if index else "_binary")
         and products == {primary: False, primary + ".cache": True}
         and {n for n, tree in paths.items() if tree} == {CHECKED}, "theorem-graph")
    rebuilt, records = script(template, node["arguments"], index)
    actual = {"app/" + k: v for k, v in inputs["app"].items() if k != "BUILD.bazel"}
    need({k for k in paths if k.startswith("app/")} == actual.keys() and COMPILER in paths,
         "theorem-file-scope")
    expected = unique((runfile(k), actual[k] if k in actual else deps[k])
                      for k in [*(p for p in paths if p != CHECKED), *records,
                                *(p for p in deps if p.startswith(CHECKED + "/"))])
    expected["_main/app/" + name] = digest(rebuilt)
    same(unit["runfiles"], expected, "complete-runfiles")
    same(unit["inputs"], actual, "current-unit-inputs")
    need(unit["launcherSha256"] == digest(rebuilt) and unit["target"] == "//app:" + name
         and unit["commands"] == [f"check/link/dev/{index}/launch.command.json"] and
         unit["originRunId"] is None and unit["before"] == {} and len(unit["after"]) > 1 and
         {relative(k) for k in unit["after"] if not k.endswith(".oantt")} == {"judged"} and
         all(HEX.fullmatch(v) for v in unit["after"].values()) and
         all(unit[k] == [] for k in ("invalidated", "observedModules", "rebuiltModules", "reused")),
         "unit-identity-or-reuse")
    return rebuilt, dict(target=unit["target"], launcherSha256=digest(rebuilt), launcherBytes=len(rebuilt),
                         runfiles=len(expected), runfilesSha256=identity(expected), currentFiles=len(actual),
                         compilerRunfileSha256=expected["rattle+/rattle"], theoremArgsSha256=identity(node["arguments"]))


def launchers(link, check, inputs, inc, lib, setup):
    source = raw(RULES / "dev.bzl").decode()
    need(source.count('_SCRIPT = """') == 1, "script-template")
    template = source.split('_SCRIPT = """')[1].split('"""', 1)[0]
    need(template.startswith("#!/bin/bash\n") and template.count("./{rattle} theorem ") == 1, "script-template")
    graph = Graph(read(link / "program.json"))
    entries = read(E / "sdk.lock.json")["entries"]
    deps, detail = closure(graph, stream(link / "dev/0/spawns.json"), check[2], inputs, lib, entries, setup)
    detail.update(graphSha256=sha(link / "program.json"), templateFileSha256=sha(RULES / "dev.bzl"))
    units = [reconstruct(graph, deps, inputs, unit, index, template) for index, unit in enumerate(inc["units"])]
    return [u[0] for u in units], [u[1] for u in units], detail

