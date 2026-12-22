"""Reconstruct the committed cold library from actual cache-hit inputs and products.

Disk hits carry the original action start time. Only the current BEP, CLI,
guest and linked command records supply the new invocation's time interval.
"""

from datetime import datetime

from common import canonical, checksum, read, require, sha, unique
from toolchain.iteration.loopback import commission_audit as audit
from toolchain.iteration.loopback import commission_profile as policy
from toolchain.iteration.loopback.reload_review import exact, fields, h, raw, typed

# Same protected upstream topology and unmodified sources as the original library.
SOURCE = "c46f18c341a0d336a90c2510e38fc01d344ec47561e65a951a7c33ca875c72f5"
ACTIONS = "517b94ae0f93411b45ccaf7e4e06fd4d11402d83473c29683bfcdcc04e8c65cf"
LOGIC = "1f6e866240864d0b71afd33ffea96f541adb879841c04e7cb26f862287c059fd"
PRODUCTS = "55e6cee56edcace46a906a9ec221604fbfe27a62f1b1d9873a8a01cf0433c6f6"
THEOREMS = "6667b176e1e01b459210ac12ba44f8bf10e4582e9e8fb636553dca9b9b46841b"
EDGES = "1163b1b330cdf319fff35746504e4c9c4a98e15d9003413192373ccacd8b0ced"
KINDS = {"RattleLogic", "RattleTheorem", "RattleContracts", "RattleTyping"}
DEPENDENCIES = (".contracts", ".theorem", ".contracts.layouts", ".contracts.records", ".contracts.below")


def stamp(files, prefix):
    selected = {k: v for k, v in files.items() if k.startswith(prefix)}
    require(selected, "missing restored tree")
    return {"count": len(selected), "sha256": canonical(selected)}


def option(args, name):
    [index] = [i for i, word in enumerate(args) if word == name]
    return args[index + 1]


def topology(library):
    require(library.keys() == {"logic.json", "logic-sources.json", "proof-products.json",
                               "proof-edges.json", "theorems.json"}, "wrong cold library fields")
    logic, sources = library["logic.json"], library["logic-sources.json"]
    files, tests = library["proof-products.json"], library["theorems.json"]
    uses = library["proof-edges.json"]
    parents = {**logic, **files}
    require(logic.keys() == sources.keys() == {audit.LOGIC, audit.LINUX}
            and typed(sources) == LOGIC and typed(sorted(files)) == PRODUCTS
            and typed(sorted(tests)) == THEOREMS
            and all(checksum(h) == files[k] for k, h in tests.items())
            and all((checksum(h) == policy.sha(b"")) == k.endswith(".tests.theorem")
                    for k, h in files.items())
            and len(uses) == 179
            and typed(sorted([v["consumer"], v["producer"]] for v in uses)) == EDGES,
            "changed protected logic, outputs or proof dependency topology")
    for row in uses:
        exact(row, {"producer": row["producer"], "consumer": row["consumer"],
                    "value": parents[row["producer"]]}, "changed proof edge identity")


def cold(out, record):
    path = out / "expected-projection.json"
    require(0 < path.lstat().st_size <= 64 << 20, "oversize projection")
    ledger = read(path, record["projectionSha256"])
    topology(ledger["library"])
    items = ledger["products"]
    require(ledger.keys() == {"format", "restored", "releaseCredit", "compilerSha256", "spawnsSha256",
                              "upstreamProjectionSha256", "sourcesSha256", "actionsSha256",
                              "productsSha256", "steps", "products", "library", "librarySha256"}
            and len(ledger["steps"]) == 56 and items[audit.DRIVER] == policy.CLIENT
            and all(k.startswith(audit.PREFIX) and checksum(v) for k, v in ledger["steps"].items())
            and all(k.startswith(audit.PREFIX) and checksum(v) for k, v in items.items())
            and all(items[k] == h for k, h in ledger["library"]["proof-products.json"].items())
            and canonical(ledger["library"]) == record["librarySha256"]
            and typed(ledger["steps"]) == record["upstreamProjectionSha256"]
            and checksum(ledger["spawnsSha256"]), "different cold products or authorization")
    fields(ledger, {
        "format": "proven.commission-ledger.v1", "restored": False, "releaseCredit": False,
        "compilerSha256": policy.CLIENT, "upstreamProjectionSha256": record["upstreamProjectionSha256"],
        "productsSha256": typed(items), "librarySha256": record["librarySha256"],
        "sourcesSha256": SOURCE, "actionsSha256": ACTIONS,
    }, "unrelated or previously restored ledger")
    return ledger


class Projection:
    def __init__(self):
        self.sources, self.steps, self.blueprint = {}, {}, {}
        self.files, self.logic, self.theorems, self.logic_inputs, self.uses = {}, {}, {}, {}, {}

    def add(self, row, inputs, outputs):
        metrics = row["metrics"]
        when = metrics["startTime"]
        require(when.endswith("Z") and datetime.fromisoformat(when).tzinfo is not None
                and "executionWallTime" not in metrics and row["cacheHit"] is True
                and row["runner"] == "disk cache hit", "live execution in restore")
        env = unique([(v["name"], v["value"]) for v in row["environmentVariables"]])
        listed = sorted(row["listedOutputs"])
        kind, args = row["mnemonic"], row["commandArgs"]
        parts = [row["targetLabel"], kind, args, env, listed]
        require(listed and listed[0] not in self.steps, "repeated step")
        self.steps[listed[0]] = typed([*parts, inputs, outputs])
        names = {k for k in inputs if k.startswith("external/")}
        self.blueprint[listed[0]] = [*parts, sorted(names), sorted(inputs.keys() - names)]
        self.sources.update({name: inputs[name] for name in names})
        if kind == "Action":
            [name] = listed
            self.files[name] = outputs[name]
        if kind in ("RattleInterface", "RattleBodies"):
            self.files.update({k: outputs[k] for k in listed if k.endswith((".rtb", ".rti", ".rtc"))})
        if kind not in KINDS:
            return
        out = option(args, "--output")
        if kind == "RattleLogic":
            self.logic[out] = stamp(outputs, out + "/")
            self.logic_inputs[out] = stamp(inputs, "external/")
            hashed = option(args, "--logic-hashes")
            self.uses[out, hashed] = inputs[hashed]
            if out == audit.LINUX:
                self.uses[out, audit.LOGIC] = stamp(inputs, audit.LOGIC + "/")
        else:
            self.files.update({k: outputs[k] for k in listed if not k.endswith(".cache")})
            logic = option(args, "--checked-logic")
            self.uses[out, logic] = stamp(inputs, logic + "/")
            if kind == "RattleTheorem":
                self.theorems[out] = outputs[out]
            for name in inputs:
                if name.startswith(audit.PREFIX) and name.endswith(DEPENDENCIES):
                    self.uses[out, name] = inputs[name]

    def finish(self, products):
        edges = [{"producer": parent, "consumer": key, "value": value}
                 for (key, parent), value in sorted(self.uses.items())]
        library = {"logic.json": self.logic, "logic-sources.json": self.logic_inputs,
                   "proof-products.json": self.files, "proof-edges.json": edges,
                   "theorems.json": self.theorems}
        topology(library)
        require(len(self.steps) == 56 and self.sources[audit.SOURCE] == policy.CLIENT
                and products[audit.DRIVER] == policy.CLIENT, "different bootstrap")
        # Only the historical source-roster fingerprint normalizes the one
        # executable substitution. Each actual step retains every real digest.
        sources = {**self.sources, audit.SOURCE: policy.PRISTINE}
        require(typed(sources) == SOURCE and typed(self.blueprint) == ACTIONS,
                "changed cold sources or dependencies")
        return {"sourcesSha256": SOURCE, "actionsSha256": ACTIONS,
                "upstreamProjectionSha256": typed(self.steps), "steps": self.steps,
                "productsSha256": typed(products), "products": products,
                "librarySha256": canonical(library), "library": library}


def replay(query, upstream, run, expected):
    log = upstream / "spawns.json"
    require(0 < query.stat().st_size <= 64 << 20 and 0 < log.stat().st_size <= 256 << 20,
            "oversize restoration")
    _, rules, actions, info = audit.approval(raw(query), run["invocation"])
    observed = Projection()
    _, products, keys = audit._upstream(h.spawns(log), rules, actions, restoration=observed)
    actual = observed.finish(products)
    exact(actual, {k: expected[k] for k in actual}, "changed library step, proof or product")
    pin = sha(log)
    require(pin == run["files"]["spawns.json"] and pin != expected["spawnsSha256"],
            "missing current restoration log")
    return {"graph": info, "graphSha256": sha(query), "spawnsSha256": pin,
            "cacheActions": keys, "upstreamProjectionSha256": actual["upstreamProjectionSha256"],
            "steps": actual["steps"], "librarySha256": actual["librarySha256"],
            "proofEdges": len(actual["library"]["proof-edges.json"]),
            "theorems": len(actual["library"]["theorems.json"])}, products
