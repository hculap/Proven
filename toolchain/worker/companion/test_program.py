"""Control-only joins for the unsigned Program launcher. Never issue an approval."""

import copy
import json
from pathlib import Path
import sys
import unittest

HERE = Path(__file__).absolute().parent
sys.path.insert(0, str(HERE.parents[2]))
from toolchain.worker.companion import program as p


def h(label):
    return p.stage.sha(label.encode())


def artifact(role, ident):
    return dict(id=ident, name=f"worker-{role}-1", zipSha256=h(role), tarSha256=h("archive:" + role))


def source():
    pristine = json.loads((p.REPO / "toolchain/library.lock.json").read_bytes())
    proof = pristine["library"]
    key = next(iter(proof["logic.json"]))
    proof["logic.json"][key]["sha256"] = h("detached")
    for record in proof["proof-edges.json"]:
        if key == record["producer"]:
            record["value"] = proof["logic.json"][key].copy()
    lib = p.stage.sha(p.stage.encode(proof))
    cold = dict(run=1, revision="a"*40, workerSha256=h("worker"), cacheManifestSha256=h("cas"),
                coldReceiptSha256=h("stamp"), assessmentSha256=h("assessed"),
                projectionSha256=h("raw-graph"), commandSha256=h("upstream"),
                reviewSha256=h("cold-review"), commission=artifact("commission", 101), cold=artifact("cold", 102))
    checks = {name: h(name) for name in p.CHECKS.split()}
    checks.update(dict.fromkeys(p.COUNT_FIELDS, 80))
    checks.update(proofEdges=len(proof["proof-edges.json"]), theorems=len(proof["theorems.json"]),
                  planSha256=h("restore-session-plan"))
    checks["kitMembers"] = {
        **{k: checks[v] for k, v in p.KIT.items()}, "SHA256SUMS": h("sha"),
        "worker-components.json": cold["workerSha256"],
    }
    receipt = {name: h(name) for name in p.SCOPE.split()}
    shared = dict(engineSha256=p.restore.ENGINE, compilerSha256=p.client.CLIENT, workerSha256=h("worker"),
                  cacheSha256=cold["cold"]["tarSha256"], cacheManifestSha256=h("cas"),
                  upstreamProjectionSha256=h("step-map"), librarySha256=lib)
    receipt.update(format="proven.restore-replay.v1", result="MATCH", signed=False, releaseCredit=False,
                   run=2, job=20, revision="b"*40, attempt=1, workflowId=21, repository="hculap/Proven",
                   workflow=".github/workflows/worker-restore.yml", kit=artifact("restoration-kit", 201),
                   restore=artifact("restore", 202), coldRun=1, coldRevision=cold["revision"],
                   coldAssessmentSha256=cold["assessmentSha256"], authorizationSha256=h("auth"),
                   coldProjectionSha256=cold["projectionSha256"], rawColdReceiptSha256=cold["coldReceiptSha256"],
                   executed=0, restored=56, checks=checks, **shared)
    lock = dict(format="proven.worker-library.v1", releaseCredit=False, library=proof,
                coldReceiptSha256=cold["assessmentSha256"],
                restoreReceiptSha256=p.stage.sha(p.stage.encode(receipt)+b"\n"), **shared)
    cold_checks = dict(planSha256=h("cold-session-plan"), readerSha256=h("coldReaderSha256"),
                       externalPinsSha256=h("coldPinsSha256"), cacheFiles=80,
                       graphSha256=h("graphSha256"), spawnsSha256=h("cold-upstream"))
    return cold, receipt, lock, cold_checks


class Controls(unittest.TestCase):
    def test_explicit_role(self):
        from toolchain.worker.companion import assembly
        self.assertIs(assembly.consumer("program"), p)
        self.assertIs(assembly.consumer("restoration"), p.prior)
        for bad in ("commission", None, True, "install", "", "restore"):
            with self.assertRaises(ValueError):
                assembly.consumer(bad)

    def test_distinct_independent_joins(self):
        original = source()
        p.reviewed(h("auth"), *original)
        differences = [
            ("run", 1), ("job", False), ("workflowId", 0), ("attempt", 2),
            ("revision", "a"*40), ("coldRevision", "b"*40), ("coldRun", False),
            ("signed", True), ("releaseCredit", 0), ("repository", "local"),
            ("result", "PASS"), ("workflow", ".github/workflows/worker-program.yml"),
            ("restored", 55), ("executed", False), ("executed", 1),
            ("coldAssessmentSha256", h("stamp")), ("rawColdReceiptSha256", h("assessed")),
            ("coldProjectionSha256", h("step-map")), ("projectionSha256", h("raw-graph")),
            ("commandSha256", h("upstream")), ("reviewSha256", h("cold-review")),
            ("compilerSha256", p.stage.ORIGINAL), ("engineSha256", p.client.CLIENT),
            ("authorizationSha256", h("replaced")), ("workerSha256", h("changed")),
            ("cacheSha256", p.stage.ORIGINAL_CACHE), ("inventorySha256", p.stage.EMPTY),
            ("cacheManifestSha256", h("other")), ("graphSha256", "0"*64),
            ("upstreamProjectionSha256", p.stage.ORIGINAL_LEDGER), ("librarySha256", h("other")),
            ("checks.planSha256", p.restore.PLAN), ("checks.planSha256", h("cold-session-plan")),
            ("coldPinsSha256", h("other")), ("checks.coldReaderSha256", h("other")),
            ("checks.readerSha256", h("coldReaderSha256")), ("checks.cacheFiles", 81),
            ("checks.externalPinsSha256", h("coldPinsSha256")), ("spawnsSha256", h("cold-upstream")),
            ("graphSha256", h("unrelated-graph")),
            ("checks.theorems", 0), ("checks.proofEdges", 178),
            ("checks.kitMembers.proven", h("other")), ("checks.cacheFiles", True),
            ("checks.kitMembers.worker-components.json", h("extra")), ("checks.cacheActionsSha256", None),
            ("kit.id", 101), ("restore.id", 201), ("restore.tarSha256", h("archive:cold")),
            ("kit.name", "worker-kit-1"), ("restore.zipSha256", h("commission")), ("extra", True),
        ]
        for path, value in differences:
            with self.subTest(path=path, value=value):
                cold, observed, lock, initial = copy.deepcopy(original)
                item = observed
                while path.startswith(("checks.", "kitMembers.", "kit.", "restore.")):
                    key, path = path.split(".", 1)
                    item = item[key]
                item[path] = value
                lock["restoreReceiptSha256"] = p.stage.sha(p.stage.encode(observed)+b"\n")
                with self.assertRaises(ValueError):
                    p.reviewed(h("auth"), cold, observed, lock, initial)

    def test_wrong_grant(self):
        sample = source()
        for key, value in (
            ("format", "proven.worker-restore-authorization.v1"), ("releaseCredit", True),
            ("signed", False), ("compilerSha256", h("pristine")), ("engineSha256", h("engine")),
            ("cacheSha256", h("cache")), ("coldReceiptSha256", h("stamp")),
            ("restoreReceiptSha256", h("assessed")), ("library", {}), ("workerSha256", h("other")),
        ):
            with self.subTest(key=key):
                cold, observed, lock, initial = copy.deepcopy(sample)
                lock[key] = value
                with self.assertRaises(ValueError):
                    p.reviewed(h("auth"), cold, observed, lock, initial)


if __name__ == "__main__":
    unittest.main()
