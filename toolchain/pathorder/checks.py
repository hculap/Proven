"""Verify the application-specific projection before launch and on archival replay."""

import hashlib
import tomllib

from pathorder.observe import TEMPLATE, TYPES, check_document, replay
from toolchain.actions import require, sha
from toolchain.history.probe import observed
from toolchain.m0.warm import read
from toolchain.sensitivity.probe import LOCK, REPO, closure
from toolchain.sensitivity.recheck import logs

TRUSTED = REPO / "tests/pathorder/project"
NAME = "pathorder"
TARGET = "//app:" + NAME
DENIAL = dict(kind="theorem", line=None, message="different concrete proof binding",
              operationId="pair", path="instance.json")


def swap(original):
    marker = b'"path":["z","a"]'
    require(original.count(marker) == 1, "cannot identify the sole ordered path")
    return original.replace(marker, b'"path":["a","z"]')


def projection(candidate):
    api = tomllib.loads((TRUSTED / "api.toml").read_text())
    require(api["route"]["pair"] == dict(get=TEMPLATE, path=TYPES, ok="PairValue", access="none")
            and api["model"]["PairValue"] == TYPES, "changed independent fixture")
    ir = read(candidate / "ir.json")
    instance = read(candidate / "instance.json")
    require(instance["shared"] == ["U01", "U02", "U03"] and not instance["predecessors"]
            and instance["trace"] is False, "wrong generality theorem suite")
    for spec in (ir, instance):
        require([r["operationId"] for r in spec["operations"]] == ["openapi", "pair"],
                "wrong operation set")
    pair = ir["operations"][1]
    require(pair["template"] == TEMPLATE and pair["method"] == "GET" and pair["path"] == TYPES
            and pair["segments"] == [{"literal": "pairs"}, {"parameter": "z"}, {"parameter": "a"}]
            and pair["claims"] == ["PairRead"]
            and instance["operations"][1]["path"] == ["z", "a"], "wrong capture order")
    decl = (candidate / "app/specs/G7Declaration.antt").read_text()
    pattern = ("[ G.literal [ 112, 97, 105, 114, 115 ], G.parameter [ 122 ] (G.scalar G.u64), "
               "G.parameter [ 97 ] (G.scalar G.i32) ]")
    require(decl.count("pattern = " + pattern) == decl.count("template = " + pattern) == 1,
            "wrong AnTT pattern or plan")
    spec = (candidate / "app/specs/Lib.antt").read_text()
    main = (candidate / "app/src/main.rt").read_text()
    require(spec.count("g7-capture-pair-1 (value ∷ rest) c = g7-decimal c.z (g7-scale-64 c.z) "
                       "value.1 && (g7-capture-pair-2 rest c)") == 1
            and spec.count("g7-capture-pair-2 (value ∷ rest) c = g7-signed-32 c.a value.1") == 1
            and main.count("ensures exact { specs.PairEqual a.now result }") == 1
            and main.count("proven_decimal_64(candidate.z, proven_scale_64(candidate.z), "
                           "first.as_slice()) & proven_capture_pair_2(rest, candidate)") == 1
            and main.count("proven_signed_32(candidate.a, first.as_slice())") == 1,
            "different formal or concrete capture validators")
    for part in ("Contract", "Models", "Witnesses"):
        require(spec.count((TRUSTED / f"specs/{part}.antt").read_text().strip()) == 1,
                "disconnected " + part)
    check_document((candidate / "openapi.json").read_bytes())
    return closure(NAME, TRUSTED, candidate)


def before(folder):
    candidate = folder / "candidate"
    files = observed(candidate)
    require(files == observed(folder / "reference") == read(folder / "files.json")
            and files["app/src/openapi.json"] == files["openapi.json"]
            and files["app/specs/Generality.antt"] == sha(REPO / "framework/specs/Generality.antt")
            and read(folder / "source.json") == observed(TRUSTED) == observed(folder / "source")
            and read(folder / "closure.json") == projection(candidate), "generation drift")
    altered = swap((candidate / "instance.json").read_bytes())
    require(observed(folder / "swapped") == files | {"instance.json": hashlib.sha256(altered).hexdigest()},
            "unexpected negative control diff")
    clean = read(folder / "before.report.json")
    reference = clean["reference"]
    require(clean["violation"] is None and clean["build"] is None
            and reference["target"] == TARGET and reference["variant"] == "production"
            and reference["files"] == files and reference["instanceSha256"] == files["instance.json"]
            and reference["declarationSha256"] == sha(TRUSTED / "api.toml")
            and not reference["predecessors"]
            and read(folder / "swapped.report.json") == clean | {"violation": DENIAL},
            "binding audit or scoped refusal mismatch")
    return clean


def program(folder):
    """Recheck the receipts for the exact generated program and test suite."""
    clean = before(folder)
    link = folder / "link"
    engine = read(link / "engine.json")
    proof, tests, library = engine["program"], engine["tests"], engine["upstream"]
    require(engine["kind"] == "BUILT" and library == read(link / "upstream/receipt.json")
            and read(folder / "after.report.json") == clean | {"build": dict(program=proof, tests=tests)},
            "independent post-build replay disagrees")
    lock = read(LOCK)
    logs(link, [proof, tests, library])
    runtime = {k: v for k, v in observed(REPO / "runtime").items()
               if k.startswith(("src/", "proofs/", "specs/")) or k == "BUILD.bazel"}
    inputs = dict(app=observed(folder / "candidate/app"), runtime=runtime)
    sources = {f"{p}/{k}": digest for p, files in inputs.items()
               for k, digest in files.items() if k != "BUILD.bazel"}
    require(inputs == read(folder / "inputs.json") == read(link / "inputs.json")
            and proof["sources"] == sources and proof["target"] == TARGET
            and library["compilerSha256"] == proof["compilerSha256"] == lock["compilerSha256"]
            and library["libraryLockSha256"] == proof["libraryLockSha256"] == sha(LOCK)
            and library["cacheArchiveSha256"] == lock["cacheSha256"], "unrelated build inputs")
    phases = [(a["target"], a["mnemonic"]) for a in proof["actions"]]
    require(all(a["exitCode"] == 0 and a["runner"] in ("processwrapper-sandbox", "linux-sandbox")
                for a in proof["actions"]) and phases.count((TARGET + ".tests", "RattleTheorem")) == 1
            and all(phases.count((TARGET, step)) == 1 for step in
                    ("RattleBodies", "RattleTheorem", "RattleVerdict", "RattlePublish")),
            "missing or repeated production proof actions")
    expected = read(TRUSTED / "policy/unit.json") | read(REPO / "framework/runtime-tests.json")
    require(expected == read(folder / "expected-tests.json") and tests["suites"].keys() == expected.keys()
            and all(sorted(expected[k]) == sorted(suite["passed"]) for k, suite in tests["suites"].items())
            and tests["programInvocation"] == proof["invocation"]["invocationId"],
            "test suite drift")
    product = "bazel-out/k8-fastbuild/bin/app/" + NAME
    elf = link / "products" / NAME
    digest = proof["archivedSha256"]
    require(sha(elf) == sha(elf.with_suffix(".verdict")) == digest == tests["programElfSha256"]
            == proof["products"][product] == proof["products"][product + ".verdict"]
            and not elf.with_suffix(".verdict.axioms").exists(), "verdict and ELF differ")
    return elf, digest


def result(folder):
    _, digest = program(folder)
    evidence = folder.parent
    run_id = (evidence / "run-id").read_text().strip()
    wire = replay(folder / "wire/events.jsonl", run_id, digest,
                  (folder / "candidate/openapi.json").read_bytes())
    require(wire == read(folder / "wire.json"), "wire summary differs from raw records")
    engine = read(folder / "link/engine.json")
    return dict(status="PASS", runId=run_id, revision=(evidence / "runner.txt").read_text().splitlines()[0],
                source=sha(evidence / "proven.sha256"), sha256=digest, invocation=engine["program"]["invocation"]["invocationId"],
                engine=sha(folder / "link/engine.json"), audit=sha(folder / "after.report.json"),
                negative=DENIAL, negativeAudit=sha(folder / "swapped.report.json"), wire=wire)
