"""Measure unmodified Rattle with authentic local AnTT declaration caches.

This is an isolated cost experiment. Neither the cache nor an output can be
imported as evidence into an SDK, a qualification build or a measured edit.
"""

import shutil
from pathlib import Path


def sample(p, stage):
    root = (p.MODULE / "bazel-out").resolve(strict=True).parent
    p.require(
        root.name == "_main" and root.parent.name == "execroot", "wrong execution root"
    )
    rows = list(p.actions(p.RESULT / stage / "spawns.json"))
    p.require(
        [x["mnemonic"] for x in rows] == ["RattleTheorem", "RattleVerdict"],
        "missing fresh steps",
    )
    return root, rows


def step(p, root, row, phase, lane, previous, theorem, broken):
    args = row["commandArgs"].copy()
    p.require(p.sha(root / args[0]) == p.COMPILER, "wrong executable")
    env = {pair["name"]: pair["value"] for pair in row["environmentVariables"]}
    if (p.INPUT / "experiment.txt").read_text() == "05\n":
        env["ANTT_CACHE_DEBUG"] = "1"
    name = "-".join((phase, lane, row["mnemonic"]))
    location = args.index("--output") + 1
    original = args[location]
    source_sha = p.sha(root / original)
    folder = Path("/work/local") / name
    folder.mkdir(parents=True)
    artifact = folder / Path(original).name
    cache = artifact.with_suffix(artifact.suffix + ".cache")
    args[location] = str(artifact)
    args[args.index("--threads") + 1] = "4"
    if theorem:
        at, proved = theorem
        p.require(
            args.count(at) == 1 and p.sha(proved) == p.sha(root / at),
            "fresh theorem drift",
        )
        args[args.index(at)] = str(proved)
    if previous:
        older = previous[1].with_suffix(artifact.suffix + ".cache")
        prior = p.files(older)
        p.require(prior and "fault" not in prior, "empty or untrusted prior state")
        shutil.copytree(older, cache)
        p.require(prior == p.files(cache), "cache transfer drift")
    else:
        cache.mkdir()
        if lane == "indexed":
            # keeps_records uses the presence of entries in a caller-supplied cache.
            # The only initial member is a plain-text receipt naming this compiler.
            (cache / "creator.txt").write_text(p.COMPILER + "\n")
        prior = p.files(cache)
    p.require(not artifact.exists(), "unexpected prior product")
    code = p.run(name, args, root, env, strict=False)
    outcome = p.sha(artifact) if artifact.exists() else None
    state = p.files(cache)
    p.record(
        p.RESULT / name / "evidence.json",
        {
            "precursor": source_sha,
            "actual": outcome,
            "cacheBefore": prior,
            "cacheAfter": state,
            "bytes": sum(x.stat().st_size for x in cache.rglob("*") if x.is_file()),
            "releaseCredit": False,
        },
    )
    p.require(
        p.sha(root / original) == source_sha
        and not Path(str(artifact) + ".axioms").exists(),
        "changed control or axiom file",
    )
    if broken:
        text = (p.RESULT / name / "stderr").read_text()
        p.require(
            code != 0 and not outcome and "this hole needs " in text,
            "missing rejection of edited proof",
        )
    else:
        p.require(
            code == 0 and source_sha == outcome and "fault" not in state,
            "outputs differ from clean verified controls",
        )
    return original, artifact


def pair(p, root, rows, phase, lane, state):
    theorem = step(p, root, rows[0], phase, lane, state and state[0], None, False)
    verdict = step(p, root, rows[1], phase, lane, state and state[1], theorem, False)
    return theorem, verdict


def experiment(p):
    p.generate("starter")
    p.bazel("cold")
    root, rows = sample(p, "cold")
    lanes = ("standard", "indexed")
    states = {lane: pair(p, root, rows, "original", lane, None) for lane in lanes}
    for lane in lanes:
        states[lane] = pair(p, root, rows, "repeat", lane, states[lane])
    control = p.parse((p.INPUT / "edit.json").read_bytes())
    p.edit(p.APP, control["edit"])
    p.generate("edited")
    p.bazel("changed")
    root, rows = sample(p, "changed")
    for lane in lanes:
        states[lane] = pair(p, root, rows, "change", lane, states[lane])
    proof = p.MODULE / "app/proofs/Lib.antt"
    old = proof.read_bytes()
    submitted = p.APP / "proofs/Lib.antt"
    original = submitted.read_bytes()
    p.require(old.startswith(original), "missing exact proof source")
    p.edit(p.APP, control["broken"])
    proof.write_bytes(submitted.read_bytes() + old[len(original) :])
    p.record(
        p.RESULT / "broken-input.json",
        {
            "source": p.sha(submitted),
            "generated": p.sha(proof),
            "control": control["broken"],
        },
    )
    try:
        for lane in lanes:
            step(p, root, rows[0], "broken", lane, states[lane][0], None, True)
    finally:
        proof.write_bytes(old)
        submitted.write_bytes(original)
    for lane in lanes:
        pair(p, root, rows, "repair", lane, states[lane])
    p.record(p.RESULT / "findings.json", {"failed": [], "releaseCredit": False})
