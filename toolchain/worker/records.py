"""Compare first-edit Rattle work with the AnTT session's normal declaration recording.

These are isolated internal experiments on one authenticated source projection.
The subsequent clean build is solely a control. No outputs return to the SDK.
"""

import concurrent.futures
import shutil
import time
from pathlib import Path

PROOFS = ("theorem", "tests", "verdict")
KINDS = ("RattleBodies", "RattleTheorem", "RattleVerdict", "RattlePublish")


def execution(p, phase):
    source = p.RESULT / phase / "spawns.json"
    app = {row["mnemonic"][6:].lower(): row for row in p.actions(source, kinds=KINDS)}
    (tests,) = p.actions(source, p.TARGET + ".tests")
    p.require(set(app) == {"bodies", "theorem", "verdict", "publish"}, "action roster")
    return {**app, "tests": tests}


def prepare(p, driver, root, rows, label, previous=None):
    out = Path("/work/roles") / label
    out.mkdir(parents=True)
    from_before = {}
    roles = {}
    outputs = {}
    jobs = {}
    for kind in ("bodies", "theorem", "tests", "verdict", "publish"):
        row = rows[kind]
        raw = row["commandArgs"].copy()
        env = {pair["name"]: pair["value"] for pair in row["environmentVariables"]}
        if kind == "publish":
            p.require(
                raw[:4] == ["/bin/bash", "-c", 'cp "$1" "$2"', ""],
                "publication command",
            )
            path = raw[-1]
        else:
            p.require(p.sha(root / raw[0]) == p.sha(driver), "driver substitution")
            path = raw[raw.index("--output") + 1]
            if kind in PROOFS:
                env["PROVEN_DECLS"] = "1"
                if label == "detail":
                    env.update(PROVEN_PHASES="1", ANTT_CACHE_DEBUG="1")
                raw[raw.index("--threads") + 1] = "4"
        outputs[kind] = path
        for item in row["listedOutputs"]:
            intended = out / Path(item).name
            p.require(
                item not in roles and str(intended) not in roles.values(),
                "repeated output",
            )
            roles[item] = str(intended)
        if kind in PROOFS:
            suffix = path + ".cache"
            target = Path(roles[suffix])
            if previous is not None:
                source = previous / target.name
                prior = p.files(source)
                p.require(
                    prior
                    and any(k.startswith("records/") for k in prior)
                    and "fault" not in prior,
                    "empty declaration history or fault",
                )
                shutil.copytree(source, target)
                p.require(prior == p.files(target), "cache drift")
                from_before[kind] = prior
            else:
                target.mkdir()
        args = [roles.get(a, a) for a in raw]
        p.require(not Path(roles[path]).exists(), "old output")
        jobs[kind] = (args, env)
    p.record(
        p.RESULT / (label + ".inputs.json"),
        {
            "mappings": roles,
            "source": p.files(root / "app"),
            "caches": from_before,
            "releaseCredit": False,
        },
    )
    return out, outputs, jobs


def scope(p, driver, root, rows, name, prior=None, *, overlap=False, broken=False):
    out, outputs, jobs = prepare(p, driver, root, rows, name, prior)

    def step(kind):
        argv, env = jobs[kind]
        return p.run(name + "-" + kind, argv, root, env, strict=False)

    start = time.monotonic_ns()
    if broken:
        codes = {"theorem": step("theorem")}
        finish = time.monotonic_ns()
        text = (p.RESULT / (name + "-theorem") / "stderr").read_text()
        p.require(
            codes["theorem"] and "this hole needs " in text, "missing proof rejection"
        )
        p.require(
            not any((out / Path(x).name).exists() for x in outputs.values()),
            "failed proof output",
        )
    else:
        if overlap:
            with concurrent.futures.ThreadPoolExecutor(2) as pool:
                tests = pool.submit(step, "tests")
                bodies = pool.submit(step, "bodies")
                codes = {"theorem": step("theorem"), "bodies": bodies.result()}
                p.require(not any(codes.values()), "failed production input")
                codes["verdict"] = step("verdict")
                codes["tests"] = tests.result()
        else:
            codes = {}
            for role in ("bodies", "theorem", "tests", "verdict"):
                codes[role] = step(role)
                p.require(not codes[role], "failed input " + role)
        p.require(not any(codes.values()), "missing proof")
        codes["publish"] = step("publish")
        finish = time.monotonic_ns()
        p.require(not codes["publish"], "publication")
        p.require(not list(out.glob("*.axioms")), "further axioms")
        p.require(
            p.sha(out / Path(outputs["verdict"]).name)
            == p.sha(out / Path(outputs["publish"]).name),
            "publication drift",
        )
    p.record(
        p.RESULT / (name + ".outputs.json"),
        {
            "outcomes": codes,
            "elapsedNs": finish - start,
            "startedNs": start,
            "finishedNs": finish,
            "files": p.files(out),
            "releaseCredit": False,
            "parallel": overlap,
        },
    )
    return out


def compare(p, root, rows, folder):
    checked = {}
    for role, row in rows.items():
        for product in row["listedOutputs"]:
            if not product.endswith(".cache"):
                raw, genuine = folder / Path(product).name, root / product
                checked[role + "/" + product] = actual, expected = (
                    p.sha(raw),
                    p.sha(genuine),
                )
                p.require(actual == expected, "differs from fresh build " + product)
    p.record(p.RESULT / (folder.name + ".comparisons.json"), checked)


def explore(p, driver, build):
    p.generate("starter")
    build()
    root = (p.MODULE / "bazel-out").resolve(strict=True).parent
    p.require(root.name == "_main" and root.parent.name == "execroot", "wrong root")
    rows = execution(p, "production")
    first = scope(p, driver, root, rows, "baseline")
    compare(p, root, rows, first)
    before = p.files(first)
    control = p.parse((p.INPUT / "edit.json").read_bytes())
    original = p.files(root / "app")
    p.edit(p.APP, control["edit"])
    p.generate("edited")
    current = p.files(p.MODULE / "app")
    p.require(original != current == p.files(root / "app"), "wrong fresh app")
    changed = scope(p, driver, root, rows, "change", first, overlap=True)
    detail = scope(p, driver, root, rows, "detail", first)
    further = scope(p, driver, root, rows, "repeat", first, overlap=True)
    proof = p.MODULE / "app/proofs/Lib.antt"
    old = proof.read_bytes()
    source = p.APP / "proofs/Lib.antt"
    saved = source.read_bytes()
    p.require(old.startswith(saved), "wrong proof source")
    p.edit(p.APP, control["broken"])
    try:
        proof.write_bytes(source.read_bytes() + old[len(saved) :])
        scope(p, driver, root, rows, "broken", changed, broken=True)
    finally:
        proof.write_bytes(old)
        source.write_bytes(saved)
    repair = scope(p, driver, root, rows, "repair", changed, overlap=True)
    p.require(before == p.files(first), "modified warm producer")
    build("independent")
    p.require(current == p.files(root / "app"), "changed source")
    fresh = execution(p, "independent")
    for folder in (changed, detail, further, repair):
        compare(p, root, fresh, folder)
    p.record(p.RESULT / "findings.json", {"failed": [], "releaseCredit": False})
