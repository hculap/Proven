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
LOWER = Path("/work/lower-step")


def lower_identity(p):
    p.require(
        LOWER.is_dir() and LOWER.resolve(strict=True) == LOWER, "missing lower proof"
    )
    for path in LOWER.rglob("*"):
        p.require(
            not path.is_symlink() and (path.is_dir() or path.is_file()),
            "irregular proof data",
        )
    identity = p.files(LOWER)
    p.require("manifest" in identity and len(identity) > 1, "empty lower proof")
    return identity


def execution(p, phase):
    source = p.RESULT / phase / "spawns.json"
    app = {row["mnemonic"][6:].lower(): row for row in p.actions(source, kinds=KINDS)}
    (tests,) = p.actions(source, p.TARGET + ".tests")
    p.require(set(app) == {"bodies", "theorem", "verdict", "publish"}, "action roster")
    return {**app, "tests": tests}


def prepare(p, driver, root, rows, label, previous=None, *, fixed=False, fresh=False):
    p.require(not fresh or previous is None, "fresh check received a prior proof directory")
    out = Path("/work/roles") / ("active" if fixed else label)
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
                if fresh:
                    p.require(
                        not any(k.startswith(("PROVEN_", "ANTT_")) for k in env)
                        and raw.count("--threads") == 1
                        and raw[raw.index("--threads") + 1] == "12",
                        "wrong original proof configuration",
                    )
                else:
                    env["PROVEN_DECLS"] = "1"
                    raw[raw.index("--threads") + 1] = {
                        "single": "1",
                        "pair": "2",
                        "official": "12",
                    }.get(label, "4")
                if label == "detail":
                    env.update(PROVEN_PHASES="1", ANTT_CACHE_DEBUG="1")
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
                p.require(not any(target.iterdir()) and not target.is_symlink(),
                          "nonempty proof cache")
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


def scope(
    p,
    driver,
    root,
    rows,
    name,
    prior=None,
    *,
    overlap=False,
    broken=False,
    lower=None,
    reader=None,
    sessions=None,
    fresh=False,
):
    out, outputs, jobs = prepare(
        p, driver, root, rows, name, prior, fixed=sessions is not None, fresh=fresh
    )
    if sessions is not None:
        p.require(lower is None and reader is None, "unreviewed role process")
        if sessions.decoder:
            sessions.decoder.arm(name, jobs)
        sessions.prepare(jobs)
        if name == "baseline":
            import workerpipes

            workerpipes.refusals(p, root, jobs)
            p.require(
                not any((out / Path(x).name).exists() for x in outputs.values()),
                "negative control produced an output",
            )
    seed = lower == "seed"
    if lower is not None:
        env = jobs["verdict"][1]
        if seed:
            p.require(
                not LOWER.exists() and not LOWER.is_symlink(), "existing lower proof"
            )
            env["PROVEN_LOWER"] = "seed"
        else:
            p.require(lower_identity(p) == lower, "changed lower producer")
            env.update(PROVEN_LOWER="use", PROVEN_LOWER_SHA256=lower["manifest"])

    def step(kind):
        argv, env = jobs[kind]
        if sessions is not None and kind in PROOFS:
            return sessions.lanes[kind].run(name, argv, env, broken)
        return p.run(name + "-" + kind, argv, root, env, strict=False)

    if reader is not None:
        reader.arm(name, jobs, enable=(name != "count"))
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
    if reader is not None:
        reader.observe(name, jobs, codes)
    if lower is not None:
        after = lower_identity(p)
        p.require(seed or lower == after, "modified lower producer")
        if seed:
            p.record(p.RESULT / "lower.json", after)
            shutil.copyfile(LOWER / "manifest", p.RESULT / "lower.manifest")
        if not broken:
            trace = (p.RESULT / (name + "-verdict") / "stderr").read_bytes()
            lines = [
                line.split()
                for line in trace.splitlines()
                if line.startswith(b"proven-lower ")
            ]
            p.require(
                len(lines) == 2
                and len(lines[0]) == 5
                and lines[0][1] == (b"seed" if seed else b"use")
                and int(lines[0][2]) >= 21
                and lines[0][4] == after["manifest"].encode()
                and lines[1] == [b"proven-lower", b"consumed", lines[0][2]],
                "missing lower check or different lower origin",
            )
    if sessions is not None:
        if sessions.decoder:
            sessions.decoder.observe(name, jobs, codes)
        if broken:
            sessions.retire()
        retired = out.parent / name
        p.require(not retired.exists() and not retired.is_symlink(), "reused slot")
        out = out.rename(retired)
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
    mismatches = []
    for role, row in rows.items():
        for product in row["listedOutputs"]:
            if not product.endswith(".cache"):
                raw, genuine = folder / Path(product).name, root / product
                checked[role + "/" + product] = actual, expected = (
                    p.sha(raw),
                    p.sha(genuine),
                )
                if actual != expected:
                    mismatches.append(product)
                    for pin, path in ((actual, raw), (expected, genuine)):
                        keep = p.RESULT / "differences" / pin
                        keep.parent.mkdir(exist_ok=True)
                        if not keep.exists():
                            p.require(
                                path.is_file() and not path.is_symlink()
                                and 0 < path.stat().st_size <= 64 * 1024**2,
                                "indirect or oversized discrepancy",
                            )
                            shutil.copyfile(path, keep)
                        p.require(p.sha(keep) == pin, "changed discrepancy sample")
    p.require(len(checked) == 6, "incomplete comparison roster")
    p.record(p.RESULT / (folder.name + ".comparisons.json"), checked)
    return mismatches


def explore(
    p,
    driver,
    build,
    *,
    use_lower=False,
    use_reader=False,
    use_v3=False,
    resident=False,
    decode=False,
    fresh=False,
):
    p.require(not decode or resident, "decoder outside fixed role process")
    p.require(not fresh or (resident and not decode), "wrong fresh lane")
    p.generate("starter")
    build()
    root = (p.MODULE / "bazel-out").resolve(strict=True).parent
    p.require(root.name == "_main" and root.parent.name == "execroot", "wrong root")
    rows = execution(p, "production")
    if resident:
        import workerpipes

        p.require(
            not (use_lower or use_reader or use_v3), "unreviewed resident combination"
        )
        with workerpipes.Sessions(p, driver, root) as fleet:
            if decode:
                import decoder

                fleet.decoder = decoder.Decoder(p, driver, root, rows)
            return workload(p, driver, build, root, rows, sessions=fleet, fresh=fresh)
    return workload(
        p,
        driver,
        build,
        root,
        rows,
        use_lower=use_lower,
        use_reader=use_reader,
        use_v3=use_v3,
    )


def workload(
    p,
    driver,
    build,
    root,
    rows,
    *,
    use_lower=False,
    use_reader=False,
    use_v3=False,
    sessions=None,
    fresh=False,
):
    reader = None
    if use_reader:
        import hotbridge

        reader = hotbridge.capture(p, driver, root, rows)
    first = scope(
        p,
        driver,
        root,
        rows,
        "baseline",
        fresh=fresh,
        lower="seed" if use_lower else None,
        reader=reader,
        sessions=sessions,
    )
    lower = lower_identity(p) if use_lower else None
    p.require(not compare(p, root, rows, first), "different baseline products")
    before = p.files(first)
    control = p.parse((p.INPUT / "edit.json").read_bytes())
    original = p.files(root / "app")
    p.edit(p.APP, control["edit"])
    p.generate("edited")
    current = p.files(p.MODULE / "app")
    p.require(original != current == p.files(root / "app"), "wrong fresh app")

    def measure(name, previous=first, *, broken=False, overlap=True):
        return scope(
            p,
            driver,
            root,
            rows,
            name,
            None if fresh else previous,
            fresh=fresh,
            overlap=overlap,
            broken=broken,
            lower=lower,
            reader=reader,
            sessions=None if name == "detail" else sessions,
        )

    changed = measure("change")
    controls = [measure("count")] if use_reader else []
    if use_v3:
        controls.extend(measure(k) for k in ("pair", "single", "official"))
    detail = measure("detail", overlap=False)
    further = measure("repeat")
    proof = p.MODULE / "app/proofs/Lib.antt"
    old = proof.read_bytes()
    source = p.APP / "proofs/Lib.antt"
    saved = source.read_bytes()
    p.require(old.startswith(saved), "wrong proof source")
    p.edit(p.APP, control["broken"])
    try:
        proof.write_bytes(source.read_bytes() + old[len(saved) :])
        measure("broken", changed, broken=True, overlap=False)
    finally:
        proof.write_bytes(old)
        source.write_bytes(saved)
    repair = measure("repair", changed)
    if sessions is not None:
        sessions.retire()
        if sessions.decoder:
            sessions.decoder.close()
    p.require(before == p.files(first), "modified warm producer")
    if reader is not None:
        reader.close()
    build("independent")
    p.require(current == p.files(root / "app"), "changed source")
    fresh_rows = execution(p, "independent")
    failures = []
    for folder in (changed, *controls, detail, further, repair):
        failures.extend(
            (folder.name, product) for product in compare(p, root, fresh_rows, folder)
        )
    p.record(p.RESULT / "findings.json", {"failed": failures, "releaseCredit": False})
    p.require(not failures, "different products from independent control " + str(failures))
