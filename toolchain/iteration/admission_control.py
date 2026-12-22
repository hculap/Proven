"""Fresh, independent Admission builds with the exact native TIX3 ELF.

No published product, application proof input or cache enters another SDK.
The pristine expected ELFs are from the three separate 50856660266 jobs.
"""
import os
import shutil
from pathlib import Path

import hostcost as h
import relay
from probes import digest, require, sha

EXE = "c98f560f8c7029dd5d1f641c8505fe7cba04a125c14ee5702c1d6dfc38f44af8"
NAME = "admission"
TARGET = "//app:" + NAME
BASE = h.BIN + "app/"
APP = BASE + NAME
VIEWS = ("baseline", "edited", "broken", "repair")
ELFS = {
    "baseline": "ca87d68fbadd74ae8dc2527604debfaacf57698392df62f4b726cfe6a807291d",
    "edited": "da97fe7e048d9c15a301d7e7025b2be9254bc8a53110307ab2d7efbc6809e3f0",
    "repair": "b68ceda38aa4ef7bafb7b8b54746c0a54278c0a5235c74c657b8cbdf7727fbab",
}
ORIGINAL = b"initial-returns-clause-examples known = specs.witnesses\n"
BROKEN = b"initial-returns-clause-examples known = ?\n"
ROLES = {
    ".rtb": ("RattleBodies", [".rtb", ".rtg"]),
    ".theorem": ("RattleTheorem", [".theorem", ".theorem.cache"]),
    ".tests.theorem": ("RattleTheorem", [".tests.theorem", ".tests.theorem.cache"]),
    ".verdict": ("RattleVerdict", [".verdict", ".verdict.cache"]),
    "": ("RattlePublish", [""]),
}


def source(p, view):
    original = "repair" if view == "broken" else view
    src = p.INPUT / "sources" / original
    require(digest(p.files(src)) == h.registered(NAME, original)[0], "wrong source package")
    dest = p.MODULE / "app"
    if view != "baseline":
        dest.rename(p.GUEST / ("source-before-" + view))
    shutil.copytree(src, dest, copy_function=shutil.copyfile)
    if view == "broken":
        proof = dest / "proofs/Lib.antt"
        data = proof.read_bytes()
        require(data.count(ORIGINAL) == 1, "wrong proof source")
        proof.write_bytes(data.replace(ORIGINAL, BROKEN))
    files = p.files(dest)
    require(digest(files) == h.registered(NAME, view)[0], "different generated package")
    return files


def evidence(spawns, view, files, stderr):
    fresh = view != "broken"
    expected = set(ROLES) if fresh else {".rtb", ".theorem", ".tests.theorem"}
    actual, products, windows, refused = {}, {}, {}, set()
    for row in spawns:
        if not row["targetLabel"].startswith("//app:"):
            continue
        [suffix] = [s for s in expected if APP + s in row["listedOutputs"]]
        expected.remove(suffix)
        kind, values = ROLES[suffix]
        args = row["commandArgs"]
        owner = TARGET + (".tests" if suffix == ".tests.theorem" else "")
        require(row["runner"] == "processwrapper-sandbox" and row["cacheHit"] is False
                and row["mnemonic"] == kind and row["targetLabel"] == owner
                and row["listedOutputs"] == [APP + v for v in values],
                "not a fresh Admission action")
        inputs, outputs = h.files(row["inputs"]), h.files(row["actualOutputs"])
        require(len(inputs) == len(row["inputs"]) and len(outputs) == len(row["actualOutputs"]),
                "missing file measurements")
        if suffix:
            require(args[0] == relay.DRIVER and inputs[relay.DRIVER] == EXE
                    and args.count("--output") == 1 and args[args.index("--output") + 1] == APP + suffix
                    and "--unproved" not in args and "--proven-session-v2" not in args,
                    "changed native compiler invocation")
        else:
            require(args == ["/bin/bash", "-c", 'cp "$1" "$2"', "", APP + ".verdict", APP],
                    "wrong publication")
        names = {p: v for p, v in files.items() if p != "BUILD.bazel" and
                 (kind == "RattleTheorem" or (kind == "RattleBodies" and p.startswith("src/")))}
        require({n[4:]: v for n, v in inputs.items() if n.startswith("app/")} == names,
                "changed application proof inputs")
        failed = view == "broken" and kind == "RattleTheorem"
        if failed:
            require(row["exitCode"] == 1 and row["status"] == "NON_ZERO_EXIT"
                    and APP + suffix not in outputs, "wrong unsuccessful proof")
            refused.add(suffix)
        else:
            require(row["exitCode"] == 0 and row["status"] == "", "earlier compiler failure")
            for s in values:
                if not s.endswith(".cache"):
                    products[APP + s] = outputs[APP + s]
        windows[APP + suffix] = h.window(row)
        actual[APP + suffix] = inputs
    require(not expected, "missing proof role")
    if fresh:
        require(products[APP] == products[APP + ".verdict"] == ELFS[view]
                and actual[APP][APP + ".verdict"] == products[APP]
                and actual[APP + ".verdict"][APP + ".theorem"] == products[APP + ".theorem"],
                "different native result or unbound proof")
    else:
        require(refused == {".theorem", ".tests.theorem"} and b"error: this hole needs " in stderr
                and b"app/proofs/Lib.antt:9:41" in stderr
                and products.keys() == {APP + ".rtb", APP + ".rtg"}, "unattributed refusal")
    return {"products": products, "windows": windows, "releaseCredit": False, "view": view}


def experiment(p):
    require((p.INPUT / "experiment.txt").read_bytes() == b"admission-origin-01\n", "wrong profile")
    compiler = p.INPUT / "worker"
    require(compiler.resolve(strict=True) == compiler and compiler.stat().st_nlink == 1
            and compiler.stat().st_mode & 0o7777 == 0o555 and sha(compiler) == EXE
            and sha(relay.TOOL) == p.COMPILER and not os.path.lexists(relay.PREVIOUS), "wrong initial image")
    home = p.MODULE / "trusted"
    home.mkdir()
    target = home / "observed"
    shutil.copyfile(compiler, target)
    target.chmod(0o500)
    (home / "BUILD.bazel").write_text(
        'genrule(name="driver", srcs=["observed"], outs=["compiler"], '
        'cmd="cp $< $@", executable=True, visibility=["//visibility:public"])\n'
    )
    views = {}
    for view in VIEWS:
        name = "cold" if view == "baseline" else view
        if view != "baseline":
            (h.root_of(p) / BASE).rename(p.GUEST / ("bin-before-" + view))
        files = source(p, view)
        p.record(p.RESULT / (name + "-files.json"), files)
        require(not list(Path("/work/cache").iterdir()) and sha(target) == EXE, "changed experiment")
        relay.invoke(p, name + "-graph", query=True, target=TARGET)
        relay.invoke(p, name, failure=view == "broken", target=TARGET)
        folder = p.RESULT / name
        root = h.root_of(p)
        require(files == p.files(p.MODULE / "app") and sha(root / relay.DRIVER) == EXE
                and sha(compiler) == EXE and sha(relay.TOOL) == p.COMPILER,
                "altered compiler or source")
        report = evidence(h.spawns(folder / "spawns.json"), view, files, (folder / "stderr").read_bytes())
        for path, pin in report["products"].items():
            file = root / path
            require(file.resolve(strict=True) == file and sha(file) == pin, "different live compiler file")
        require(not os.path.lexists(root / (APP + ".verdict.axioms")), "further axioms")
        if view == "broken":
            require(all(not os.path.lexists(root / (APP + ext)) for ext in
                        ("", ".theorem", ".tests.theorem", ".verdict")), "refused publication")
        p.record(folder / "verified.json", report)
        views[view] = digest(report)
    p.record(p.RESULT / "findings.json", {"failed": [], "views": views, "releaseCredit": False})
