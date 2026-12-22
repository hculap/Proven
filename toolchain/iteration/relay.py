"""Measure official Rattle actions with warm private AnTT cache inputs.

This experiment deliberately uses a shell adapter, an out-of-graph cache, a
persistent Bazel and only a timing audit. It cannot confer a product verdict.
"""

import json
import shutil
import uuid
from pathlib import Path

from hostcost import BIN, EDITED, STARTER, root_of
from probes import digest, require, sha

TOOL = Path("/sdk/lib/upstream/rattle/build/rattle")
DRIVER = BIN + "trusted/compiler"
PREVIOUS = Path("/work/transit")
# Baseline and independently edited action bytes from run 50864639562.
EXPECTED = {
    "original": (
        "a22fa292ef1c9a8f2de98392c51d701c8cb064edb74a3fd7c6c41a1f9cfcc9bc",
        "a0e6d5b497334e128deaa7829a8945c9c4384f4b00b4675bbf5adddd267c411b",
        "d05deaf7bd6e6a8a7d7f45f900fb752de697859a289ea90a158a0fb6e56135f8",
        "152d32a8ca5490f06e607c959788e0dfd040b25699388504024e52571515154c",
    ),
    "changed": (
        "eee3c86b892abc5eb9a128e11921536610202af91dea35a95346891c7e07100f",
        "b133b465203382b49e77857ffd168b9ef8de8b050e96432291b7177f26874beb",
        "85d1ed956ee5369832cf792c047d89da7b41ce1153c5360b56a15669b62f29c6",
        "a5800932a74cf67d49bea554bf56a5f4dabf5cf9bee135e3f512cf8d9e6a8206",
    ),
}
ROLES = ("hello", "hello.rtb", "hello.tests.theorem", "hello.theorem", "hello.verdict")


def invoke(p, name, query=False, failure=False, *, target=None):
    if target is None:
        target = p.TARGET
    require(target in ("//app:hello", "//app:admission"), "unregistered compiler control")
    path = p.RESULT / name
    args = [
        "/sdk/bin/bazel",
        "--nosystem_rc",
        "--nohome_rc",
        "aquery" if query else "build",
        "--define",
        "checked=off",
        "--lockfile_mode=error",
        "--jobs=4",
        "--disk_cache=",
        "--spawn_strategy=sandboxed",
        "--@rattle//bazel:rattle=//trusted:driver",
        "--invocation_id=" + str(uuid.uuid4()),
        f"--build_event_json_file={path}/events.jsonl",
    ]
    if query:
        args += [
            "--include_commandline",
            "--include_param_files",
            "--output=jsonproto",
            f"--output_file={path}/program.json",
            f"deps({target})",
        ]
    else:
        args += [
            "--noexecution_log_sort",
            f"--execution_log_json_file={path}/spawns.json",
            target,
        ]
    code = p.run(
        name,
        args,
        p.MODULE,
        strict=not failure,
        timeout=9600 if name == "cold" else 360,
    )
    require(code == int(failure), "unexpected Bazel status")
    if query:
        graph = p.parse((path / "program.json").read_bytes())
        require(
            any(
                a["mnemonic"] == "RattleVerdict" and a["arguments"][0] == DRIVER
                for a in graph["actions"]
            ),
            "wrong analysis",
        )


def spawns(path):
    data = path.read_text()
    parser = json.JSONDecoder()
    pos = 0
    while pos < len(data):
        if data[pos].isspace():
            pos += 1
            continue
        row, pos = parser.raw_decode(data, pos)
        if row["targetLabel"].startswith("//app:"):
            yield row


def verify(p, name, failure, relay, projected=None):
    root, folder = root_of(p), p.RESULT / name
    app = root / BIN / "app"
    require(sha(root / DRIVER) == relay and sha(TOOL) == p.COMPILER, "compiler drift")
    if projected is not None:
        projected.authenticate(p, relay)
        require(sha(p.RESULT / (name + "-graph/program.json")) == projected.GRAPH,
                "changed projected graph")
    rows = list(spawns(folder / "spawns.json"))
    require(
        rows
        and all(
            not row["cacheHit"]
            and "sandbox" in row["runner"]
            and (row["mnemonic"] == "RattlePublish" or row["commandArgs"][0] == DRIVER)
            for row in rows
        ),
        "missing executed native tasks",
    )
    text = (folder / "stderr").read_text()
    outputs = {}
    if failure:
        require(
            "this hole needs " in text
            and "Lib.antt" in text
            and any(
                row["mnemonic"] == "RattleTheorem" and row["exitCode"] != 0
                for row in rows
            )
            and not any(
                row["mnemonic"] in {"RattleVerdict", "RattlePublish"} for row in rows
            )
            and not any((app / k).exists() for k in ("hello.verdict", "hello")),
            "failed theorem attribution",
        )
    else:
        require(
            len(rows) == 5
            and all(r["exitCode"] == 0 for r in rows)
            and sorted(r["mnemonic"] for r in rows)
            == [
                "RattleBodies",
                "RattlePublish",
                "RattleTheorem",
                "RattleTheorem",
                "RattleVerdict",
            ],
            "incomplete spawns",
        )
        for role in ROLES:
            path = app / role
            require(path.resolve(strict=True) == path, "indirect output")
            outputs[role] = sha(path)
            [row] = [r for r in rows if BIN + "app/" + role in r["listedOutputs"]]
            [entry] = [
                e for e in row["actualOutputs"] if e["path"] == BIN + "app/" + role
            ]
            require(outputs[role] == entry["digest"]["hash"], "digest mismatch")
        pins = EXPECTED["original" if name == "cold" else "changed"]
        require(not list(app.glob("*.axioms")), "unexpected axioms")
        if projected is None:
            require(tuple(outputs.values()) == (*pins, pins[0]), "different program products")
        else:
            projected.compare(p, name, pins, outputs, relay)
    markers = sorted(
        line.split("AnTT input ")[1].strip()
        for line in text.splitlines()
        if "observation-only: AnTT input " in line
    )
    p.record(
        folder / "verified.json",
        {
            "outputs": outputs,
            "markers": markers,
            "actions": len(rows),
            "releaseCredit": False,
            "failedTheorem": failure,
        },
    )
    if name not in ("cold", "control"):
        require(
            "hello.theorem" in markers and (failure or markers == list(ROLES[2:])),
            "did not use the prior declaration inputs",
        )
    else:
        require(not markers, "old inputs in cold check")
    return app


def transfer(p, app, name, projected=None):
    require(not PREVIOUS.exists(), "stale seed")
    PREVIOUS.mkdir()
    observed = {}
    for role in ROLES[2:]:
        src = app / (role + ".cache")
        dst = PREVIOUS / src.name
        require(
            not any(x.is_symlink() for x in src.rglob("*"))
            and src.resolve(strict=True) == src
            and not (src / "fault").exists()
            and p.files(src),
            "faulted cache",
        )
        if projected is None:
            shutil.copytree(src, dst)
            require(p.files(src) == p.files(dst), "AnTT copy failed")
        else:
            before = p.files(src)
            dst.mkdir()
            for path, digest in before.items():
                observed[src.name + "/" + path] = digest
                if projected.eligible(role, path):
                    target = dst / path
                    target.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copyfile(src / path, target)
            require(before == p.files(src), "changed source cache")
    prior = p.files(PREVIOUS)
    if projected is None:
        p.record(p.RESULT / (name + "-transit.json"), prior)
    else:
        require(prior == projected.observed(p, name, observed), "different declaration inputs")
    return prior


def experiment(p):
    projected = None
    marker = (p.INPUT / "experiment.txt").read_bytes()
    require(marker in (b"09\n", b"origin-01\n"), "unknown compiler choice")
    if marker == b"origin-01\n":
        import ticket_control as projected

        projected.authenticate(p, sha(p.INPUT / "relay.sh"))
    p.generate("starter")
    driver = p.INPUT / "relay.sh"
    home = p.MODULE / "trusted"
    home.mkdir()
    image = home / "observed"
    shutil.copyfile(driver, image)
    image.chmod(0o500)
    (home / "BUILD.bazel").write_text(
        'genrule(name="driver", srcs=["observed"], outs=["compiler"], '
        'cmd="cp $< $@", executable=True, visibility=["//visibility:public"])\n'
    )
    relay = sha(driver)
    controls = p.parse((p.INPUT / "edit.json").read_bytes())
    cold = broken = False
    app = seed = template = old = None
    data = {}
    for name in ("cold", "changed", "broken", "repair", "control"):
        cold, broken = name == "cold", name == "broken"
        if not cold:
            app.rename(p.GUEST / ("before-" + name))
        if name == "changed":
            p.edit(p.APP, controls["edit"])
            p.generate("edited")
        source = p.MODULE / "app"
        proof = source / "proofs/Lib.antt"
        original = p.APP / "proofs/Lib.antt"
        if broken:
            old, template = original.read_bytes(), proof.read_bytes()
            require(template.startswith(old), "bad prefix")
            p.edit(p.APP, controls["broken"])
            proof.write_bytes(original.read_bytes() + template[len(old) :])
        elif name == "repair":
            original.write_bytes(old)
            proof.write_bytes(template)
        current = p.files(source)
        require(
            (broken or digest(current) == (STARTER if cold else EDITED)[0])
            and sha(TOOL) == p.COMPILER
            and sha(image) == relay
            and not list(Path("/work/cache").iterdir()),
            "unexpected inputs",
        )
        p.record(p.RESULT / (name + "-files.json"), current)
        invoke(p, name + "-graph", query=True)
        invoke(p, name, failure=broken)
        app = verify(p, name, broken, relay, projected)
        require(current == p.files(source), "changed source")
        if seed:
            require(seed == p.files(PREVIOUS), "changed seed")
            if not broken:
                PREVIOUS.rename(p.GUEST / ("input-" + name))
                seed = None
        if name in ("cold", "changed"):
            seed = transfer(p, app, name, projected)
        data[name] = {
            k: p.parse((p.RESULT / (name + k) / "command.json").read_bytes())[
                "elapsedNs"
            ]
            for k in ("-graph", "")
        }
    p.record(
        p.RESULT / "findings.json",
        {"samples": data, "releaseCredit": False, "failed": []},
    )
