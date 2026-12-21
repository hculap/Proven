"""Unsigned native compiler-driver commissioning with an independent Bazel peer."""

import hashlib
import time
import uuid
from pathlib import Path

import chain
import hostcost
import peer
import probe as p
from probes import digest, edit, local, parse, require, sha


# Direct products from the cold and edited workers in 50869296119.
EXPECTED = {
    "cold": (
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
PRODUCTS = ("hello", "hello.rtb", "hello.tests.theorem", "hello.theorem", "hello.verdict")
GRAPH = "d77cc1ff3b97e7aa3d39ac75813b084a77b7204465b991a277dd80ff4f8e1a16"
PHASES = ("cold", "changed", "broken", "repair", "control")


def invoke(operator, name):
    invocation = uuid.UUID(int=0) if name == "shutdown" else uuid.uuid4()
    argv = peer.command(len(operator.completed), invocation, peer.PILOT)
    require(operator.run(name, argv, p.MODULE) == int(name == "broken"), "action status")
    return p.RESULT / name


def check_products(folder, app, phase, products=EXPECTED):
    for name in PRODUCTS:
        candidate = app / name
        require(not candidate.is_symlink() and not (app / (name + ".axioms")).exists(),
                "unexpected product")
    if phase == "broken":
        require(not any((app / name).exists() for name in PRODUCTS if name != "hello.rtb")
                and b"app/proofs/Lib.antt:9:41" in (folder / "stderr").read_bytes()
                and b"this hole needs" in (folder / "stderr").read_bytes(),
                "unattributed refusal or stale output")
        return {}
    values = {key: sha(local(app, key)) for key in PRODUCTS}
    expected = products["cold" if phase == "cold" else "changed"]
    require(tuple(values.values()) == (*expected, expected[0]), "different worker outputs")
    return values


def experiment(operator, data, pin):
    from actions import Study

    ticket = "rattleTicket" in data
    require(ticket != ("rattleAction" in data), "ambiguous worker choice")
    profile = data["rattleTicket" if ticket else "rattleAction"]
    products = EXPECTED
    if ticket:
        import ticket_profile
        require(profile["compilerSha256"] == ticket_profile.COMPILER == sha(p.INPUT / "worker")
                and profile["pristineSha256"] == p.COMPILER
                and profile["projectionSha256"] == ticket_profile.PROJECTION
                and all(v[0] == EXPECTED[k][0] and v[1:] != EXPECTED[k][1:]
                        for k, v in ticket_profile.EXPECTED.items()),
                "wrong ticket engine or product controls")
        products = ticket_profile.EXPECTED
    require(
        operator.schedule == peer.PILOT and not operator.peer.native
        and data["signed"] is False and data["releaseCredit"] is False
        and "rustPeer" not in data and profile["graphSha256"] == GRAPH
        and profile["releaseCredit"] is False
        and profile["driverSha256"] == sha(p.INPUT / "observed")
        and profile["rosterSha256"] == sha(p.INPUT / "pilot.json"),
        "wrong pilot scope",
    )
    p.setup(signed_cache=False)
    operator.peer.check()
    control = parse((p.INPUT / "edit.json").read_bytes())
    views, valid, original, app = {}, None, None, None
    for name in PHASES:
        if app is not None:
            app.rename(p.GUEST / ("before-" + name))
        if name == "changed":
            edit(p.APP, control["edit"])
        if name == "broken":
            edit(p.APP, control["broken"])
        if name == "repair":
            key = "proofs/Lib.antt"
            edit(p.APP, {key: {"before": hashlib.sha256(
                control["broken"][key]["text"].encode()
            ).hexdigest(), "text": original}})
        start = time.monotonic_ns()
        p.generate("generate-" + name, sealed=True)
        if name == "cold":
            operator.study = Study(operator.peer, pin)
        source = p.files(p.MODULE / "app")
        if name == "broken":
            chain.check_hole(valid, source)
        else:
            expected = hostcost.STARTER if name == "cold" else hostcost.EDITED
            require(digest(source) == expected[0], "changed source generation")
        if name == "changed":
            valid = source
            original = local(p.APP, "proofs/Lib.antt").read_text()
        runtime = p.files(p.MODULE / "runtime")
        require(digest(runtime) == hostcost.RUNTIME_SOURCES, "runtime drift")
        p.record(p.RESULT / (name + ".inputs.json"), {"app": source, "runtime": runtime})
        graph = invoke(operator, name + "-graph")
        require(sha(graph / "program.json") == GRAPH, "unauthorized graph")
        result = invoke(operator, name)
        end = time.monotonic_ns()
        app = hostcost.root_of(p) / hostcost.BIN / "app"
        require(
            source == p.files(p.MODULE / "app") and runtime == p.files(p.MODULE / "runtime")
            and app.resolve(strict=True) == app and not any(Path("/work/cache").iterdir()),
            "unexpected cache, alias or source change",
        )
        views[name] = {
            "outputs": check_products(result, app, name, products),
            "elapsedNs": end - start,
            "graphNs": parse((graph / "command.json").read_bytes())["elapsedNs"],
            "buildNs": parse((result / "command.json").read_bytes())["elapsedNs"],
            "spawns": sha(result / "spawns.json"),
        }
    operator.study.complete()
    invoke(operator, "shutdown")
    require(tuple(operator.completed) == peer.PILOT, "truncated action sequence")
    p.record(p.RESULT / "findings.json", {
        "format": profile["format"], "commands": operator.completed,
        "releaseCredit": False, "signed": False, "planSha256": pin, "views": views,
    })
