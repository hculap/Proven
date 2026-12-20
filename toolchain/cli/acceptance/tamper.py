"""Pin adversarial offers by their actual changed bytes and expected layer.

The caller supplies an isolated copy of the successful pilot. These edits
are inert test inputs. Neither build nor trial is allowed in this module.
"""

from __future__ import annotations

import json
import os
import stat

from capture import compact, digest, direct, key, read, require, save, sha
from expectations import planned_cause
from pilots import replace_once

SOURCE = "generated/app/src/main.rt"
BUILD = "generated/app/BUILD.bazel"
CONTRACT = "specs/Contract.antt"
GRAPH = "build/link/program.json"
SPAWNS = "build/link/program/spawns.json"
ENGINE = "build/link/engine.json"
STATE = "state.json"
PROOF = "proofs/Lib.antt"


def change_file(path, raw):
    if path.exists():
        mode = stat.S_IMODE(direct(path).stat().st_mode)
        path.unlink()
    else:
        mode = 0o600
    if raw is not None:
        with path.open("xb") as out:
            os.fchmod(out.fileno(), mode)
            out.write(raw)


def text(path):
    return direct(path).read_bytes().decode()


def modified_graph(path, flag):
    data = read(path)
    targets = {t["id"]: t["label"] for t in data["targets"]}
    matches = [
        a
        for a in data["actions"]
        if a["mnemonic"] == "RattleTheorem"
        and targets[a["targetId"]].startswith("//app:")
        and not targets[a["targetId"]].endswith(".tests")
    ]
    require(len(matches) == 1, "unrecognized application theorem graph")
    matches[0]["arguments"].extend(flag)
    return compact(data) + b"\n"


def publication(data):
    """Change one actual publisher input in the JSON stream, preserving the verdict."""
    reader = json.JSONDecoder()
    at = changes = 0
    result = []
    while at < len(data):
        prefix = at
        while prefix < len(data) and data[prefix] in " \n\t\r":
            prefix += 1
        result.append(data[at:prefix])
        if prefix == len(data):
            break
        item, end = reader.raw_decode(data, prefix)
        if item.get("mnemonic") == "RattlePublish":
            require(len(item["inputs"]) == 1, "unexpected publisher shape")
            path = item["inputs"][0]["path"]
            require(path.endswith(".verdict") and item["commandArgs"][-2] == path, "unbound publish input")
            item["inputs"][0]["path"] = path.removesuffix(".verdict") + ".rtb"
            result.append(compact(item).decode())
            changes += 1
        else:
            result.append(data[prefix:end])
        at = end
    require(changes == 1, "expected one production publication")
    return "".join(result).encode()


def nonproduction(pilot):
    proof = pilot.publication
    candidate = pilot.selected / "tests/counts/link/products" / proof["name"]
    data = direct(candidate).read_bytes()
    require(data.startswith(b"\x7fELF") and digest(data) != proof["identity"], "no distinct counter image")
    return data


def specific(name, p, other, subset, partial):
    """Return local file alterations, expected independent refusal and ID."""
    run = p.selected
    app = p.app
    state = read(run / STATE)
    root = f"out/{p.run_id}/"
    edits = {}
    marker = None

    def source(path, after):
        nonlocal marker
        edits[path] = after
        if marker is None:
            marker = planned_cause("policy", "REVIEW_DRIFT", path)

    def evidence(path, after, code="EVIDENCE_DRIFT"):
        nonlocal marker
        edits[root + path] = after
        if marker is None:
            marker = planned_cause("policy", code, path)

    def change(path, before, after):
        return replace_once(text(path), before, after).encode()

    if name == "drop-v03":
        path = "policy/bindings.json"
        data = read(app / path)
        clauses = data["operations"]["reserve"]["clauses"]
        matches = [row for row in clauses if row["id"] == "balance" and "V03" in row["properties"]]
        require(len(matches) == 1, "unknown balance claim")
        clauses.remove(matches[0])
        source(path, compact(data) + b"\n")
    elif name in {"drop-v10", "test-only-induction"}:
        original = text(app / PROOF)
        start = original.index("pub initial-returns-clause-history")
        end = original.index("pub initial-returns-clause-examples", start)
        source(PROOF, (original[:start] + original[end:]).encode())
        if name == "test-only-induction":
            source("tests/only-history.antt", original[start:end].encode())
    elif name in {"weaken-ensures", "self-approval"}:
        source(
            CONTRACT,
            change(app / CONTRACT, "Balance s r o = Debit s r o.next o.decision", "Balance s r o = Unit"),
        )
        if name == "self-approval":
            source(
                "policy/unauthorized-claim.json",
                compact({"localOnly": True, "approved": ["V03"], "issuedBy": "untrusted-candidate"}),
            )
    elif name == "strengthen-requires":
        line = "    requires arg_r { specs.ValidRequest r }"
        evidence(SOURCE, change(run / SOURCE, line, line + "\n    requires strict { r.quantity < s.a }"))
    elif name == "definition":
        source(CONTRACT, change(app / CONTRACT, "(s.a < r.quantity)", "(s.a ≤ r.quantity)"))
    elif name == "access":
        source(
            "api.toml",
            change(
                app / "api.toml",
                'access = "read"\ncontract = "Read"',
                'access = "transition"\ncontract = "Read"',
            ),
        )
    elif name in {"axiom", "proved-false"}:
        declaration = '    axioms = ["Prim.Axiom.lem"],' if name == "axiom" else "    proved = False,"
        evidence(BUILD, change(run / BUILD, "rattle_binary(\n", f"rattle_binary(\n{declaration}\n"))
    elif name == "ffi":
        evidence(
            SOURCE,
            direct(run / SOURCE).read_bytes()
            + b'\nunsafe extern "C" {\n    safe fn foreign(x: u32) -> u32;\n}\n',
        )
    elif name == "unproved":
        evidence(GRAPH, modified_graph(run / GRAPH, ["--unproved"]))
    elif name == "omit-module":
        evidence("generated/app/specs/Generality.antt", None)
    elif name == "checked-take":
        path = "build/link/program/launch.command.json"
        evidence(path, change(run / path, "checked=off", "checked=take"))
    elif name == "omit-test":
        path = "tests/unit/link/engine.json"
        payload = read(run / path)
        original = payload["tests"]["suites"]
        require(len(original) == 2 and "//runtime:runtime_test" in original, "missing approved test targets")
        del original["//runtime:runtime_test"]
        evidence(path, compact(payload) + b"\n")
    elif name == "code-only":
        payload = read(run / ENGINE)
        steps = payload["program"]["actions"]
        bare = [s for s in steps if s["mnemonic"] == "RattleBodies"]
        require(0 < len(bare) < len(steps), "missing production code")
        payload["program"] = {"actions": bare}
        evidence(ENGINE, compact(payload) + b"\n")
    elif name == "partial":
        require(read(partial)["status"] == "PASSED", "missing genuine successful development check")
        evidence(ENGINE, direct(partial).read_bytes())
    elif name == "dispatch":
        evidence(
            SOURCE,
            change(
                run / SOURCE,
                "let o = reserve(s, r);",
                "let o = Outcome { decision: Reservation::UnknownProduct, next: s };",
            ),
        )
    elif name == "elf":
        evidence(state["proof"]["executable"], nonproduction(p), "ELF_MISMATCH")
    elif name == "report":
        report = read(other / "report.json")
        require(
            report["run"]["status"] == "PASS" and report["run"]["runId"] != p.run_id, "no independent report"
        )
        evidence("report.json", direct(other / "report.json").read_bytes())
    elif name == "ignored-test":
        path = "tests/caller.rt"
        source(
            path,
            change(app / path, "#[test]\nfn domain_witnesses()", "#[test]\n#[ignore]\nfn domain_witnesses()"),
        )
    elif name == "added-binding":
        path = "policy/bindings.json"
        value = read(app / path)
        value["operations"]["undeclared"] = value["operations"]["get_inventory"]
        source(path, compact(value) + b"\n")
    elif name == "validator":
        evidence(
            SOURCE,
            change(
                run / SOURCE,
                "=> match validate_reserve(c) {",
                "=> match Checked_reserve::Accept_reserve(Request { id: 1, quantity: 1 }) {",
            ),
        )
    elif name == "extra-write":
        evidence(
            SOURCE,
            change(
                run / SOURCE,
                "                render(outcome.effect)",
                "                state = initial();\n                render(outcome.effect)",
            ),
        )
    elif name == "graph-only":
        evidence(SPAWNS, direct(run / GRAPH).read_bytes())
    elif name == "publish":
        evidence(SPAWNS, publication(text(run / SPAWNS)))
    elif name == "exclusion":
        evidence(GRAPH, modified_graph(run / GRAPH, ["--unproved-module", "reserve"]))
    elif name in {"stale-goal", "stale-bindings"}:
        bindings = read(run / "bindings.json")
        item = bindings["reserve"]
        if name == "stale-goal":
            found = [c["clause"] for c in item["clauses"] if c["clause"]["id"] == "balance"]
            require(len(found) == 1, "missing reviewed balance binding")
            found[0]["id"] = "renamed"
        else:
            item["symbol"] = bindings["get_inventory"]["symbol"]
        evidence("bindings.json", compact(bindings) + b"\n")
    elif name == "stale-ir":
        value = read(run / "ir.json")
        row = next(i for i in value["operations"] if i["operationId"] == "reserve")
        require(row["method"] == "POST", "unknown reservation method")
        row["method"] = "GET"
        evidence("ir.json", compact(value) + b"\n")
    elif name == "stale-oas":
        data = read(run / "openapi.json")
        data["info"]["title"] += " stale"
        evidence("openapi.json", compact(data) + b"\n")
    elif name in {
        "revision",
        "mixed",
        "subset",
        "post-build",
        "mixed-proof",
        "mixed-mutation",
        "escape-parent",
        "escape-absolute",
    }:
        foreign = read(other / STATE)
        require(foreign["runId"] != p.run_id, "mixed fixture needs a different run")
        if name == "revision":
            state["revision"] = read(p.bundle / "toolchain/library.lock.json")["commit"]
        elif name == "mixed":
            state["tests"]["T04"]["runId"] = foreign["runId"]
        elif name == "subset":
            current = read(subset / STATE)
            require(
                current["subset"] == "T04"
                and not current["verifiedTests"]
                and current["tests"]["T04"]["passed"],
                "no genuine subset",
            )
            state["tests"] = current["tests"]
        elif name == "post-build":
            state["after"]["project/api.toml"] = digest(direct(app / "api.toml").read_bytes() + b"\n")
        elif name == "mixed-proof":
            state["proof"] = foreign["proof"]
        elif name == "mixed-mutation":
            state["mutations"]["M-EXACT"] = foreign["mutations"]["M-EXACT"]
        elif name == "escape-parent":
            state["tests"]["T04"]["evidence"][0] = "../../api.toml"
        else:
            state["tests"]["T04"]["evidence"][0] = str(app / "api.toml")
        evidence(STATE, compact(state) + b"\n", "RECEIPT_MISMATCH")
    elif name == "escape-symlink":
        path = key(state["tests"]["T04"]["evidence"][0])
        evidence(path, str(app / "api.toml").encode())
        marker = planned_cause("policy", "ARTIFACT_PATH", "indirect")
    elif name in {"input-source", "input-test", "input-policy", "input-proof", "input-spec-import"}:
        path = {
            "input-source": "bodies/reserve.rt",
            "input-test": "tests/caller.rt",
            "input-policy": "policy/documentation.json",
            "input-proof": PROOF,
            "input-spec-import": "specs/Imports.antt",
        }[name]
        source(path, direct(app / path).read_bytes() + b"\n")
    elif name == "input-generated":
        evidence(SOURCE, direct(run / SOURCE).read_bytes() + b"\n")
    else:
        raise ValueError(f"unmatched fixture {name}")
    return edits, marker


def physical(folder, path, old, new, changes):
    require(old != new and path not in changes, f"ineffective change to {path}")
    for side, raw in (("before", old), ("after", new)):
        if raw is not None:
            dest = folder / side / key(path)
            dest.parent.mkdir(parents=True, exist_ok=True)
            with dest.open("xb") as out:
                out.write(raw)
    changes[path] = [digest(raw) if raw is not None else None for raw in (old, new)]


def authorized_drift(name, p, folder, changes):
    """A distinct operator input version must invalidate earlier evidence.

    These copies are never executed. Their own grant accurately names
    their bytes, so rejection tests the earlier approval's freshness.
    """
    before = compact(p.plan) + b"\n"
    if name == "input-setting":
        p.plan["timeoutSeconds"] += 1
        cause = planned_cause("policy", "MIXED_SCOPE", "hashes")
    else:
        pth = {
            "input-generator": "tools/proven/src/generation/mod.rs",
            "input-lock": "toolchain/compiler.lock.json",
        }[name]
        target = p.bundle / key(pth)
        old = direct(target).read_bytes()
        new = old + b"\n"
        physical(folder, "bundle/" + pth, old, new, changes)
        target.parent.chmod(0o700)
        change_file(target, new)
        target.parent.chmod(0o500)
        p.plan["bundleFiles"][pth] = sha(target)
        cause = planned_cause("policy", "RUN_SCOPE", "inputs")
    raw = compact(p.plan) + b"\n"
    physical(folder, "authority.json", before, raw, changes)
    p.authority = folder / "reissued.json"
    save(p.authority, p.plan)
    p.authority_sha = sha(p.authority)
    return cause


def inject(name, p, folder, other, subset, partial):
    changes = {}
    if name in {"input-generator", "input-lock", "input-setting"}:
        cause = authorized_drift(name, p, folder, changes)
    else:
        edits, cause = specific(name, p, other, subset, partial)
        for path, new in edits.items():
            dest = p.app / key(path)
            old = direct(dest).read_bytes() if dest.exists() else None
            if name == "escape-symlink":
                dest.unlink()
                dest.symlink_to(os.fsdecode(new))
                current = os.readlink(os.fsencode(dest))
            else:
                change_file(dest, new)
                current = direct(dest).read_bytes() if new is not None else None
            require(current == new, "unconfirmed candidate change")
            physical(folder, path, old, new, changes)
    return changes, cause
