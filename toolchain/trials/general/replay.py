"""Independent v1 projection of accepted SDK settings and checker proof subjects.

The observer receives an already authenticated grant, reviewed policy files,
the measured sources and the external reader's joined action ledger. It never
loads a crate, application module, generator, or executable from the archive.
"""

import json
import re
import tomllib

import ledger
from common import canonical, checksum, digest, direct, local, parse, read, require, sha

RULE = (
    "project profile baseline parents added publication reference writable "
    "approvedEdits required b15 tests mutations claims operator"
)
CLAIM = (
    "operationId propertyId symbol clause scope source anchor explanation proof assumptions tests"
)
ACTION = "actionKey target mnemonic output inputCount inputsSha256 outputs runner exitCode metrics"
NODE = "key role operation formula target arguments edges source effects"
RECEIPT = (
    "variant target declarationSha256 routesSha256 instanceSha256 typedSha256 "
    "predecessors projections files appSources operations"
)


def ordered_digest(value):
    """Hash a serde record whose fields are in declaration order. No trailing LF."""
    return digest(
        json.dumps(value, ensure_ascii=False, separators=(",", ":"), allow_nan=False).encode()
    )


def sorted_map(value):
    """Object-valued fields within a typed record are sorted recursively."""
    return parse(json.dumps(value, sort_keys=True, ensure_ascii=False, allow_nan=False))


def same(left, right, reason):
    # The canonical comparison also distinguishes true and 1.
    require(ordered_digest(sorted_map(left)) == ordered_digest(sorted_map(right)), reason)


def ordered(data, names):
    keys = names.split()
    require(type(data) is dict and data.keys() == set(keys), "wrong v1 record " + names)
    return {k: data[k] for k in keys}


def string_set(values):
    require(
        type(values) is list
        and all(type(v) is str and v for v in values)
        and len(set(values)) == len(values),
        "invalid settings set",
    )
    return sorted(values)


def rule(data):
    supplied = {"parents": [], "added": [], "approvedEdits": [], "operator": None, **data}
    result = ordered(supplied, RULE)
    for name in ("added", "writable"):
        result[name] = string_set(result[name])
    result["approvedEdits"] = [sorted_map(entry) for entry in result["approvedEdits"]]
    require(
        type(result["parents"]) is list
        and type(result["required"]) is list
        and all(type(k) is int and k > 1000 for k in result["required"])
        and result["b15"] is False
        and result["operator"] is None,
        "unexpected standalone policy",
    )
    return result


def settings_digest(grant, policy):
    capabilities = string_set(grant["mcp"])
    timeout = grant["timeoutSeconds"]
    require(
        type(timeout) is int
        and 0 < timeout < 2**64
        and set(capabilities) <= {"check", "prove", "test", "mutate"}
        and type(grant["image"]) is str
        and grant["image"]
        and re.fullmatch("[0-9a-f]{40}", grant["revision"]),
        "invalid standalone grant settings",
    )
    return ordered_digest([grant["image"], grant["revision"], rule(policy), capabilities, timeout])


def settings(grant, rules, release, state, report=None, inputs=None):
    """Compare external expectations before trusting any hash supplied by the run."""
    pin = settings_digest(grant, rules)
    require(
        grant["revision"] == release["source"]["revision"] == state["revision"]
        and state["project"] == rules["project"]
        and state["profile"] == rules["profile"]
        and state["inputs"]["toolchain/settings"] == state["after"]["toolchain/settings"] == pin,
        "run settings do not match the reviewed SDK grant",
    )
    if report is not None:
        require(
            grant["image"] == report["run"]["toolchain"]["image"]
            and inputs is not None
            and all(
                data[part]["toolchain/settings"] == pin
                for data in (report["inputs"], inputs)
                for part in ("files", "after")
            ),
            "report settings do not match the reviewed SDK grant",
        )
    return pin


def routes(root, source):
    def protected(path):
        actual = direct(local(root, path))
        data = actual.read_bytes()
        require(digest(data) == source[path], "changed declaration input")
        return data

    doc = tomllib.loads(protected("api.toml").decode())
    cat = parse(protected("policy/catalogue.json"))
    bindings = parse(protected("policy/bindings.json"))["operations"]
    require(
        set(bindings) == set(cat["properties"]) == set(doc["route"]) | {"openapi"}
        and doc["wire"] == cat["wire"] == "general-v1",
        "different approved route roster",
    )
    rows = {}
    for key in sorted(bindings):
        binding = sorted_map(bindings[key])
        if key == "openapi":
            require(binding["kind"] == "schema", "not a schema operation")
            method, template, access = "GET", doc["openapi"], "none"
        else:
            row = doc["route"][key]
            require(len(set(row) & {"get", "post"}) == 1, "wrong method count")
            method = "POST" if "post" in row else "GET"
            template, access = row[method.lower()], row["access"]
        rows[key] = {
            "operationId": key,
            "method": method,
            "template": template,
            "access": access,
            "symbol": cat["crateName"] + "::" + key,
            "claims": string_set(cat["properties"][key]),
            "binding": binding,
        }
    return rows


def claim_data(root, hashes, row):
    key, anchor = row["source"], row["anchor"]
    raw = direct(local(root, key)).read_bytes()
    require(digest(raw) == hashes[key], "changed reviewed definition")
    text = raw.decode()
    require(anchor and text.count(anchor) == 1, "missing or ambiguous definition")
    begin = text.index(anchor)
    end = text.find("\n\n", begin)
    end = len(text) if end < 0 else end

    def position(offset):
        area = text[:offset]
        return area.count("\n") + 1, len(area.rsplit("\n", 1)[-1]) + 1

    line, column = position(begin)
    last, stop = position(end)
    span = {"path": key, "line": line, "column": column, "endLine": last, "endColumn": stop}
    formula = digest(text[begin:end].rstrip().encode())
    return formula, ordered_digest([key, hashes[key], span])


def world(directory, policy, rules, source, bundle, release, grant):
    """Recover the expected baseline and each protected node without a checker receipt."""
    rules = rule(rules)
    classes = {
        "authority": "read",
        "artifacts": "execute",
        "service": "execute",
        "evidence": "execute",
    }
    protected = {}
    for path, pin in source.items():
        access = "read"
        if path in rules["writable"]:
            access = {"bodies": "body", "proofs": "proof", "tests": "test"}[path.split("/")[0]]
        else:
            protected[path] = pin
        classes["source/" + path] = access
    deps = ordered_digest([sorted_map(protected), sorted_map(bundle), rules["parents"]])
    trust = {
        "project": rules["project"],
        "profile": rules["profile"],
        "policy": ordered_digest([rules, sorted_map(bundle)]),
        "specification": deps,
        "permissions": ordered_digest([sorted_map(classes), string_set(grant["mcp"])]),
        "roots": ordered_digest(
            [
                release["cliSha256"],
                release["sdkLockSha256"],
                sha(ledger.REPO / "toolchain/library.lock.json"),
            ]
        ),
        "checker": ledger.CHECKER["bindingSha256"],
        "scheme": "standalone",
        "transport": "native",
        "overlay": "approved" if rules["added"] else "frozen",
    }
    projected = routes(directory / "source", source)
    edges = ordered_digest([list(projected.values()), deps])
    nodes = []
    changes = []
    shared = bundle["framework/specs/Generality.antt"]

    def add(key, operation, role, formula, target, args, source_pin):
        item = projected[operation]
        nodes.append(
            {
                "key": key,
                "role": role,
                "operation": operation,
                "formula": formula,
                "target": target,
                "arguments": args,
                "edges": edges,
                "source": source_pin,
                "effects": ordered_digest([item["access"], item["binding"]]),
            }
        )

    declaration = protected["api.toml"]
    for key, route in projected.items():
        args = ordered_digest([route["template"], route["method"], route["binding"], declaration])
        add(
            "declaration/" + key,
            key,
            "structural",
            ordered_digest(route["binding"]),
            route["symbol"],
            args,
            declaration,
        )
        for label in ("U01", "U02", "U03"):
            add(
                f"dispatch/{key}/{label}",
                key,
                "proof",
                ordered_digest([label, route, deps]),
                "proven_dispatch",
                args,
                shared,
            )
    claims = read(local(policy, rules["claims"]), bundle[rules["claims"]])["properties"]
    for entry in claims:
        row = ordered(entry, CLAIM)
        key = row["operationId"]
        route = projected[key]
        clause, pin = claim_data(policy, bundle, row)
        args = ordered_digest([route["method"], route["template"], route["binding"]])
        add(
            "property/" + key + "/" + row["propertyId"],
            key,
            "proof",
            ordered_digest([row, clause, deps]),
            row["symbol"],
            args,
            pin,
        )
    for key in rules["added"]:
        route = projected[key]
        label = "extension/" + key
        changes.append({"index": len(nodes), "key": label, "operation": key})
        add(
            label,
            key,
            "insertion",
            ordered_digest(["U04", route, deps, rules["parents"]]),
            "proven_dispatch",
            ordered_digest(route),
            shared,
        )
    require(len({x["key"] for x in nodes}) == len(nodes), "duplicate protected node")
    return {
        "trust": trust,
        "protected": nodes,
        "classes": classes,
        "extra": rules["required"],
        "insertions": changes,
    }


def binding_record(directory):
    row = ordered(read(directory / "binding-audit.json"), RECEIPT)
    for field in ("projections", "files", "appSources"):
        row[field] = sorted_map(row[field])
    row["operations"] = [
        ordered(edge, "operationId symbol caller line arguments access claims validator bodySha256")
        for edge in row["operations"]
    ]
    row["predecessors"] = [
        ordered(prev, "index typed declaration bindings operations inserted before after proof")
        for prev in row["predecessors"]
    ]
    return row


def measured_actions(link, program, audited, target):
    """Match the typed action records against graph and executed spawn evidence."""
    records = {row["output"]: row for row in program["actions"]}
    require(
        len(records) == len(program["actions"]) and records.keys() == audited.keys(),
        "wrong action roster",
    )
    production = {}
    for spawn in ledger.proofs.logs(link / "program/spawns.json"):
        [output] = (name for name in spawn["listedOutputs"] if name in records)
        raw = ordered(records.pop(output), ACTION)
        found = audited[output]
        metrics = spawn["metrics"]
        require(
            metrics["startTime"] == found["start"]
            and canonical(raw["outputs"]) == found["outputsSha256"]
            and raw["outputs"][output] == found["primarySha256"],
            "unrelated action payload",
        )
        expected = {
            "actionKey": found["actionKey"],
            "target": found["target"],
            "mnemonic": found["mnemonic"],
            "output": output,
            "inputCount": len(spawn["inputs"]),
            "inputsSha256": found["inputsSha256"],
            "outputs": sorted_map(raw["outputs"]),
            "runner": found["runner"],
            "exitCode": found["exitCode"],
            "metrics": {"startTime": metrics["startTime"], **sorted_map(metrics)},
        }
        same(raw, expected, "action details differ from the execution record")
        if found["target"] == target:
            phase = found["mnemonic"]
            require(phase not in production, "repeated production action")
            production[phase] = expected
    require(
        not records
        and set(production) == {"RattleBodies", "RattleTheorem", "RattleVerdict", "RattlePublish"},
        "missing production action",
    )
    return production


def actions(directory, state, joined, elf):
    link = directory / "build/link"
    name = state["proof"]["name"]
    target = "//app:" + name
    program = read(link / "engine.json")["program"]
    sources = {
        f"{area}/{key}": pin
        for area, files in read(link / "inputs.json").items()
        for key, pin in files.items()
        if key != "BUILD.bazel"
    }
    names = {
        "inputs.json",
        "products/" + name,
        "products/" + name + ".verdict",
        "program-graph.command.json",
        "program-graph.exit",
        "program-graph.log",
        "program-graph.metrics.json",
        "program.json",
        "program/events.jsonl",
        "program/launch.command.json",
        "program/launch.exit",
        "program/launch.log",
        "program/launch.metrics.json",
        "program/spawns.json",
    }
    logs = {k: sha(local(link, k)) for k in sorted(names)}
    require(
        program["target"] == target
        and program["logs"] == logs
        and program["sources"] == sources
        and program["archivedSha256"]
        == logs["products/" + name]
        == logs["products/" + name + ".verdict"]
        == elf
        and program["compilerSha256"] == ledger.proofs.PIN["compilerSha256"]
        and program["libraryLockSha256"] == state["inputs"]["toolchain/library.lock.json"],
        "wrong retained program evidence",
    )
    measured = measured_actions(link, program, joined["actions"], target)
    return measured, sorted_map(sources), logs


def reconstruct(scope, elf, baseline, source, actions, sources, logs, binding):
    verdict = actions["RattleVerdict"]
    publish = actions["RattlePublish"]
    seal = {
        "verdict": ordered_digest(verdict),
        "publication": ordered_digest(publish),
        "verdictBytes": elf,
        "publishedBytes": elf,
        "elf": elf,
    }
    scope = ordered(scope, "project profile inputs revision run")
    bound = {"scope": scope, "seal": seal}
    digests = {}
    obligations = []
    for node in baseline["protected"]:
        node = ordered(node, NODE)
        structural = node["role"] == "structural"
        action = actions["RattleBodies" if structural else "RattleTheorem"]
        proof_digest = ordered_digest(
            [node["role"], bound, node, sources, logs, binding, action, verdict, publish]
        )
        digests[node["key"]] = proof_digest
        obligations.append(
            {
                "node": node,
                "bound": bound,
                "status": "structural" if structural else "proved",
                "full": True,
                "executed": True,
                "production": True,
                "log": proof_digest,
            }
        )
    build = {
        "before": scope,
        "after": scope,
        "verdict": bound,
        "published": bound,
        "transport": "native",
        "obligations": obligations,
    }
    rights = [{"target": "service", "access": "execute"}, {"target": "authority", "access": "read"}]
    rights.extend({"target": "source/" + key, "access": "read"} for key in sorted(source))
    rights.extend({"target": key, "access": "execute"} for key in ("evidence", "artifacts"))
    return {
        "proof": {"seal": seal, "logs": digests},
        "build": build,
        "world": baseline,
        "rights": rights,
        "bound": bound,
    }


def command(directory, remote_run, phase, release, authority_sha256):
    proving = phase == "prove"
    op = "prove" if proving else "report"
    commands = [read(entry) for entry in direct(directory / "commands", True).iterdir()]
    [record] = (row for row in commands if row["command"] == op)
    require(record["runId"] == directory.name and record["exit"] == 0, "missing successful command")
    debug = "Prove" if proving else 'Report { run_id: "' + directory.name + '", strict: true }'
    step = "publish-checked-program" if proving else "strict-report"
    app = remote_run.parent.parent
    return {
        "caller": ordered_digest(["local-cli", release["cliSha256"], record["invocation"]]),
        "command": ordered_digest(
            [op, debug, phase, step, str(app), directory.name, checksum(authority_sha256)]
        ),
        "primary": "service",
    }


def check(message, subject, expected_action):
    authority, proposal = message["authority"], message["proposal"]
    same(authority["action"], expected_action, "wrong application, authority or command invocation")
    same(authority["grant"], subject["world"]["trust"], "wrong trust roots")
    same(authority["baseline"], subject["world"], "wrong protected declarations")
    same(proposal["measured"], subject["world"], "incorrect measured world")
    same(authority["rights"], subject["rights"], "unrelated grant permissions")
    same(proposal["effects"], subject["rights"], "unrelated measured permissions")
    same(
        message["trusted"]["proof"],
        subject["proof"],
        "wrong verdict, publication or obligation digest",
    )
    same(message["observed"]["build"], subject["build"], "unrelated proof or structural evidence")


def approved_subject(
    directory,
    remote_run,
    release,
    bundle,
    source,
    rules,
    policy,
    grant,
    authority_sha256,
    scope,
    elf,
    state,
    joined,
):
    baseline = world(directory, policy, rules, source, bundle, release, grant)
    measured, sources, logs = actions(directory, state, joined, elf)
    binding = binding_record(directory)
    subject = reconstruct(scope, elf, baseline, source, measured, sources, logs, binding)
    receipt = local(directory, state["proof"]["receipt"])
    proof = read(receipt.parent / "invocation.json", read(receipt)["invocation"])
    check(proof, subject, command(directory, remote_run, "prove", release, authority_sha256))
    return subject
