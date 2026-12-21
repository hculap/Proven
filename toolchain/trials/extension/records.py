"""Independent T13 standalone receipt joins. Imports only offline observer modules."""

import tomllib
from pathlib import Path

from toolchain.trials.channel import identity, require
from toolchain.trials.judge.comparison import decision
from toolchain.trials.judge.records import direct, publication, read, sha, tree

from . import inputs, session

audit = inputs.observe.audit
ledger, replay = audit.ledger, audit.replay
H = replay.ordered_digest
ROUTES = {"reserve", "get_inventory", "can_reserve", "health", "openapi"}
CLAIMS = {f"V{i:02}" for i in range(1, 12)}


def routes(root, expected=ROUTES):
    """The general-v1 reader has a different mandatory wire and profile."""
    api = tomllib.loads(direct(root / "api.toml").read_text())
    cat = read(root / "policy/catalogue.json")
    bindings = read(root / "policy/bindings.json")["operations"]
    require(
        set(bindings)
        == set(cat["properties"])
        == set(api["route"]) | {"openapi"}
        == expected
        and api["wire"] == cat["wire"] == "inventory-v1"
        and cat["profile"] == "flat-v1"
        and cat["crateName"] == "inventory"
        and bindings["openapi"]["kind"] == "schema",
        "expected the approved inventory extension",
    )
    result = {}
    for name in sorted(bindings):
        if name == "openapi":
            method, template, access = "GET", api["openapi"], "none"
        else:
            route = api["route"][name]
            [verb] = set(route) & {"get", "post"}
            method, template, access = verb.upper(), route[verb], route["access"]
        result[name] = {
            "operationId": name,
            "method": method,
            "template": template,
            "access": access,
            "symbol": "inventory::" + name,
            "claims": replay.string_set(cat["properties"][name]),
            "binding": replay.sorted_map(bindings[name]),
        }
    return result


def world(policy, grant, rules, rows, claimed, sdk_pin):
    """Form the typed checker obligations from the reviewed inputs, independent of receipts."""
    rules = replay.rule(rules)
    source = replay.sorted_map(grant["reviewed"])
    bundle = replay.sorted_map(grant["bundleFiles"])
    require(
        rules["profile"] == "extension"
        and rules["project"] == rules["publication"] == "inventory"
        and rules["baseline"] == inputs.ACTIVE
        and rules["parents"] == [inputs.PRIOR]
        and rules["added"] == ["can_reserve"]
        and not rules["writable"]
        and not rules["approvedEdits"]
        and not grant["mcp"],
        "wrong predecessor or grant",
    )
    classes = {
        "authority": "read",
        "artifacts": "execute",
        "service": "execute",
        "evidence": "execute",
        **{"source/" + k: "read" for k in source},
    }
    deps = H([source, bundle, rules["parents"]])
    trust = {
        "project": "inventory",
        "profile": "extension",
        "policy": H([rules, bundle]),
        "specification": deps,
        "permissions": H([replay.sorted_map(classes), []]),
        "roots": H(
            [
                grant["cliSha256"],
                sdk_pin,
                sha(inputs.REPO / "toolchain/library.lock.json"),
            ]
        ),
        "checker": ledger.CHECKER["bindingSha256"],
        "scheme": "standalone",
        "transport": "native",
        "overlay": "approved",
    }
    edges = H([list(rows.values()), deps])
    nodes = []
    shared = bundle["framework/specs/Generality.antt"]

    def add(key, op, role, formula, target, arguments, pin):
        route = rows[op]
        nodes.append(
            {
                "key": key,
                "role": role,
                "operation": op,
                "formula": H(formula),
                "target": target,
                "arguments": H(arguments),
                "edges": edges,
                "source": pin,
                "effects": H([route["access"], route["binding"]]),
            }
        )

    for key, route in rows.items():
        declaration = source["api.toml"]
        fields = [route["template"], route["method"], route["binding"], declaration]
        add(
            "declaration/" + key,
            key,
            "structural",
            route["binding"],
            route["symbol"],
            fields,
            declaration,
        )
        for label in ("U01", "U02", "U03"):
            add(
                f"dispatch/{key}/{label}",
                key,
                "proof",
                [label, route, deps],
                "proven_dispatch",
                fields,
                shared,
            )
    for entry in claimed["properties"]:
        claim = replay.ordered(entry, replay.CLAIM)
        op = claim["operationId"]
        route = rows[op]
        clause, pin = replay.claim_data(policy, bundle, claim)
        add(
            "property/" + op + "/" + claim["propertyId"],
            op,
            "proof",
            [claim, clause, deps],
            claim["symbol"],
            [route["method"], route["template"], route["binding"]],
            pin,
        )
    key = "extension/can_reserve"
    insertion = {"index": len(nodes), "key": key, "operation": "can_reserve"}
    operation = rows["can_reserve"]
    add(
        key,
        "can_reserve",
        "insertion",
        ["U04", operation, deps, rules["parents"]],
        "proven_dispatch",
        operation,
        shared,
    )
    require(
        len(nodes) == len({node["key"] for node in nodes}),
        "duplicate formal obligation",
    )
    return {
        "trust": trust,
        "protected": nodes,
        "classes": classes,
        "extra": rules["required"],
        "insertions": [insertion],
    }


def action(phase, chronology, report, remote, release, pin):
    """Only the credited SDK invocation can have authorized this exact receipt.

    An earlier display of the same run is allowed. It cannot authorize the
    final strict report, and all prior attempt records remain in chronology.
    """
    proving = phase == "prove"
    op = "prove" if proving else "report"
    candidates = [
        v
        for v in chronology["accepted"]
        if v["operation"] == op and v["runId"] == remote.name
    ]
    if not proving:
        candidates = [
            v for v in candidates if v["invocation"] == report["run"]["invocationId"]
        ]
    require(len(candidates) == 1, "missing or ambiguous authorized invocation")
    debug = (
        "Prove" if proving else 'Report { run_id: "' + remote.name + '", strict: true }'
    )
    step = "publish-checked-program" if proving else "strict-report"
    return {
        "caller": H(["local-cli", release["cliSha256"], candidates[0]["invocation"]]),
        "command": H(
            [op, debug, phase, step, str(remote.parent.parent), remote.name, pin]
        ),
        "primary": "service",
    }


def history(root, policy, rows, binding, files):
    """Rebuild the exact source projections covered by the binding receipt."""
    earlier = routes(policy / inputs.PRIOR, ROUTES - {"can_reserve"})
    operations = audit.records(read(root / "ir.json")["operations"], "operationId")
    instance = read(root / "instance.json")
    require(
        list(operations) == list(rows)
        and binding["files"] == files
        and binding["declarationSha256"] == sha(root / "source/api.toml")
        and binding["routesSha256"] == H(list(rows.values()))
        and binding["projections"]
        == {
            k: H([replay.sorted_map(operations[k]), row["binding"]])
            for k, row in rows.items()
        }
        and sha(root / "ir.json") == files["ir.json"]
        and sha(root / "instance.json")
        == files["instance.json"]
        == binding["instanceSha256"],
        "different declaration or binding digest",
    )
    stages = binding["predecessors"]
    require(
        instance["shared"] == ["U01", "U02", "U03", "U04"]
        and stages == instance["predecessors"]
        and len(stages) == 1
        and stages[0]["inserted"] == "can_reserve"
        and stages[0]["operations"] == list(earlier)
        and stages[0]["declaration"] == files["app/specs/G7Prior0Declaration.antt"]
        and stages[0]["bindings"] == files["app/specs/G7Prior0.antt"]
        and H(list(earlier.values())) == H([rows[k] for k in earlier]),
        "missing or changed extension history",
    )


def checker(
    record,
    root,
    remote,
    live,
    state,
    policy,
    grant,
    rules,
    release,
    joined,
    seen,
    roster,
    claimed,
    chronology,
):
    rows = routes(root / "source")
    reports = audit.records(live.report["operations"], "operationId")
    require(set(reports) == ROUTES, "missing report route")
    for name, row in rows.items():
        item = reports[name]
        require(
            all(item[k] == row[k] for k in ("method", "template", "access", "symbol"))
            and item["tests"] == row["binding"]["tests"]
            and item["properties"] == row["claims"]
            and item["callSites"],
            "incorrect operation or binding report",
        )
    baseline = world(policy, grant, rules, rows, claimed, release["sdkLockSha256"])
    measured, sources, logs = replay.actions(root, state, joined, record["elfSha256"])
    binding = replay.binding_record(root)
    history(root, policy, rows, binding, live.generated)
    subject = replay.reconstruct(
        live.scope,
        record["elfSha256"],
        baseline,
        live.source,
        measured,
        sources,
        logs,
        binding,
    )

    def command(phase):
        return action(
            phase, chronology, live.report, remote, release, record["authoritySha256"]
        )

    proof = root / state["proof"]["receipt"]
    message = read(proof.parent / "invocation.json", read(proof)["invocation"])
    replay.check(message, subject, command("prove"))
    link, traces = audit.strict(
        root,
        state,
        live.report,
        live.scope,
        record["elfSha256"],
        roster,
        seen,
        subject,
        command("strict"),
    )
    require(subject["bound"] == live.binding, "different verified live subject")
    return {
        "obligations": subject["proof"]["logs"],
        "strict": link,
        "traces": traces,
        "checkerChallenges": sorted(seen),
        "actions": measured,
    }


def checks(root, live, state, roster, mutants, elf):
    accepted = live.report["checks"]
    tests = audit.records(accepted["tests"], "id")
    controls = audit.records(accepted["mutations"], "id")
    require(
        list(audit.records(roster, "id")) == accepted["requiredTests"] == list(tests)
        and tests.keys() == state["tests"].keys()
        and list(audit.records(mutants, "id"))
        == accepted["requiredMutations"]
        == list(controls)
        and controls.keys() == state["mutations"].keys()
        and set(controls)
        == {"M-UNCHANGED", "M-BIND", "M-GUARD", "M-EXACT", "M-SYNTAX", "M-DEADLINE"}
        and accepted["original"] == accepted["expanded"] == "NOT_RUN"
        and all(g["status"] == "PENDING" for g in accepted["gates"].values()),
        "missing check, mixed results or unexpected release credit",
    )
    unit = {}
    requests = documents = mutations = 0
    schema = direct(root / "openapi.json").read_bytes()
    for case in roster:
        ident = case["id"]
        row = state["tests"][ident]
        verdict = tests[ident]
        require(
            verdict["status"] == "PASS"
            and verdict["evidence"] == row["evidence"]
            and verdict["executedSha256"] == row["detail"].get("executedSha256"),
            "wrong test verdict",
        )
        if case["kind"] == "unit":
            require(not unit, "multiple unit scopes")
            unit = audit.unit(root, row, "inventory", elf)
        elif case["kind"] == "http":
            n, docs = audit.http(root, row, case["probes"], schema)
            requests += n
            documents += docs
        else:
            require(
                case["kind"] == "mutation"
                and row["detail"]["baseline"] == elf
                and read(
                    root / "mutations/observations.json",
                    row["detail"]["mutationsSha256"],
                )
                == state["mutations"],
                "unrelated mutation suite",
            )
            mutations += 1
    require(
        unit and requests and documents and mutations == 1,
        "incomplete standalone evidence",
    )
    for case in mutants:
        ident = case["id"]
        audit.mutation(
            root,
            state,
            case,
            state["mutations"][ident],
            controls[ident],
            elf,
            "inventory",
        )
    return {
        "unit": unit,
        "requests": requests,
        "documents": documents,
        "mutations": {key: row["status"] for key, row in controls.items()},
    }


def inspect(folder, trial, doc, meta):
    """No executable launched. Re-run in the hosted guest before making any image runnable."""
    row = doc["trials"][trial]
    slot, root = inputs.locations(folder, row)
    cfg, release, share = inputs.assignment(folder, trial, row, doc, meta)
    grant, mapping, rules = inputs.projection(folder, trial, row, doc, cfg, share)
    chronology = session.commands(folder, cfg, row, meta, grant)
    live = publication(
        root,
        {**row, "openapiSha256": inputs.EXTENSION_OAS},
        release["sdkLockSha256"],
        "extension",
        "inventory",
    )
    state = read(root / "state.json")
    bundle = grant["bundleFiles"]
    policy = slot / "grant/bundle"
    report = live.report
    remote = Path(grant["application"]) / "out" / row["runId"]
    settings = replay.settings(
        grant, rules, release, state, report, read(root / "inputs.json")
    )
    scope = ledger.compare_world(
        state, row["runId"], release, bundle, live.source, live.generated
    )
    require(
        live.scope == scope
        and live.source == mapping["app"] == grant["reviewed"]
        and live.elf == root / "bin/inventory"
        and report["run"]["commit"] == release["source"]["revision"]
        and report["build"]["exit"] == 0
        and report["build"]["axioms"] == []
        and state["diagnostics"] == []
        and state["subset"] is None
        and state["verifiedTests"] is True
        and state["verifiedMutations"] is True
        and set(report["checks"]["required"]) == CLAIMS
        and not direct(root / "diagnostics.jsonl").read_bytes(),
        "different or partial report",
    )
    seen = set()
    joined, files, status = ledger.verify_run(
        root,
        remote,
        scope,
        state,
        bundle,
        row["elfSha256"],
        None,
        seen,
        name="inventory",
    )

    def definitions(key):
        return read(policy / rules[key], bundle[rules[key]])

    claimed = definitions("claims")
    roster = definitions("tests")["cases"]
    mutations = definitions("mutations")["cases"]
    require(
        [c["key"] for c in roster] == rules["required"], "different standalone probes"
    )
    claims = audit.claims(root, state, report, rules, bundle, policy, claimed)
    verifier = checker(
        row,
        root,
        remote,
        live,
        state,
        policy,
        grant,
        rules,
        release,
        joined,
        seen,
        roster,
        claimed,
        chronology,
    )
    tests = checks(root, live, state, roster, mutations, row["elfSha256"])
    return {
        "format": "proven.extension.input.v1",
        "trial": trial,
        "approvalSha256": identity(doc),
        "issuance": row,
        "original": doc["original"],
        "acquisition": meta,
        "sdkSha256": identity(cfg["sdk"]),
        "sdkLockSha256": release["sdkLockSha256"],
        "settingsSha256": settings,
        "input": scope,
        "source": live.source,
        "generated": live.generated,
        "diff": mapping["diff"],
        "policySha256": doc["policySha256"],
        "preapprovalSha256": doc["reviewSha256"],
        "prerequisites": tree(folder / "state/operator/prerequisites"),
        "bundleSha256": identity(bundle),
        "history": chronology,
        "publication": status,
        "evidence": {key: sha(path) for key, path in files.items()},
        "claims": claims,
        "verifier": verifier,
        "standalone": tests,
        "decisions": decision(live),
    }
