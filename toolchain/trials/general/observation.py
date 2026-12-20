"""Reconstruct a strict standalone observation using the independent SDK action reader.

No imports from the CLI, generator, application, or native checker under observation.
The authenticated checker receipt is replayed as data, never executed by this reader.
"""

import html
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "toolchain/install-checks"))
import ledger
import replay
from common import (
    canonical,
    checksum,
    digest,
    direct,
    local,
    parse,
    read,
    require,
    sha,
    token,
    tree,
)
from replay import ordered_digest


def records(items, field):
    result = {token(x[field]): x for x in items}
    require(result and len(result) == len(items), "missing or repeated identifiers")
    return result


def normalized(value):
    """JSON with strict booleans. Python object equality would equate True with 1."""
    return json.dumps(
        value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False
    )


def pick(item, names):
    return {k: item[k] for k in names.split()}


def evidence(directory, state, item, name):
    require(
        item["passed"] is True
        and item["complete"] is True
        and item["id"] == name
        and item["runId"] == state["runId"]
        and item["inputSha256"] == state["proof"]["inputSha256"]
        and item["reason"].strip()
        and item["evidence"],
        "unbound or incomplete result " + name,
    )
    files = {k: sha(local(directory, k)) for k in sorted(item["evidence"])}
    require(len(files) == len(item["evidence"]), "repeated evidence")
    return files


def strict(directory, state, report, scope, elf, checks, seen, subject, action):
    """Recompute every checker log digest including the retained payload and raw logs."""
    link = report["checks"]["checkerReceipt"]
    require(link in state["checkerReceipts"], "missing strict checker")
    message = ledger.receipt(directory, link, scope, elf, seen, "strict")
    replay.check(message, subject, action)
    observed = message["observed"]["report"]
    trusted = message["trusted"]["links"]
    result = directory / "strict" / (str(Path(link).parent.name) + ".json")
    replay.same(
        read(result),
        {"receipt": link, "observations": observed, "links": trusted},
        "strict response differs from the checker transcript",
    )
    parent = subject["bound"]
    replay.same(observed["live"], parent, "strict checks do not refer to the verified publication")
    live = []
    traces = []
    expected = []
    for case in checks:
        number = case["key"]
        name = case["id"]
        require(
            type(number) is int and number > 1000 and case["kind"] in {"unit", "http", "mutation"},
            "unexpected standalone case",
        )
        item = state["tests"][name]
        logs = evidence(directory, state, item, name)
        if case["kind"] == "http":
            require(item["detail"]["executedSha256"] == elf, "wrong HTTP program")
            live.append([name, elf, ordered_digest(logs)])
        else:
            require("executedSha256" not in item["detail"], "unexpected tested image")
        # These are typed fields in the saved v1 record. Nested free-form
        # details and expected JSON bodies have deterministic key order.
        typed = pick(case, "key id kind")
        typed["probes"] = [
            {
                "method": p["method"],
                "target": p["target"],
                "content": p.get("content"),
                "status": p["status"],
                "body": parse(normalized(p.get("body"))),
                "document": p["document"],
            }
            for p in case.get("probes", [])
        ]
        row = pick(item, "runId inputSha256 id passed complete evidence reason detail")
        row["detail"] = parse(normalized(row["detail"]))
        trace = ordered_digest(["strict", number, parent, parent, typed, row, logs])
        traces.append({"key": number, "digest": trace})
        expected.append(
            {
                "key": number,
                "parent": parent,
                "subject": parent,
                "payload": elf,
                "passed": True,
                "full": True,
                "executed": True,
                "log": trace,
            }
        )
    require(live, "no live tests")
    replay.same(
        trusted,
        {
            "subjects": {"profile": "standalone"},
            "transcript": ordered_digest([parent, live]),
            "traces": traces,
        },
        "stale strict transcript or exchanged log",
    )
    require(normalized(observed["checks"]) == normalized(expected), "strict test records differ")
    return link, trusted


def http(directory, row, probes, schema):
    """Parse saved HTTP and compare against reviewer expectations independently."""
    detail = row["detail"]
    base = local(directory, "tests/http/" + token(row["id"]))
    address = detail["address"]
    require(
        re.fullmatch(r"127\.0\.0\.1:[1-9][0-9]{0,4}", address)
        and int(address.split(":")[1]) < 65536
        and type(detail["pid"]) is int
        and detail["pid"] > 0
        and read(base / "observed.json") == detail
        and detail["id"] == row["id"]
        and detail["runId"] == row["runId"]
        and detail["passed"] is True
        and probes
        and len(probes) == len(detail["cases"]),
        "incorrect live process or case count",
    )
    wanted = [base / "observed.json"]
    documents = 0
    for i, probe in enumerate(probes):
        candidate = detail["cases"][i]
        require(
            normalized(candidate) == normalized({"body": None, "content": None, **probe}),
            "wire expectation changed",
        )
        method, target = probe["method"], probe["target"]
        request = f"{method} {target} HTTP/1.1\r\nHost: {address}\r\nConnection: close\r\n".encode()
        if "content" in probe:
            body = probe["content"].encode()
            request += (
                f"Content-Type: application/json\r\nContent-Length: {len(body)}\r\n\r\n".encode()
                + body
            )
        else:
            request += b"\r\n"
        sent = base / f"{i}.request"
        received = base / f"{i}.response"
        wanted.extend([sent, received])
        require(direct(sent).read_bytes() == request, "published request differs")
        raw = direct(received).read_bytes()
        header, sep, body = raw.partition(b"\r\n\r\n")
        status, *fields = header.decode("ascii").split("\r\n")
        require(
            sep and re.fullmatch(r"HTTP/1\.1 " + str(probe["status"]) + r" [ -~]+", status),
            "incorrect HTTP status",
        )
        parsed = {}
        for field in fields:
            key, value = field.split(":", 1)
            key = key.lower()
            require(key not in parsed, "duplicate header")
            parsed[key] = value.strip()
        require(
            parsed.get("content-type") == "application/json"
            and parsed.get("connection") == "close"
            and parsed.get("content-length") == str(len(body))
            and "transfer-encoding" not in parsed,
            "incorrect response framing",
        )
        if probe["document"]:
            require(body == schema, "embedded OpenAPI differs from reviewed bytes")
            documents += 1
        else:
            require(
                normalized(parse(body.decode("utf8"))) == normalized(probe["body"]),
                "wrong business result",
            )
    require(
        [p.relative_to(directory).as_posix() for p in wanted] == row["evidence"],
        "wrong raw HTTP logs",
    )
    return len(probes), documents


def unit(directory, row, name, elf):
    detail = row["detail"]
    root = directory / "tests/unit/link"
    engine = read(root / "engine.json")
    tested = engine["tests"]
    labels = read(directory / "source/policy/unit.json")
    observations = detail["observations"]
    app = "//app:" + name + "_test"
    require(
        detail["checkedSha256"]
        == elf
        == tested["programElfSha256"]
        == sha(root / "products" / name)
        and engine["kind"] == "BUILT"
        and observations == tested["suites"]
        and set(observations) == {app, "//runtime:runtime_test"}
        and set(labels) == {app}
        and detail["testInvocation"] == tested["invocation"]
        and detail["programInvocation"]["invocationId"] == tested["programInvocation"]
        and detail["programInvocation"]["status"]
        == detail["testInvocation"]["status"]
        == "SUCCESS",
        "foreign or incomplete native execution",
    )
    runners = {k: [] for k in observations}
    for spawn in ledger.proofs.logs(root / "tests/spawns.json"):
        if spawn["mnemonic"] != "TestRunner":
            continue
        label = spawn["targetLabel"]
        require(
            spawn["cacheHit"] is False
            and spawn["exitCode"] == 0
            and spawn["status"] == ""
            and spawn["runner"] in {"processwrapper-sandbox", "linux-sandbox"},
            "skipped test action",
        )
        runners[label].append(spawn["runner"])
    for label, info in observations.items():
        folder = root / "testlogs" / label[2:].replace(":", "/")
        log = folder / "test.log"
        suites = info["passed"]
        lines = log.read_text().splitlines()
        actual = [
            matched.group(1) for line in lines if (matched := re.fullmatch(r"ok\s+(\S+)", line))
        ]
        require(
            runners[label]
            and info["runner"] in runners[label]
            and info["label"] == label
            and info["logSha256"] == sha(log)
            and info["xmlSha256"] == sha(folder / "test.xml")
            and suites
            and len(suites) == len(set(suites))
            and set(actual) == set(suites)
            and len(actual) == len(suites)
            and f"{len(suites)} passed, 0 failed" in lines,
            "missing or different Rattle execution",
        )
    require(
        sorted(observations[app]["passed"]) == sorted(labels[app]), "different unit expectations"
    )
    return {k: v["passed"] for k, v in observations.items()}


CLASSIFICATIONS = {
    "UNCHANGED": "PASSED",
    "SEMANTIC": "KILLED",
    "SYNTAX": "INVALID",
    "GUARD": "REJECTED",
    "BINDING": "REJECTED",
    "INFRASTRUCTURE": "ERROR",
}


def mutation(directory, state, trial, actual, recorded, elf, name):
    ident, kind = trial["id"], trial["kind"]
    evidence(directory, state, actual, ident)
    detail = actual["detail"]
    base = directory / "mutations" / token(ident)
    link = base / "link"
    require(
        detail["kind"] == recorded["kind"] == kind
        and detail["status"] == recorded["status"] == CLASSIFICATIONS[kind]
        and recorded["evidence"] == actual["evidence"],
        "wrong control status or evidence",
    )
    if kind in {"UNCHANGED", "INFRASTRUCTURE"}:
        require(tree(base / "generated") == state["generated"], "changed control source")
        if kind == "UNCHANGED":
            require(
                detail["controlSha256"]
                == sha(link / "products" / name)
                == elf
                == sha(link / "products" / (name + ".verdict"))
                and read(link / "engine.json")["kind"] == "BUILT",
                "unverified positive control",
            )
            return
        rejection = read(base / "rejection.json")
        require(
            rejection["timeout"] is True
            and not (link / "products").exists()
            and detail["observation"]
            and all(d["exit"] == 6 and d["code"] == "TIMEOUT" for d in detail["observation"]),
            "missing infrastructure refusal",
        )
        return
    edit = trial["edit"]
    source = local(directory / "generated", edit["path"])
    lines = direct(source).read_bytes().split(b"\n")
    before = edit["before"].encode()
    require(
        lines.count(before) == 1 and edit["before"] != edit["after"], "unrelated mutation target"
    )
    at = lines.index(before) + 1
    lines[at - 1] = edit["after"].encode()
    files = {**state["generated"], edit["path"]: digest(b"\n".join(lines))}
    patch = base / "change.diff"
    expected = f"--- a/{edit['path']}\n+++ b/{edit['path']}\n@@ -{at},1 +{at},1 @@\n-{edit['before']}\n+{edit['after']}\n"
    require(
        tree(base / "generated") == files
        and detail["source"] == canonical(files)
        and patch == local(directory, detail["diff"])
        and patch.read_bytes() == expected.encode()
        and edit["propertyId"] == detail["propertyId"] == recorded["propertyId"]
        and edit["operationId"] == detail["operationId"],
        "unreviewed or mixed mutation",
    )
    if kind in {"GUARD", "BINDING"}:
        (diagnostic,) = read(base / "audit.json")
        require(
            diagnostic["code"] == ("BINDING_GUARD" if kind == "GUARD" else "BINDING_CALLEE")
            and not link.exists(),
            "wrong guard or callee refusal layer",
        )
        return
    engine = read(link / "engine.json")
    rejection = engine["rejection"]
    launch = direct(link / "program/launch.log").read_text()
    require(
        engine["kind"] == "REJECTED"
        and rejection["invocation"]["status"] == "BUILD_FAILURE"
        and rejection["target"] == "//app:" + name
        and rejection["compilerSha256"] == ledger.proofs.PIN["compilerSha256"]
        and rejection["operationId"] == edit["operationId"]
        and rejection["propertyId"] == edit["propertyId"]
        and rejection["diagnostics"]
        and rejection["invocation"]["invocationId"] in launch
        and not (link / "products" / name).exists(),
        "different rejection, compiler or publication",
    )
    if kind == "SYNTAX":
        require(
            rejection["class"] == "INVALID"
            and rejection["goal"] is None
            and detail["goal"] is None
            and all(
                f"error: {edit['message']}" in text
                and f"{edit['path']}:{at}:{edit['column']}" in text
                for text in rejection["diagnostics"].values()
            ),
            "syntax control did not match",
        )
        return
    goal = edit["goal"]
    conversion = read(base / "projection.json")
    require(
        kind == "SEMANTIC"
        and rejection["class"] == "ELIGIBLE"
        and rejection["goal"] == detail["goal"] == recorded["goal"] == goal["goal"]
        and rejection["statement"] == conversion["emitted"]
        and conversion["reviewed"] == goal["statement"]
        and conversion["sourceSha256"] == sha(source)
        and conversion["irSha256"] == state["generated"]["ir.json"]
        and detail["witness"] == goal["witness"]
        and goal["facts"]
        and all(
            [x.lstrip() for x in error.splitlines()].count("-- " + fact) == 1
            for error in rejection["diagnostics"].values()
            for fact in goal["facts"]
        ),
        "wrong semantic witness or goal",
    )


def static_bindings(directory, files, source, rules, bundle, name):
    """Check concrete typed instances and keep executable tests separate from their formulas."""
    endpoint = directory / "generated"
    audit = read(directory / "binding-audit.json")
    readme = read(directory / "instance.json")
    bindings = read(directory / "bindings.json")
    source_catalogue = read(source / "policy/catalogue.json")
    source_bindings = read(source / "policy/bindings.json")
    operations = records(read(directory / "ir.json")["operations"], "operationId")
    edges = records(audit["operations"], "operationId")
    links = records(readme["operations"], "operationId")
    spec = direct(endpoint / "app/specs/Lib.antt").read_text()
    declaration = direct(endpoint / "app/specs/G7Declaration.antt").read_text()
    main = direct(endpoint / "app/src/main.rt").read_text()
    sep = f"\nghost {{ use Rattle.{name}.specs.Generality as g7 }};"
    typed = main.split(sep)
    shared = ["U01", "U02", "U03"] + (["U04"] if rules.get("added") else [])
    require(
        audit["variant"] == "production"
        and audit["target"] == "//app:" + name
        and audit["files"] == files
        and audit["appSources"]
        == {k: v for k, v in files.items() if k.startswith("app/") and k != "app/BUILD.bazel"}
        and audit["declarationSha256"] == sha(source / "api.toml")
        and readme["entry"] == "proven_initial"
        and readme["coverage"] == "g7-instantiated"
        and readme["dispatch"] == "proven_dispatch"
        and readme["selection"] == "proven_select"
        and audit["instanceSha256"] == files["instance.json"]
        and len(typed) == 2
        and audit["typedSha256"] == readme["typed"] == digest(typed[0].encode())
        and readme["trace"] is False
        and readme["shared"] == shared
        and readme["declaration"] == files["app/specs/G7Declaration.antt"]
        and files["app/specs/Generality.antt"] == bundle["framework/specs/Generality.antt"]
        and files["app/src/openapi.json"] == files["openapi.json"] == bundle[rules["reference"]]
        and "pub g7-instantiated :" in spec
        and "g7-instantiated s ok" in spec
        and set(links)
        == set(operations)
        == set(edges)
        == set(bindings)
        == set(source_bindings["operations"]),
        "wrong declaration, program, shared theorem or operation roster",
    )
    for item in ["instance.json", "bindings.json", "sources.json", "ir.json", "openapi.json"]:
        require(sha(directory / item) == files[item], "stale view " + item)
    for record in read(directory / "sources.json")["assembly"]:
        src = local(source, record["source"]["path"])
        location = record["generated"]
        full = direct(local(endpoint, location["path"])).read_bytes().splitlines(keepends=True)
        require(
            sha(src) == record["sha256"]
            and record["source"]["line"] == 1
            and location["column"] == 1
            and b"".join(full[location["line"] - 1 :]).startswith(src.read_bytes()),
            "unrelated application source",
        )
    require(
        (endpoint / "app/proofs/Lib.antt")
        .read_bytes()
        .startswith((source / "proofs/Lib.antt").read_bytes())
        and (endpoint / "app/src/witnesses.rt")
        .read_bytes()
        .endswith((source / "tests/caller.rt").read_bytes()),
        "application proof or witness source omitted",
    )
    lines = main.splitlines()
    result = {}
    for identifier, op in operations.items():
        edge = edges[identifier]
        logic = links[identifier]
        binding = bindings[identifier]
        reviewed = source_bindings["operations"][identifier]
        kind = reviewed["kind"]
        args = edge["arguments"]
        symbol = op["symbol"]
        body = "bodies/" + identifier + ".rt"
        key = "key_" + identifier
        catalogue = source_catalogue["properties"][identifier]
        require(
            logic["key"] == key
            and logic["entry"] == "entry_" + identifier
            and logic["binding"] == "bound_" + identifier
            and logic["kind"] == kind
            and logic["validator"] == "g7-correct D." + key
            and "pub bound_" + identifier + " : G.Binds" in declaration
            and "g7-correct D." + key in spec
            and "g7-local-" + identifier + " init" in spec
            and logic["access"] == edge["access"] == binding["access"] == op["access"]
            and logic["symbol"] == edge["symbol"] == binding["symbol"] == symbol
            and len(catalogue) == len(set(catalogue))
            and op["claims"] == edge["claims"] == binding["claims"] == sorted(catalogue)
            and 0 < edge["line"] <= len(lines)
            and binding["binding"]["tests"] == reviewed["tests"],
            "unrelated typed operation " + identifier,
        )
        offset = edge["line"] - 1
        line = lines[offset].strip()
        if kind == "handler":
            d = binding["dispatch"]
            writes = op["access"] == "transition"
            expected = "&a" if op["access"] == "none" else "s, &a"
            require(
                edge["caller"] == "dispatch"
                and edge["validator"] == "proven_valid_" + identifier
                and edge["bodySha256"] == sha(local(source, body))
                and args == expected == d["arguments"]
                and d["call"]["line"] == edge["line"]
                and d["after"] == ("o.next" if writes else "s")
                and d["commit"] == ("commit" if writes else "false")
                and line == f"let o = {identifier}({args});"
                and offset >= 4
                and lines[offset - 4].strip() == f"Command::Call_{identifier}(a) => {{"
                and lines[offset - 3].strip() == f"if !proven_valid_{identifier}(&a) {{"
                and lines[offset - 2].strip()
                == "return Transition { after: s, commit: false, effect: Effect::NoCall };"
                and lines[offset - 1].strip() == "}",
                "missing typed guard or different call " + identifier,
            )
            after = offset + 1
            if writes:
                arms = [f"{reviewed['decision']}::{reviewed['success']}(_) => true,"]
                failures = {
                    f"{reviewed['decision']}::{v} => false," for v in reviewed["errors"].values()
                }
                require(
                    lines[after].strip() == "let commit = match &o.decision {"
                    and lines[after + 1].strip() == arms[0]
                    and {s.strip() for s in lines[after + 2 : after + 2 + len(failures)]}
                    == failures
                    and lines[after + 2 + len(failures)].strip() == "};",
                    "wrong commit gate",
                )
                after += 3 + len(failures)
            require(
                lines[after].strip()
                == f"Transition {{ after: {d['after']}, commit: {d['commit']}, effect: Effect::Ran_{identifier}(a, o) }}",
                "wrong state transfer",
            )
        else:
            require(
                kind in {"constant", "schema"}
                and not args
                and edge["bodySha256"] is None
                and edge["caller"]
                == ("render" if kind == "schema" else "proven_apply_" + identifier)
                and identifier + "()" in line
                and edge["validator"] is None,
                "different constant or schema invocation",
            )
        result[identifier] = {
            "kind": kind,
            "caller": edge["caller"],
            "line": edge["line"],
            "arguments": args,
            "bodySha256": edge["bodySha256"],
            "claims": op["claims"],
            "key": key,
        }
    stages = audit["predecessors"]
    require(
        stages == readme["predecessors"]
        and len(stages) == len(rules.get("parents", []))
        and [s["inserted"] for s in stages] == rules.get("added", []),
        "missing history",
    )
    current = list(links)
    for index in reversed(range(len(stages))):
        previous = stages[index]
        prior = f"app/specs/G7Prior{index}"
        require(
            previous["index"] == index
            and previous["proof"] == f"g7-historical-{index}"
            and previous["proof"] in spec
            and previous["before"] + [previous["inserted"]] + previous["after"] == current
            and previous["operations"] == previous["before"] + previous["after"]
            and previous["declaration"] == files[prior + "Declaration.antt"]
            and previous["bindings"] == files[prior + ".antt"]
            and checksum(previous["typed"]),
            "unbound predecessor",
        )
        current = previous["operations"]
    return {"shared": shared, "operations": result, "history": stages, "typed": readme["typed"]}


def claims(directory, state, report, rules, bundle, policy, catalogue):
    expected = {(c["operationId"], c["propertyId"]): c for c in catalogue["properties"]}
    actual = {(c["operationId"], c["propertyId"]): c for c in report["properties"]}
    bindings = read(directory / "bindings.json")
    protected = {(k, v) for k, row in bindings.items() for v in row["claims"]}
    tested = {(k, "HTTP_CONTENT") for k in bindings}
    require(
        expected
        and len(expected) == len(catalogue["properties"])
        and len(actual) == len(report["properties"])
        and set(expected) == protected
        and not tested.intersection(protected)
        and set(actual) == tested | protected,
        "different approved and proved property rosters",
    )
    for key in tested:
        item = actual[key]
        require(
            item["required"] is False
            and item["proofStatus"] == "UNVERIFIED"
            and item["actionId"] is None
            and item["proofFile"] is None
            and item["testStatus"] == "PASS"
            and item["evidence"],
            "HTTP observations confused with proof",
        )
    checked = report["checks"]
    aliases = {"@controller": state["revision"], "@guest": report["run"]["toolchain"]["image"]}
    resolved = [
        {**a, "revision": aliases.get(a["revision"], a["revision"])}
        for a in catalogue["assumptions"]
    ]
    require(
        records(checked["assumptions"], "id") == records(resolved, "id")
        and set(catalogue["limitations"]) <= set(checked["limitations"])
        and not checked["missing"]
        and not checked["unexpected"]
        and checked["required"] == checked["present"]
        and set(checked["required"]) == {k for _, k in expected},
        "missing claim, assumption, or limitation",
    )
    (theorem,) = [
        row
        for row in report["build"]["actions"]
        if row["mnemonic"] == "RattleTheorem" and row["target"] == report["run"]["target"]
    ]
    require(
        theorem["exit"] == 0
        and theorem["logRef"] == "build/link/program/spawns.json"
        and checksum(theorem["id"]),
        "invalid application theorem",
    )
    source = (directory / "generated/app/specs/Lib.antt").read_text()
    main = (directory / "generated/app/src/main.rt").read_text()
    base = rules["baseline"] + "/"
    deps = {k for k in bundle if k.startswith(base) and k[len(base) :] not in rules["writable"]}
    deps.update([rules["claims"], "framework/specs/Generality.antt"])
    for key, claim in expected.items():
        result = actual[key]
        clause = local(policy, claim["source"])
        text = direct(clause).read_text()
        anchor = claim["anchor"]
        require(
            sha(clause) == bundle[claim["source"]] and anchor and text.count(anchor) == 1,
            "changed protected clause",
        )
        start = text.index(anchor)
        formula = text[start:].split("\n\n", 1)[0].rstrip()
        location = text[:start].count("\n") + 1
        column = len(text[:start].split("\n")[-1]) + 1
        paths = {"authority/" + k: bundle[k] for k in deps | {claim["source"]}}
        proof = None if claim["proof"] == "automatic" else "generated/app/" + claim["proof"]
        body = "bodies/" + key[0] + ".rt"
        body = (
            "source/" + body
            if "project/" + body in state["inputs"]
            else "generated/app/src/main.rt"
        )
        require(
            source.count(formula) + main.count(formula) == 1
            and result["proofStatus"] == "PROVED"
            and result["testStatus"] == "PASS"
            and result["required"] is True
            and all(result[k] == claim[k] for k in ["clause", "scope", "symbol", "assumptions"])
            and result["actionId"] == theorem["id"]
            and result["proofFile"] == proof
            and result["automatic"] is (proof is None)
            and result["checkedBody"] == body
            and result["dependencies"] == paths
            and result["clauseSha256"] == digest(formula.encode())
            and result["formulaSource"] == f"authority/{claim['source']}:{location}:{column}"
            and result["operatorSemantics"]
            and result["dialect"],
            "wrong formal claim or dependencies",
        )
        links = {path for k in claim["tests"] for path in state["tests"][k]["evidence"]}
        links.update(
            [
                body,
                "generated/app/src/main.rt",
                "binding-audit.json",
                state["proof"]["receipt"],
                "build/link/engine.json",
            ]
        )
        if proof:
            links.add(proof)
        require(links == set(result["evidence"]), "missing property evidence")
        for path in links:
            direct(local(directory, path))
    return sorted([list(k) for k in actual])


def report_views(directory, report, markdown):
    """Compare acceptance facts in both views to the already replayed action evidence."""
    data = read(directory / "build/link/engine.json")["program"]
    actions = [
        {
            "id": row["actionKey"],
            "target": row["target"],
            "mnemonic": row["mnemonic"],
            "exit": row["exitCode"],
            "inputsSha256": row["inputsSha256"],
            "outputs": row["outputs"],
            "logRef": "build/link/program/spawns.json",
        }
        for row in data["actions"]
    ]
    checks = report["checks"]
    replay.same(report["build"]["actions"], actions, "different reported actions")
    require(
        checks["original"] == checks["expanded"] == "NOT_RUN"
        and checks["gates"].keys() == {f"G{i}" for i in range(1, 10)}
        and all(row["status"] == "PENDING" for row in checks["gates"].values())
        and markdown.startswith(
            "# Proven guarantee report\n\n**PASS** · general-v1 · STANDALONE\n"
        ),
        "wrong standalone scope or premature release credit",
    )
    sections = {}
    title = None
    for line in markdown.splitlines():
        if line.startswith("## "):
            title = line[3:]
            require(title not in sections, "repeated report section")
            sections[title] = []
        elif line.startswith("| "):
            require(title is not None and line.endswith(" |"), "malformed report table")
            sections[title].append([html.unescape(x) for x in line[2:-2].split(" | ")])

    def fields(title, expected):
        actual = dict(sections[title][2:])
        require(
            len(actual) == len(sections[title]) - 2 and expected.items() <= actual.items(),
            "different Markdown " + title,
        )

    def projected(title, entries, columns):
        rows = sections[title][2:]
        keys = columns.split()

        def display(val):
            if val is None:
                return "Unavailable"
            if isinstance(val, dict):
                return normalized(val)
            return str(val)

        expected = [[display(row[k]) for k in keys] for row in entries]
        require([row[: len(keys)] for row in rows] == expected, "different Markdown " + title)

    run, build, inputs = report["run"], report["build"], report["inputs"]
    fields(
        "Run",
        {
            "Run ID": run["runId"],
            "Invocation": run["invocationId"],
            "Revision": run["commit"],
            "Transport": run["transport"],
            "Target": run["target"],
            "Original PRD outcome": checks["original"],
            "Expanded public outcome": checks["expanded"],
            "Input SHA-256": inputs["sha256"],
            "After SHA-256": inputs["afterSha256"],
        },
    )
    fields(
        "Build",
        {
            "Type verdict": build["typeStatus"],
            "Safety verdict": build["safetyStatus"],
            "Verdict SHA-256": build["verdictSha256"],
            "Published SHA-256": build["publishedSha256"],
            "Executed SHA-256": build["executedSha256"],
            "Declared axioms": "—",
            "Exclusions": ", ".join(build["exclusions"]) or "—",
            "Exit": str(build["exit"]),
        },
    )
    projected("Operations", report["operations"], "operationId method template symbol access")
    projected("Guarantees", report["properties"], "propertyId proofStatus testStatus operationId")
    projected("Tests", checks["tests"], "id status executedSha256 probeSha256")
    projected("Mutations and controls", checks["mutations"], "id kind status")
    projected("Assumptions", checks["assumptions"], "id owner revision")
    projected(
        "Release gates", [{"id": k, **v} for k, v in sorted(checks["gates"].items())], "id status"
    )
    projected("Executed actions", actions, "id target mnemonic exit inputsSha256 outputs")


def run_status(directory, state, report, scope, elf, name):
    metadata = report["run"]
    build = report["build"]
    require(
        metadata["runId"] == scope["run"]
        and metadata["schemaVersion"] == 1
        and metadata["profile"] == scope["profile"] == "general-v1"
        and metadata["target"] == "//app:" + name
        and metadata["commit"] == scope["revision"]
        and metadata["status"] == "PASS"
        and metadata["transport"] == "native"
        and metadata["scope"] == "STANDALONE"
        and build["exit"] == 0
        and build["verdictSha256"] == build["publishedSha256"] == build["executedSha256"] == elf
        and build["typeStatus"] == build["safetyStatus"] == "PROVED"
        and build["axioms"] == []
        and report["diagnostics"] == state["diagnostics"] == []
        and state["subset"] is None
        and state["verifiedTests"] is True
        and state["verifiedMutations"] is True
        and not direct(directory / "diagnostics.jsonl").read_bytes()
        and report["inputs"]
        == read(directory / "inputs.json")
        == {
            "files": state["inputs"],
            "after": state["inputs"],
            "sha256": scope["inputs"],
            "afterSha256": scope["inputs"],
        },
        "unaccepted, stale or non-standalone report",
    )
    report_views(directory, report, direct(directory / "report.md").read_text())
    commands = tree(directory / "commands")
    stages = {}
    for path in commands:
        invocation = read(local(directory / "commands", path))
        key = invocation["command"]
        require(
            path == token(invocation["invocation"]) + ".json"
            and invocation["exit"] == 0
            and invocation["source"] == state["sourceId"]
            and invocation["inputs"] == scope["inputs"]
            and invocation["runId"] == scope["run"]
            and key not in stages,
            "wrong or repeated command",
        )
        stages[key] = invocation["invocation"]
    require(
        set(stages) == {"prove", "test", "mutate", "report"}
        and stages["report"] == metadata["invocationId"],
        "missing or extra strict command",
    )
    return commands


def inspect_run(
    directory, remote_run, release, bundle, source, rules, policy, elf, grant, authority_sha256
):
    """Inspect one complete run. The caller must authenticate its external subjects first."""
    generated = tree(directory / "generated")
    state = read(directory / "state.json")
    name = token(rules["publication"])
    require(
        remote_run.name == directory.name
        and re.fullmatch("p-[0-9a-f]{32}", directory.name)
        and source == tree(directory / "source")
        and state["project"] == rules["project"]
        and state["profile"] == rules["profile"] == "general-v1"
        and rules["b15"] is False
        and rules["operator"] is None
        and rules["required"],
        "wrong verification scope",
    )
    replay.settings(grant, rules, release, state)
    scope = ledger.compare_world(state, directory.name, release, bundle, source, generated)
    seen = set()
    joined, files, published = ledger.verify_run(
        directory, remote_run, scope, state, bundle, elf, None, seen, name=name
    )
    subject = replay.approved_subject(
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
    )
    report = read(directory / "report.json")
    settings = replay.settings(
        grant, rules, release, state, report, read(directory / "inputs.json")
    )
    invocations = run_status(directory, state, report, scope, elf, name)
    linked = static_bindings(directory, generated, directory / "source", rules, bundle, name)
    op = records(read(directory / "ir.json")["operations"], "operationId")
    reports = records(report["operations"], "operationId")
    require(set(op) == set(reports), "incomplete operation report")
    for identifier, projection in reports.items():
        expected = op[identifier]
        declared = read(directory / "source/policy/bindings.json")["operations"][identifier]
        require(
            all(projection[k] == expected[k] for k in ["method", "template", "symbol", "access"])
            and projection["tests"] == declared["tests"]
            and projection["properties"] == expected["claims"]
            and projection["callSites"],
            "incorrect operation report",
        )

    def policy_input(what):
        item = rules[what]
        return read(local(policy, item), bundle[item])

    roster = policy_input("tests")["cases"]
    mutants = policy_input("mutations")["cases"]
    properties = claims(directory, state, report, rules, bundle, policy, policy_input("claims"))
    checks = report["checks"]
    live = records(checks["tests"], "id")
    controls = records(checks["mutations"], "id")
    require(
        [x["key"] for x in roster] == rules["required"]
        and list(records(roster, "id")) == checks["requiredTests"] == list(live)
        and live.keys() == state["tests"].keys()
        and list(records(mutants, "id")) == checks["requiredMutations"] == list(controls)
        and controls.keys() == state["mutations"].keys(),
        "missing, duplicate or unreviewed check",
    )
    action = replay.command(directory, remote_run, "strict", release, authority_sha256)
    strict_link, traces = strict(
        directory, state, report, scope, elf, roster, seen, subject, action
    )
    unit_cases = {}
    requests = documents = mutations = 0
    schema = direct(directory / "openapi.json").read_bytes()
    for case in roster:
        ident = case["id"]
        row = state["tests"][ident]
        verdict = live[ident]
        require(
            verdict["status"] == "PASS"
            and verdict["evidence"] == row["evidence"]
            and verdict["executedSha256"] == row["detail"].get("executedSha256"),
            "wrong test verdict",
        )
        if case["kind"] == "http":
            count, docs = http(directory, row, case["probes"], schema)
            requests += count
            documents += docs
        elif case["kind"] == "unit":
            require(not unit_cases, "duplicate unit scope")
            unit_cases = unit(directory, row, name, elf)
        elif case["kind"] == "mutation":
            mutations += 1
            require(
                row["detail"]["baseline"] == elf
                and read(
                    directory / "mutations/observations.json", row["detail"]["mutationsSha256"]
                )
                == state["mutations"],
                "mixed mutation records",
            )
    require(
        unit_cases
        and requests
        and documents
        and mutations == 1
        and sum(x["kind"] == "UNCHANGED" for x in mutants) == 1
        and any(x["kind"] in {"SEMANTIC", "SYNTAX", "BINDING", "GUARD"} for x in mutants),
        "insufficient native, wire, schema or control coverage",
    )
    for trial in mutants:
        ident = trial["id"]
        mutation(directory, state, trial, state["mutations"][ident], controls[ident], elf, name)
    return {
        "scope": scope,
        "verified": published,
        "settingsSha256": settings,
        "proof": subject["proof"],
        "links": traces,
        "commands": invocations,
        "sourceId": state["sourceId"],
        "binding": linked,
        "properties": properties,
        "passedNative": unit_cases,
        "httpCases": requests,
        "embeddedSchemaChecks": documents,
        "openapiSha256": digest(schema),
        "mutationStatus": {k: v["status"] for k, v in controls.items()},
        "evidence": {
            k: ledger.reference(directory, p)
            for k, p in {
                **files,
                "strict": local(directory, strict_link),
                "engine": directory / "build/link/engine.json",
                "report": directory / "report.json",
                "markdown": directory / "report.md",
                "binding": directory / "binding-audit.json",
                "instance": directory / "instance.json",
                "suite": directory / "tests/unit/link/tests/spawns.json",
            }.items()
        },
    }
