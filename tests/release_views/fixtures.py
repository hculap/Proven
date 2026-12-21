"""Small non-executable unit fixtures for the external reader only.

No verifier, issuer, trial, release or SDK run takes place. Data is created under
TemporaryDirectory. Every file called a program contains ordinary fixture text.
"""

from copy import deepcopy
from pathlib import Path

from files import digest, encode, identity, inventory, parse
from pages import Page


DOCS = Path(__file__).absolute().parents[2] / "docs/evidence"
OPERATOR = digest(b"synthetic operator")
CHECKER = "c03208a2e5f3e77d53b816fb546c696f21be060dbebe512fa7d1609ead449a5d"
BINDING = "1170982cdc6e0d8db52655896fd5e1d144de6f658aa8c07fe70d566b0569eb67"
COMMIT = "e" * 40
R7 = "7401ad6ebaa7fc51324fbec66a004ba59309ebcb"
R8 = "7dde37421827058d57ae24aa291c838d573a4dab"
R9 = "eb28db19e760a4a5729c2cd87b154959b521aa1c"
CLOCKS = "foundation/resources.json"
PUBLIC = ["sdk-r7/" + s for s in ("descriptor.json", "timings.json", "qualification.json",
                                  "differences.json", "REVIEW.md")]
SI = ["HUMAN_REVIEW", "FORMAL_PROOF", "HUMAN_REVIEW", "DISTRIBUTION", "TIMING"]
R9_LINKS = {
    "SI04": ["sdk-r9/" + k for k in ("descriptor.json", "qualification.json", "differences.json", "REVIEW.md")],
    "SI05": ["sdk-r9/" + k for k in ("timings.json", "qualification.json", "REVIEW.md")],
    "G9": ["developer/" + k for k in ("eligibility.json", "review.json", "observations.json", "request.json",
                                      "warm_latency.txt", "requirement.md")]
          + [f"developer/{suite}/{name}.json" for suite in ("checks", "strict", "background", "dev")
             for name in ("authenticated", "replay")],
}


def put(root, key, value):
    path = root / key
    path.parent.mkdir(parents=True, exist_ok=True)
    raw = value if isinstance(value, bytes) else encode(value)
    path.write_bytes(raw)
    return digest(raw)


class TableTemplate(Page):
    """Populate boilerplate for round-trip tests. Literal cell oracles are separate."""
    def __init__(self):
        self.lines, self.links, self.rows = [], set(), 0

    def line(self, text):
        self.lines.append(text)
        self.position = len(self.lines)


def write_view(root, doc):
    page = TableTemplate()
    page.compare(doc)
    put(root, "report.md", ("\n".join(page.lines) + "\n").encode())
    put(root, "inputs.json", doc["inputs"])
    put(root, "diagnostics.jsonl", b"".join(map(encode, doc["diagnostics"])))
    put(root, "report.json", doc)


def transcript(root, folder, request, stage, inv):
    kind = {"strict": 4, "nativeRelease": 5, "publicRelease": 6}[stage]
    c = dict(nonce=100 + request, request=request)
    records = {
        "identities.json": {}, "invocation.json": inv,
        "process.json": dict(exit=0, signal=None, sent=1, failure=None),
        "session.json": dict(challenge=c, stage=stage, checker=dict(binding=BINDING, elf=CHECKER)),
        "stdin": b"x", "stderr": b"", "stdout": f"1 {kind} {100 + request} {request} 0\n".encode(),
    }
    hashes = {k: put(root, folder + k, v) for k, v in records.items()}
    closure = put(root, folder + "final.json", dict(challenge=c, files=hashes, status="consumed", failure=None))
    put(root, folder + "receipt.json", dict(challenge=c, record=closure, checker=BINDING,
                                            stage=stage, invocation=hashes["invocation.json"]))
    return closure


def run(root, role, number, commit=COMMIT):
    extended = role in ("extension", "replay")
    profile = "extension" if extended else "base"
    target = "//app:inventory"
    toolchain = dict(rattle="a", antt="b", bazel="c", generator="d", image="e", versions={},
                     digests={"fixture": OPERATOR})
    info = dict(schemaVersion=1, runId=role, commit=commit, profile=profile, scope="STANDALONE" if extended else "PR",
                transport="native", target=target, toolchain=toolchain, invocationId=f"case{number}", linkedRuns=[],
                timings=dict(bootstrapMs=None, fullProofMs=2, recheckMs=None, elapsedMs=5, peakKib=3, queueMs=None),
                status="PASS", reason="Unit test fixture")
    evidence = ["example.log"]
    put(root, "example.log", b"test-only log")
    program = ("TEST ONLY " + profile).encode()
    elf = put(root, "bin/inventory", program)
    for name in ("inventory.verdict", "inventory"):
        put(root, "build/link/products/" + name, program)
    generated = {}
    for key in ("ir.json", "openapi.json", "app/src/openapi.json", "sources.json", "bindings.json", "instance.json"):
        generated["generated/" + key] = put(root, "generated/" + key, {"case": profile})
        if "/" not in key:
            put(root, key, {"case": profile})
    pin = digest(encode(generated).rstrip(b"\n"))
    put(root, "bin/publication.json", dict(inputSha256=pin, status="PROVED", directory="build", name="inventory",
                                            executable="bin/inventory", identity=elf, elapsedMs=2))
    live = {"scope": dict(project="inventory", profile=profile, inputs=pin, run=role, revision=commit),
            "seal": dict(elf=elf, verdictBytes=elf, publishedBytes=elf)}
    folder = f"acceptance/{number}/"
    path = folder + "receipt.json"
    traces, checks = [], []
    for key in range(1, 13):
        subject = {"seal": {"elf": OPERATOR}} if key == 8 else live
        traces.append(dict(key=key, digest=OPERATOR))
        checks.append(dict(key=key, log=OPERATOR, parent=live, subject=subject, payload=subject["seal"]["elf"],
                           passed=True, executed=True, full=True))
    inv = dict(authority={"stage": "strict"}, proposal={"stage": "strict"},
               trusted={"links": dict(traces=traces)}, observed={"report": dict(live=live, tested=elf, checks=checks)})
    record = transcript(root, folder, number, "strict", inv)
    put(root, f"strict/{number}.json", dict(receipt=path, observations=inv["observed"]["report"],
                                          links=inv["trusted"]["links"]))
    ass = [dict(id="A%02d" % n, owner="unit", revision=commit, scope="all", control="review", rationale="test")
           for n in range(1, 7)]
    actions = [dict(id=m, target=target, mnemonic=m, inputsSha256=pin, outputs={"file": elf}, exit=0,
                    logRef=evidence[0]) for m in ("RattleVerdict", "RattleTheorem", "RattlePublish")]
    build = dict(actions=actions, labels=[target], axioms=[], exclusions=[], exit=0, verdictSha256=elf,
                 publishedSha256=elf, executedSha256=elf, typeStatus="PROVED", safetyStatus="PROVED",
                 reason="fixture", evidence=evidence)
    tests = [dict(id="T%02d" % n, status="PASS", executedSha256=elf if n == 4 else None,
                  probeSha256=OPERATOR if n == 8 else None, evidence=evidence, reason="fixture")
             for n in range(1, 13)]
    controls = [
        ("UNCHANGED", "UNCHANGED", "PASSED"), ("EXACT", "SEMANTIC", "KILLED"),
        ("SYNTAX", "SYNTAX", "INVALID"), ("BIND", "BINDING", "REJECTED"),
        ("GUARD", "GUARD", "REJECTED"), ("DEADLINE", "INFRASTRUCTURE", "ERROR"),
    ]
    witness = encode(dict(propertyId="V03", request=dict(id=1, quantity=3), before=[10, 4], expected=dict(stock=[7, 4]),
                          mutantStock=[10, 4], violatedEquality=dict(left=13, right=10))).decode().strip()
    mutants = [dict(id="M-" + name, kind=kind, status=status,
                    goal="returns-then-id-eq1-clause-balance" if name == "EXACT" else None,
                    propertyId="V03" if name == "EXACT" else None, witness=witness if name == "EXACT" else None,
                    diff=None if name == "UNCHANGED" else evidence[0], evidence=evidence, reason="unit")
               for name, kind, status in controls]
    operations, props = [], []
    names = {"health": [], "openapi": [], "get_inventory": [8, 9, 10],
             "reserve": [1, 2, 3, 4, 5, 6, 7, 8, 10]}
    if extended:
        names["can_reserve"] = [8, 10, 11]
    for name, ids in names.items():
        required = ["V%02d" % n for n in ids]
        operations.append(dict(operationId=name, method="GET", template="/" + name, symbol=name, callSites=["here"],
                               access="none", modelRef=None, properties=required, assumptions=["A01"], tests=["T04"]))
        for key in required + ["HTTP_CONTENT"]:
            proved = key in required
            props.append(dict(operationId=name, propertyId=key, symbol=name, clause="test", scope="fixture",
                              required=proved, proofStatus="PROVED" if proved else "UNVERIFIED", testStatus="PASS",
                              assumptions=["A01"], evidence=evidence, reason="unit", formulaSource="case",
                              clauseSha256=pin, dependencies=generated, actionId="RattleTheorem" if proved else None,
                              proofFile=None, automatic=proved, dialect=None, operatorSemantics=None, checkedBody=None))
    pending = dict(status="PENDING", reason="future", evidence=[])
    additions = {f"{p}{i:02}": pending for p, n in (
        ("SDK", 6), ("U", 4), ("AG", 6), ("AIV", 6), ("AI", 10), ("SI", 5)) for i in range(1, n + 1)}
    required = ["V%02d" % n for n in range(1, 12 if extended else 11)]
    c = dict(tests=tests, mutations=mutants, required=required, requiredTests=[t["id"] for t in tests],
             requiredMutations=[m["id"] for m in mutants], present=required, missing=[], unexpected=[], assumptions=ass,
             limitations=["Rust generator, parsing and evidence are trusted outside AnTT."],
             gates={f"G{i}": pending for i in range(1, 10)}, additions=additions, checkerReceipt=path,
             reviews=[dict(id=f"SI0{i}", kind=k, status="PENDING", reviewer=None, command=[], revision=None,
                           runId=None, evidence=[], gap="Waiting") for i, k in enumerate(SI, 1)],
             bridge=None, original="NOT_RUN", expanded="NOT_RUN", inlineLog=None)
    doc = dict(run=info, inputs=dict(files=generated, after=generated, sha256=pin, afterSha256=pin),
               build=build, operations=operations, properties=props, checks=c, diagnostics=[])
    write_view(root, doc)
    return doc, live, record


def decision(doc):
    checks = doc["checks"]
    return dict(profile=doc["run"]["profile"], scope=doc["run"]["scope"], status="PASS", project="inventory",
                required=checks["required"], operations=doc["operations"],
                contracts=[dict(operation=p["operationId"], id=p["propertyId"], clause=p["clause"],
                                scope=p["scope"], symbol=p["symbol"], formula=p["formulaSource"],
                                digest=p["clauseSha256"], required=p["required"], dependencies=p["dependencies"],
                                proof=p["proofStatus"], test=p["testStatus"], assumptions=p["assumptions"])
                           for p in doc["properties"]],
                tests=[[t["id"], "PASS"] for t in checks["tests"]],
                mutations=[[m[k] for k in ("id", "kind", "status", "goal", "propertyId", "witness")]
                           for m in checks["mutations"]], type="PROVED", safety="PROVED",
                requiredTests=checks["requiredTests"], requiredMutations=checks["requiredMutations"])


def attachment(path):
    if path == "developer/requirement.md":
        return DOCS.parent / "POC-DEVELOPER-SCOPE.md"
    if path.startswith("developer/"):
        return DOCS / "developer-r9" / path.split("/", 1)[1].replace("warm_latency.txt", "warm_latency.log")
    return DOCS / path


def r9_catalogue(root, records, links):
    """Test only the developer section and its related findings in a disposable catalogue."""
    names = ("G6", "G9", "SI04", "SI05")
    rows = {k: parse((root / f"release/records/{k}.json").read_bytes()) for k in names}
    decision = parse(attachment("developer/eligibility.json").read_bytes())
    data = dict(format="proven.release.catalogue.v1", scope="public", developer=decision, findings=rows)
    lines = [
        "# Offline test data", "", "## Developer workflow", "",
        f"The [separate decision](./developer/eligibility.json) is <code>VERIFIED</code> for revision <code>{R9}</code>.",
        "Reviewer <code>codex-oas&#95;tests</code> examined the [four suites](./developer/observations.json) "
        "under the [owner requirement](./developer/requirement.md).",
        "The [review](./developer/review.json) has SHA-256 <code>"
        "a72f07756598964117ad0c1d4e0b0f2a6c5d41beddab34b6e06165b81b81b650</code>. G9 carries the reviewed evidence. "
        "This finding alone cannot authorize release.", "", "## Criterion findings", "",
    ]
    for key in names:
        lines += [f"### {key}", "", "**VERIFIED** · <code>fixture</code> · "
                  f"<code>{R9}</code> · <code>base</code>", "", "Finding — data", "",
                  f"* Commands <code>read-only</code>, <code>{key}</code>",
                  "* Locations <code>test</code>", "* Open gaps None"]
        lines += [f"* [{path}](./{path}) SHA-256 <code>{sha}</code>" for path, sha in rows[key]["evidence"].items()]
        lines.append("")
    g6 = deepcopy(rows["G6"])
    for path, contents in (("catalogue.json", data), ("catalogue.md", "\n".join(lines).encode())):
        g6["evidence"][path] = put(root, "release/support/" + path, contents)
    records["G6"] = put(root, "release/records/G6.json", g6)
    links["G6"] = ["release/records/G6.json", *("release/support/" + p for p in sorted(g6["evidence"]))]


def released(temp, public, *, revision=R7, trial_revision=None, citations=None):
    """Prepare a fresh disposable set of labeled raw fixtures for one validation call."""
    root = temp / "new/base"
    mode = "public" if public else "native"
    stage = mode + "Release"
    docs, live, measurements, ledgers = {}, {}, {}, {}
    for i, role in enumerate(("base", "extension", "reproduction", "replay"), 1):
        p = temp / "original" / role
        commit = trial_revision if trial_revision and role in ("extension", "replay") else revision
        report, bound, record = run(p, role, i, commit)
        docs[role], live[role] = report, bound
        files = inventory(p)
        ledgers[role] = identity(files)
        desc = dict(role=role, runId=role, run=i, job=i + 10, commit=commit,
                    recordSha256=record, reportSha256=files["report.json"])
        if role in ("extension", "replay"):
            desc.update(trial=role, submissionSha256=OPERATOR, snapshot=OPERATOR)
        acquisition = f"acquisition/{role}.json"
        data = dict(format="proven.release.acquisition.v1", descriptor=desc, role=role,
                    auditSha256=OPERATOR, operatorSha256=OPERATOR, checkerSha256=BINDING, filesSha256=ledgers[role])
        acq = put(root, "release/support/" + acquisition, data)
        measurements[role] = dict(workspace=f"gh-{i}-1-job-{10+i}", filesSha256=ledgers[role],
                                  reportSha256=files["report.json"], recordSha256=record, runId=role,
                                  acquisition=acquisition, acquisitionSha256=acq)
        for key in files:
            dest = key
            if role != "base" or key in ("report.json", "report.md", "inputs.json", "diagnostics.jsonl"):
                dest = f"release/runs/{role}/{key}"
            put(root, dest, (p / key).read_bytes())
    comparisons = {}
    for a, b in (("base", "reproduction"), ("extension", "replay")):
        generated = {k[10:]: v for k, v in docs[a]["inputs"]["files"].items()}
        comparisons[b] = dict(format="proven.reproduction.v1", original=live[a], clean=live[b],
                              generated=generated, decision=decision(docs[a]), differentExecutable=False)
    put(root, "release/lineage.json", dict(controller=revision, scope=mode, reviewer="fixture",
                                          measurements=live, differences={}, comparisons=comparisons))
    if citations is None and revision == R9:
        citations = R9_LINKS
    elif citations is None:
        docs_for_sdk = [s.replace("sdk-r7/", "sdk-r8/") for s in PUBLIC] if revision == R8 else PUBLIC
        citations = {k: [CLOCKS, *docs_for_sdk] for k in ("SI04", "SI05")}
    paths = {CLOCKS}
    if public:
        for names in citations.values():
            paths.update(names)
    support = {k: put(root, "release/support/" + k, attachment(k).read_bytes())
               for k in sorted(paths)}
    terms = [("F", 15), ("N", 7), ("V", 11), ("T", 14), ("B", 18)]
    names = [f"{p}{i:02}" for p, n in terms for i in range(1, n + 1)]
    names += [f"M{i}" for i in range(6)] + [f"G{i}" for i in range(1, 10 if public else 7)]
    if public:
        names += list(docs["base"]["checks"]["additions"])
    records, links = {}, {}
    by_trial = {"T13": "extension", "T14": "reproduction", "T14-replay": "replay"}
    for k in names + ["T14-replay"]:
        ids = sorted(citations.get(k, [CLOCKS]))
        row = dict(id=k, status="VERIFIED", reviewer="fixture", reason="data",
                   revision=docs[by_trial.get(k, "base")]["run"]["commit"],
                   runId=by_trial.get(k, "base"), command=["read-only", k], locations=["test"], gaps=[],
                   evidence={name: support[name] for name in ids})
        path = f"release/records/{k}.json"
        records[k] = put(root, path, row)
        links[k] = [path] + ["release/support/" + name for name in ids]
    if public and revision == R9:
        r9_catalogue(root, records, links)
    docket = dict(format="proven.release.docket.v1", controller=revision, scope=mode, reviewer="fixture",
                  inputs=measurements, records=records, bootstrapMs=13022460, recheckMs=5828, differences={},
                  checkerSha256=BINDING, operatorSha256=OPERATOR)
    docket_sha = put(root, "release/docket.json", docket)
    children = {k: live[k] for k in by_trial.values()}
    children["probe"] = {"seal": {"elf": OPERATOR}}
    keys = [(i, f"T{i:02}") for i in range(1, 15)] + [(114, "T14-replay")]
    keys += [(i + 100, f"G{i}") for i in range(1, 10 if public else 7)]
    if public:
        keys += [(n + i, f"{p}0{i}") for p, n, last in (("SDK", 200, 6), ("AG", 300, 6), ("SI", 400, 5))
                 for i in range(1, last + 1)]
    traces, checks = [], []
    strict = parse((root / "strict/1.json").read_bytes())
    for key, name in keys:
        bound = children["probe"] if key == 8 else live[by_trial.get(name, "base")]
        sample = dict(key=key, parent=live["base"], subject=bound, payload=bound["seal"]["elf"])
        b15 = None
        measured = dict(log=None, passed=True, full=True, executed=True, **sample)
        if key <= 12:
            measured = strict["observations"]["checks"][key - 1]
            b15 = [strict["links"]["traces"][key - 1], measured]
        data = dict(format="proven.release.role.v1", review=[name, records[name]], stage=stage, b15=b15,
                    measured=measured, docketSha256=docket_sha, measurements=measurements, **sample)
        trace = put(root, f"release/roles/{key}.json", data)
        checks.append(dict(log=trace, executed=True, passed=True, full=True, **sample))
        traces.append(dict(key=key, digest=trace))
    action = dict(stage=stage, action=dict(primary="service", command=docket_sha, caller=OPERATOR))
    inv = dict(authority=dict(baseline={"extra": []}, **action), proposal=action,
               trusted=dict(links=dict(subjects=dict(profile="release", subjects=children), traces=traces)),
               observed=dict(report=dict(live=live["base"], checks=checks)))
    transcript(root, "release/checker/", 50, stage, inv)
    report = deepcopy(docs["base"])
    info, c = report["run"], report["checks"]
    info["timings"].update(bootstrapMs=13022460, recheckMs=5828)
    info.update(scope="PUBLIC_RELEASE" if public else "NATIVE_RELEASE", status="FULL", reason=(
        "All original native gates and the separately assessed public SDK gates passed." if public else
        "Original native G1 through G6 passed. Expanded scope requires a separate decision."))
    c.update(original="FULL", expanded="PASS" if public else "NOT_RUN", checkerReceipt="release/checker/receipt.json")
    for test, role in by_trial.items():
        path = f"release/runs/{role}/report.json"
        info["linkedRuns"].append(dict(kind="EXTENSION" if test == "T13" else "REPRODUCTION",
                                       runId=role, reportSha256=measurements[role]["reportSha256"], evidence=path))
        if test == "T14-replay":
            continue
        extra = (links["T14-replay"] + ["release/lineage.json"]) if test == "T14" else []
        c["requiredTests"].append(test)
        c["tests"].append(dict(id=test, status="PASS", executedSha256=None, probeSha256=None,
                               evidence=links[test] + extra + [path],
                               reason=f'data Linked run {role} executed {live[role]["seal"]["elf"]}.'))
    for table in (c["gates"], c["additions"]):
        for k in table.keys() & links.keys():
            table[k] = dict(status="PASS", reason="data", evidence=links[k])
    if public:
        for review in c["reviews"]:
            k = review["id"]
            review.update(status="PASS", reviewer="fixture", revision=revision, runId="base",
                          command=["read-only", k], evidence=links[k], gap=None)
    write_view(root, report)
    auth = dict(format="proven.adjudication.acquisition.v1", status="PASS", control=COMMIT,
                origin=dict(conclusion="success", attempt=1, ref="refs/heads/ci/proven-adjudication", control=COMMIT,
                            workflow=".github/workflows/adjudicate.yml"), operatorSha256=OPERATOR,
                checkerSha256=BINDING, inventories=ledgers, mode=mode, outputSha256=identity(inventory(root)))
    sha = put(temp, "synthetic.json", auth)
    return root, report, [temp / "synthetic.json", sha], docket_sha


def denied(root, parent, prior, retained=True):
    """Failure review only. Never issues a decision or writes to the original parent."""
    for name in inventory(parent):
        dest = "refusal/parent/" + name if name in ("report.json", "report.md", "inputs.json", "diagnostics.jsonl") else name
        put(root, dest, (parent / name).read_bytes())
    files = inventory(parent)
    failures = {"SI05": "measurement missing"} if retained else {"T13": "participant unavailable"}
    decision = dict(format="proven.release.refusal.v1", scope="public" if retained else "native",
                    reviewer="unit", parentRun="base", parentFilesSha256=identity(files), parentReportSha256=files["report.json"],
                    earliest="missing measurement", retry="repeat", failures=failures,
                    evidence={"issue.txt": put(root, "refusal/evidence/issue.txt", b"fixture")})
    sha = put(root, "refusal/decision.json", decision)
    d = deepcopy(prior)
    d["run"].update(scope="PUBLIC_RELEASE" if retained else "NATIVE_RELEASE", status="FAIL",
                    reason="missing measurement Retry instructions follow in the diagnostics.")
    evidence = ["refusal/decision.json", "refusal/evidence/issue.txt"]
    c = d["checks"]
    if retained:
        c["expanded"] = "FAIL"
        c["additions"]["SI05"] = dict(status="FAIL", reason="measurement missing", evidence=evidence)
        c["reviews"][-1].update(status="FAIL", reviewer="unit", gap="measurement missing", evidence=evidence)
    else:
        c.update(original="FAIL", checkerReceipt=None)
        c["requiredTests"] += ["T13", "T14"]
        for key in ("T13", "T14"):
            c["tests"].append(dict(id=key, status="FAIL" if key == "T13" else "NOT_RUN",
                                   executedSha256=None, probeSha256=None, evidence=evidence if key == "T13" else [],
                                   reason=failures.get(key, "No accepted release observation.")))
    for key, reason in failures.items():
        d["diagnostics"].append(dict(phase="release", code="UNMET_REQUIREMENT", severity="error", exit=3,
                                     operationId=None, propertyId=None, goal=None, sourceSpan=None, generatedSpan=None,
                                     facts=[], message=key + " — " + reason, logRef="refusal/decision.json",
                                     suggestedAction="repeat", expectedClause=None, permittedEdits=[], protectedDependencies=[]))
    write_view(root, d)
    return d, sha
