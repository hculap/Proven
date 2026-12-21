"""Cross-check content-addressed evidence after the external acquisition and restore."""

from files import checked_json, identity, parse, pin, read, require, sub
from scope import ROLES, compare_positive, populated, reviewed
from views import VIEWS, inventory_profile, keyed, read_view, same


# toolchain/cycle/acceptance.lock.json pinned by the reviewed operator.
BINDING = "1170982cdc6e0d8db52655896fd5e1d144de6f658aa8c07fe70d566b0569eb67"
CHECKER = "c03208a2e5f3e77d53b816fb546c696f21be060dbebe512fa7d1609ead449a5d"
TRACE = {"invocation.json", "identities.json", "process.json", "session.json", "stdin", "stdout", "stderr"}


def checker(folder, files, receipt_path, stage):
    receipt = checked_json(folder, files, receipt_path)
    challenge = receipt["challenge"]
    nonce, request = challenge["nonce"], challenge["request"]
    require(all(type(n) is int and 0 < n < 2**64 for n in (nonce, request))
            and nonce != request and receipt["stage"] == stage and receipt["checker"] == BINDING,
            "wrong checker, stage or challenge")
    prefix = f"acceptance/{request}/" if stage == "strict" else "release/checker/"
    require(receipt_path == prefix + "receipt.json", "wrong checker receipt")
    local = sub(files, prefix)
    require(local.keys() == TRACE | {"final.json", "receipt.json"}, "unexpected checker evidence")

    def get(name):
        return checked_json(folder, files, prefix + name + ".json")

    final, process, session, invocation = (get(k) for k in ("final", "process", "session", "invocation"))
    same(final["files"], {k: local[k] for k in TRACE}, "different consumed checker transcript")
    require(final["status"] == "consumed" and final["failure"] is None
            and final["challenge"] == challenge == session["challenge"]
            and session["stage"] == stage and session["checker"]["binding"] == BINDING
            and session["checker"]["elf"] == CHECKER and receipt["record"] == local["final.json"]
            and receipt["invocation"] == local["invocation.json"]
            and all(invocation[k]["stage"] == stage for k in ("authority", "proposal")),
            "unrelated or unconsumed checker decision")
    num = {"strict": 4, "nativeRelease": 5, "publicRelease": 6}[stage]
    require(process["exit"] == 0 and process["signal"] is None and process["failure"] is None
            and process["sent"] == (folder / prefix / "stdin").stat().st_size > 0
            and read(folder / prefix / "stderr", local["stderr"]) == b""
            and read(folder / prefix / "stdout", local["stdout"]) == f"1 {num} {nonce} {request} 0\n".encode(),
            "checker response does not match request")
    return receipt, invocation


def strict(root, files, report):
    r, c, data = report["run"], report["checks"], report["inputs"]
    require(r["status"] == "PASS" and r["scope"] in ("PR", "STANDALONE")
            and r["transport"] == "native" and not report["diagnostics"], "not a clean strict source")
    receipt, inv = checker(root, files, c["checkerReceipt"], "strict")
    entry = checked_json(root, files, f'strict/{receipt["challenge"]["request"]}.json')
    same(entry, {"receipt": c["checkerReceipt"], "links": inv["trusted"]["links"],
                 "observations": inv["observed"]["report"]}, "strict projection changed")
    live = entry["observations"]["live"]
    scope = live["scope"]
    pub = checked_json(root, files, "bin/publication.json")
    elf = pin(report["build"]["executedSha256"])
    require(scope["run"] == r["runId"] and scope["revision"] == r["commit"]
            and scope["profile"] == r["profile"] and scope["inputs"] == data["sha256"] == pub["inputSha256"]
            and pub["status"] == "PROVED" and pub["elapsedMs"] == r["timings"]["fullProofMs"]
            and pub["identity"] == elf == files[pub["executable"]]
            and pub["executable"] == "bin/" + pub["name"]
            and entry["observations"]["tested"] == elf
            and all(live["seal"][k] == elf for k in ("elf", "verdictBytes", "publishedBytes")),
            "mixed source, publication, strict run or ELF")
    for suffix in ("", ".verdict"):
        require(files[f'{pub["directory"]}/link/products/{pub["name"]}{suffix}'] == elf,
                "verdict or publication changed")
    return receipt, inv


def original_files(files, role):
    embedded = sub(files, "release/runs/" + role + "/")
    if role == "base":
        require(embedded.keys() == VIEWS, "wrong base fragments")
        embedded.update({k: v for k, v in files.items() if not k.startswith("release/") and k not in VIEWS})
    return embedded


def originals(root, files, auth, docket):
    inputs = docket["inputs"]
    require(set(inputs) == set(auth["inventories"]) == set(ROLES), "unrelated role roster")
    for key in ("runId", "filesSha256", "reportSha256", "recordSha256", "workspace", "acquisitionSha256"):
        require(len({x[key] for x in inputs.values()}) == len(ROLES), "reused " + key)
    reports, live, descriptors, audits = {}, {}, {}, set()
    for role, subject in inputs.items():
        local = original_files(files, role)
        nested = root / "release/runs" / role
        owner = root if role == "base" else nested
        require(identity(local) == subject["filesSha256"] == auth["inventories"][role]
                and local["report.json"] == subject["reportSha256"], "wrong original ledger")
        r = reports[role] = read_view(nested, local)
        receipt, inv = strict(owner, local, r)
        bound = live[role] = inv["observed"]["report"]["live"]
        extension = role in ("extension", "replay")
        inventory_profile(r, extension)
        require(subject["runId"] == r["run"]["runId"] and receipt["record"] == subject["recordSha256"]
                and bound["scope"]["project"] == "inventory"
                and r["run"]["profile"] == ("extension" if extension else "base")
                and r["run"]["scope"] == ("STANDALONE" if extension else "PR"), "wrong source role")
        name = f"acquisition/{role}.json"
        rel = "release/support/" + name
        acquire = checked_json(root, files, rel, canonical=True)
        d = descriptors[role] = acquire["descriptor"]
        require(acquire["format"] == "proven.release.acquisition.v1"
                and subject["acquisition"] == name and files[rel] == subject["acquisitionSha256"]
                and acquire["role"] == role == d["role"] and d["commit"] == r["run"]["commit"]
                and acquire["filesSha256"] == subject["filesSha256"]
                and acquire["operatorSha256"] == auth["operatorSha256"] and acquire["checkerSha256"] == BINDING
                and all(d[k] == subject[k] for k in ("runId", "recordSha256", "reportSha256"))
                and subject["workspace"] == f'gh-{d["run"]}-1-job-{d["job"]}', "mixed acquisition")
        audits.add(pin(acquire["auditSha256"]))
    require(all(row["commit"] == docket["controller"] for row in descriptors.values()),
            "different release source revision")
    require(len(audits) == 1 and descriptors["extension"]["trial"] != descriptors["replay"]["trial"]
            and all(descriptors["extension"][k] == descriptors["replay"][k]
                    for k in ("submissionSha256", "snapshot")), "different audit or replay")
    return reports, live


def reproductions(root, files, docket, reports, live):
    line = checked_json(root, files, "release/lineage.json")
    same(line["measurements"], live, "mixed subjects in lineage")
    require(all(line[k] == docket[k] for k in ("controller", "reviewer", "scope", "differences"))
            and set(line["comparisons"]) == {"reproduction", "replay"}, "lineage metadata")
    changed = set()
    for source, repeat in (("base", "reproduction"), ("extension", "replay")):
        a, b = reports[source], reports[repeat]
        comparison = line["comparisons"][repeat]
        delta = live[source]["seal"]["elf"] != live[repeat]["seal"]["elf"]
        if delta:
            changed.add(repeat)
        generated = sub(a["inputs"]["files"], "generated/")
        require(comparison["format"] == "proven.reproduction.v1" and comparison["original"] == live[source]
                and comparison["clean"] == live[repeat] and comparison["differentExecutable"] is delta
                and a["run"]["commit"] == b["run"]["commit"] and a["inputs"] == b["inputs"]
                and a["operations"] == b["operations"] and comparison["generated"] == generated
                and generated["app/src/openapi.json"] == generated["openapi.json"], "different reproduction")
        for role in (source, repeat):
            raw = original_files(files, role)
            require(all(raw["generated/" + k] == v and ("/" in k or raw[k] == v)
                        for k, v in generated.items()), "changed generated file")
            report = reports[role]
            c = report["checks"]
            decision = comparison["decision"]
            require(decision["project"] == "inventory" and decision["operations"] == report["operations"]
                    and all(decision[k] == report["run"][k] for k in ("profile", "scope", "status"))
                    and all(decision[k] == c[k] for k in ("required", "requiredTests", "requiredMutations"))
                    and decision["type"] == report["build"]["typeStatus"]
                    and decision["safety"] == report["build"]["safetyStatus"]
                    and decision["tests"] == [[t["id"], t["status"]] for t in c["tests"]]
                    and decision["mutations"] == [[m[k] for k in ("id", "kind", "status", "goal", "propertyId", "witness")]
                                                   for m in c["mutations"]], "claim or decision drift")
            names = dict(operation="operationId", id="propertyId", formula="formulaSource",
                         digest="clauseSha256", proof="proofStatus", test="testStatus")
            same(decision["contracts"], [{**{k: p[v] for k, v in names.items()},
                                          **{k: p[k] for k in ("symbol", "clause", "required", "dependencies",
                                                               "scope", "assumptions")}}
                                         for p in report["properties"]], "different contract projection")
    require(changed == docket["differences"].keys() and all(map(populated, docket["differences"].values())),
            "missing or spurious ELF explanation")


def release_roles(root, files, live, docket, docket_sha, inv, reports):
    stage = docket["scope"] + "Release"
    for side in ("authority", "proposal"):
        same(inv[side]["action"], {"primary": "service", "caller": docket["operatorSha256"],
                                  "command": docket_sha}, "mixed release request")
    links = inv["trusted"]["links"]
    checked = inv["observed"]["report"]
    require(checked["live"] == live["base"] and links["subjects"]["profile"] == "release",
            "different primary or stage")
    children = links["subjects"]["subjects"]
    for role in ROLES[1:]:
        same(children[role], live[role], "unrelated release child")
    require(children["probe"]["seal"]["elf"] == keyed(reports["base"]["checks"]["tests"])["T08"]["probeSha256"],
            "wrong probe")
    mapping = {114: "T14-replay"}
    for kind, offset in (("T", 0), ("G", 100), ("SDK", 200), ("AG", 300), ("SI", 400)):
        for name in docket["records"]:
            if name.startswith(kind) and name[len(kind):].isdigit():
                mapping[offset + int(name[len(kind):])] = name
    roster = list(range(1, 15)) + [114] + [n for n in sorted(mapping) if n > 100 and n != 114]
    roster += inv["authority"]["baseline"]["extra"]
    traces = keyed(links["traces"], "key")
    rows = keyed(checked["checks"], "key")
    require(roster == list(rows) == list(traces), "wrong release role sequence")
    same(sub(files, "release/roles/"), {f"{k}.json": v["digest"] for k, v in traces.items()},
         "wrong release role digests")
    base_request = reports["base"]["checks"]["checkerReceipt"].split("/")[1]
    strict_data = checked_json(root, files, "strict/" + base_request + ".json")
    prior = keyed(strict_data["observations"]["checks"], "key")
    old_traces = keyed(strict_data["links"]["traces"], "key")
    original_keys = [*range(1, 13), *inv["authority"]["baseline"]["extra"]]
    require(list(prior) == list(old_traces) == original_keys, "different PR checks")
    for key, observed in rows.items():
        row = checked_json(root, files, f"release/roles/{key}.json")
        expected = children[{8: "probe", 13: "extension", 14: "reproduction", 114: "replay"}[key]] \
            if key in (8, 13, 14, 114) else live["base"]
        approval = [mapping[key], docket["records"][mapping[key]]] if key in mapping else None
        # A B15 row carries its original measured log, before the fresh release
        # trace is added. An aggregate role has no prior observation.
        measured = prior.get(key, {**observed, "log": None})
        previous = [old_traces[key], measured] if key in prior else None
        same(row["b15"], previous, "different PR trace")
        same(row["measured"], measured, "different released observation")
        require(row["format"] == "proven.release.role.v1" and row["review"] == approval
                and row["docketSha256"] == docket_sha and row["stage"] == stage and row["key"] == key
                and row["parent"] == live["base"] == observed["parent"]
                and row["measurements"] == docket["inputs"] and row["subject"] == expected == observed["subject"]
                and row["payload"] == expected["seal"]["elf"] == observed["payload"]
                and observed["log"] == traces[key]["digest"]
                and all(observed[k] is True for k in ("passed", "full", "executed")), "invalid release role")


def release(root, files, report, auth_pair, docket_sha):
    auth = parse(read(*auth_pair))
    require(auth["format"] == "proven.adjudication.acquisition.v1" and auth["status"] == "PASS"
            and auth["origin"]["conclusion"] == "success" and auth["origin"]["attempt"] == 1
            and auth["origin"]["control"] == auth["control"]
            and auth["origin"]["ref"] == "refs/heads/ci/proven-adjudication"
            and auth["origin"]["workflow"] == ".github/workflows/adjudicate.yml"
            and auth["outputSha256"] == identity(files), "unrelated or unsuccessful acquisition")
    docket = checked_json(root, files, "release/docket.json", canonical=True)
    require(files["release/docket.json"] == pin(docket_sha)
            and docket["format"] == "proven.release.docket.v1" and docket["scope"] == auth["mode"]
            and docket["checkerSha256"] == auth["checkerSha256"] == BINDING
            and docket["operatorSha256"] == auth["operatorSha256"], "wrong release docket")
    records, support = reviewed(root, files, docket)
    sources, live = originals(root, files, auth, docket)
    reproductions(root, files, docket, sources, live)
    _, inv = checker(root, files, report["checks"]["checkerReceipt"], docket["scope"] + "Release")
    release_roles(root, files, live, docket, docket_sha, inv, sources)
    compare_positive(report, docket, records, sources)
    return {"authenticationSha256": auth_pair[1], "docketSha256": docket_sha, "records": len(records),
            "subjects": {k: v["runId"] for k, v in docket["inputs"].items()}, "attachments": support}
