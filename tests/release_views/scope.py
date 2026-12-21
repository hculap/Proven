"""Cross-check release views against the unchanged parent and the reviewed findings."""

from copy import deepcopy

from files import checked_json, identity, pin, require, sub
from views import SI_KINDS, VIEWS, keyed, same


ROLES = ("base", "extension", "reproduction", "replay")
TRIALS = {"T13": "extension", "T14": "reproduction", "T14-replay": "replay"}
CLOCK = "foundation/resources.json"
# External R7 measurements. See docs/evidence/{foundation,sdk-r7} and README.
SUPPORT = {
    CLOCK: "5a9693f137dcc5b9d0c5b0626c59be964b93f434961ba31d48ac6d258b48dc1b",
    "sdk-r7/descriptor.json": "88bb9134a1ce13921325f4cbb77bb4691f46d6ecc55a385282ff82dd83109024",
    "sdk-r7/qualification.json": "223bd26ae76253fae16656d0398d1c1e2e132220f9007b6971b950f8c4753336",
    "sdk-r7/timings.json": "b1cc20741d80323dcea23c72d5e75392bdaac81ea027904b23cacda49e9fbb6d",
    "sdk-r7/differences.json": "e03840581a673ccb642c699499ea869ee04c382932a0fe9a24b7bfd7fb4574a8",
    "sdk-r7/REVIEW.md": "2c454b12d3efbddeed4eb24b61cb8e6457d2ec55a8f69312e3b8467930b7471f",
}


def roster(mode):
    require(mode in ("native", "public"), "unknown scope")
    series = {"F": 15, "N": 7, "V": 11, "T": 14, "B": 18}
    if mode == "public":
        series.update(SDK=6, U=4, AG=6, AIV=6, AI=10, SI=5)
    return ({"T14-replay"} | {f"M{i}" for i in range(6)}
            | {f"G{i}" for i in range(1, 10 if mode == "public" else 7)}
            | {f"{p}{i:02}" for p, n in series.items() for i in range(1, n + 1)})


def populated(text):
    return isinstance(text, str) and text.strip() and "\0" not in text


def attachments(root, files, docket, records):
    """Report side measurements independently of the already issued operator status."""
    public = docket["scope"] == "public"
    for name, sha in SUPPORT.items():
        if public or name == CLOCK:
            require(files.get(name) == sha, "wrong or missing attachment " + name)
    clocks = checked_json(root, files, CLOCK)
    for key in ("bootstrapMs", "recheckMs"):
        same(docket[key], clocks[key], "measurement differs from authenticated resource record")
    result = {"resourceSha256": SUPPORT[CLOCK], "bootstrapRun": clocks["bootstrapRun"],
              "recheckRun": clocks["recheckRun"], "sdk": None}
    if public:
        d = checked_json(root, files, "sdk-r7/descriptor.json")
        q = checked_json(root, files, "sdk-r7/qualification.json")
        t = checked_json(root, files, "sdk-r7/timings.json")
        require(d["signed"] is True and q["upgrade"] is True and q["status"] == "CANDIDATE_CROSS_CHECKED"
                and q["source"]["revision"] == d["identity"]["revision"] == t["revision"]
                and q["source"]["runId"] == d["identity"]["runId"]
                and q["differencesSha256"] == files["sdk-r7/differences.json"]
                and q["timingsSha256"] == files["sdk-r7/timings.json"]
                and all(d[k] == q[k] == t[k] for k in ("archiveSha256", "compilerSha256", "cliSha256"))
                and d["sdkLockSha256"] == t["sdkLockSha256"], "mixed candidate material")
        result["sdk"] = {"status": q["status"], "source": q["source"], "supportSha256":
                         {k: v for k, v in SUPPORT.items() if k != CLOCK},
                         "directSIReferences": {k: sorted(records[k]["evidence"].keys() & SUPPORT.keys())
                                                for k in ("SI04", "SI05")}}
    return result


def reviewed(root, files, docket):
    hashes = docket["records"]
    require(hashes.keys() == roster(docket["scope"]), "wrong criterion roster")
    same(sub(files, "release/records/"), {k + ".json": pin(v) for k, v in hashes.items()},
         "criterion digest mismatch")
    support = sub(files, "release/support/")
    used = {value["acquisition"] for value in docket["inputs"].values()}
    records = {}
    for key in hashes:
        row = checked_json(root, files, "release/records/" + key + ".json", canonical=True)
        require(set(row) == set("id status reviewer reason revision runId command locations evidence gaps".split())
                and row["id"] == key and row["status"] == "VERIFIED" and row["gaps"] == []
                and all(populated(row[name]) for name in ("reviewer", "reason", "revision", "runId"))
                and all(isinstance(row[k], list) and row[k] and all(map(populated, row[k]))
                        for k in ("command", "locations"))
                and row["evidence"] and row["evidence"].items() <= support.items(),
                "invalid or unauthenticated criterion " + key)
        if key in TRIALS:
            subject = docket["inputs"][TRIALS[key]]
            require(row["runId"] == subject["runId"], "trial review run mismatch")
        records[key] = row
        used.update(row["evidence"])
    require(used == support.keys(), "wrong support roster")
    return records, attachments(root / "release/support", support, docket, records)


def references(record):
    return ["release/records/" + record["id"] + ".json",
            *("release/support/" + k for k in sorted(record["evidence"]))]


def compare_positive(report, docket, records, sources):
    """Limit permitted parent changes to the exact release fields, values and links."""
    expected = deepcopy(sources["base"])
    info, c = expected["run"], expected["checks"]
    public = docket["scope"] == "public"
    info.update(status="FULL", scope="PUBLIC_RELEASE" if public else "NATIVE_RELEASE")
    if public:
        info["reason"] = "All original native gates and the separately assessed public SDK gates passed."
        c["expanded"] = "PASS"
    else:
        info["reason"] = "Original native G1 through G6 passed. Expanded scope requires a separate decision."
    for k in ("bootstrapMs", "recheckMs"):
        info["timings"][k] = docket[k]
    c["checkerReceipt"] = "release/checker/receipt.json"
    c["original"] = "FULL"
    linked = []
    for role in ROLES[1:]:
        data = docket["inputs"][role]
        linked.append({"kind": "EXTENSION" if role == "extension" else "REPRODUCTION",
                       "runId": data["runId"], "reportSha256": data["reportSha256"],
                       "evidence": "release/runs/" + role + "/report.json"})
    info["linkedRuns"].extend(linked)
    for key, role in TRIALS.items():
        item = records[key]
        source = sources[role]
        require(item["revision"] == source["run"]["commit"] and item["runId"] == source["run"]["runId"],
                "different trial revision or identity")
        if key == "T14-replay":
            continue
        paths = references(item)
        if key == "T14":
            paths += references(records["T14-replay"]) + ["release/lineage.json"]
        paths.append(f"release/runs/{role}/report.json")
        reason = f'{item["reason"]} Linked run {item["runId"]} executed {source["build"]["executedSha256"]}.'
        c["requiredTests"].append(key)
        c["tests"].append(dict(id=key, status="PASS", executedSha256=None, probeSha256=None,
                               evidence=paths, reason=reason))
    for group in ("gates", "additions"):
        for key in c[group].keys() & records.keys():
            item = records[key]
            c[group][key] = dict(status="PASS", evidence=references(item), reason=item["reason"])
    if public:
        for key, row in keyed(c["reviews"]).items():
            item = records[key]
            row.update(status="PASS", kind=SI_KINDS[key], gap=None, evidence=references(item),
                       **{k: item[k] for k in ("reviewer", "revision", "runId", "command")})
    same(report, expected, "release changes parent fields or differs from reviewed evidence")


def compare_refusal(report, parent, decision):
    failures = decision["failures"]
    public = decision["scope"] == "public"
    prior = parent["run"]
    retained = prior["scope"] == "NATIVE_RELEASE"
    require(decision["format"] == "proven.release.refusal.v1"
            and decision["parentRun"] == prior["runId"]
            and prior["profile"] == "base" and prior["transport"] == "native"
            and isinstance(failures, dict) and failures and failures.keys() <= roster(decision["scope"])
            and all(populated(x) for x in failures.values())
            and all(populated(decision[k]) for k in ("reviewer", "retry", "earliest")),
            "invalid refusal")
    native_issue = failures.keys() & roster("native")
    if retained:
        require(public and not native_issue and prior["status"] == "FULL"
                and parent["checks"]["original"] == "FULL", "cannot preserve unaccepted native scope")
    else:
        require(native_issue and prior["scope"] == "PR" and prior["status"] in ("PASS", "REJECTED"),
                "no validated original scope")
    expected = deepcopy(parent)
    c = expected["checks"]
    expected["run"].update(scope="PUBLIC_RELEASE" if public else "NATIVE_RELEASE", status="FAIL",
                           reason=decision["earliest"] + " Retry instructions follow in the diagnostics.")
    evidence = ["refusal/decision.json", *("refusal/evidence/" + p for p in sorted(decision["evidence"]))]
    if public:
        c["expanded"] = "FAIL"
    if not retained:
        c.update(original="FAIL", checkerReceipt=None)
        for key in ("T13", "T14"):
            c["requiredTests"].append(key)
            c["tests"].append(dict(id=key, executedSha256=None, probeSha256=None,
                                   status="FAIL" if key in failures else "NOT_RUN",
                                   reason=failures.get(key, "No accepted release observation."),
                                   evidence=evidence if key in failures else []))
    si = keyed(c["reviews"])
    for key, reason in sorted(failures.items()):
        for group in ("gates", "additions"):
            if key in c[group]:
                c[group][key] = dict(status="FAIL", reason=reason, evidence=evidence)
        if key in si:
            si[key].update(status="FAIL", gap=reason, reviewer=decision["reviewer"], evidence=evidence)
        expected["diagnostics"].append(dict(
            phase="release", code="UNMET_REQUIREMENT", severity="error", exit=3,
            operationId=None, propertyId=None, goal=None, sourceSpan=None, generatedSpan=None,
            expectedClause=None, facts=[], permittedEdits=[], protectedDependencies=[],
            logRef=evidence[0], message=f"{key} — {reason}", suggestedAction=decision["retry"]))
    same(report, expected, "wrong refusal, altered parent, invented review or omitted diagnostic")


def verify_denial(root, files, report, prior, prior_files, decision_sha):
    decision = checked_json(root, files, "refusal/decision.json", canonical=True)
    require(decision.keys() == set(("format scope reviewer parentRun parentFilesSha256 parentReportSha256 "
                                     "earliest retry failures evidence").split())
            and decision["parentFilesSha256"] == identity(prior_files)
            and decision["parentReportSha256"] == prior_files["report.json"]
            and decision["evidence"] and decision_sha == files["refusal/decision.json"],
            "mixed refusal parent or sidecar")
    expected = {"refusal/parent/" + name if name in VIEWS else name: value
                for name, value in prior_files.items()}
    expected["refusal/decision.json"] = decision_sha
    expected.update({"refusal/evidence/" + k: pin(v) for k, v in decision["evidence"].items()})
    same({k: v for k, v in files.items() if k not in VIEWS}, expected, "different refusal inventory")
    compare_refusal(report, prior, decision)
