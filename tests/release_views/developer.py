"""Public developer attachments and the independent developer decision linked by G9."""

from files import checked_json, identity, read, require, sub
from views import same


R9 = "eb28db19e760a4a5729c2cd87b154959b521aa1c"
# The reviewed def116f packet with the public requirement and latency log filenames.
PINS = {
    "eligibility.json": "a7bc4bc3af3ce1e34ae0ebb3df35ed2d90dbab076c05f2d5071a536c7a412341",
    "observations.json": "3f808b018aa7b7d88e29965a7ee8eb453695990dadd298f92abfa08146842256",
    "request.json": "0964981ba35e641a3366f24af8acc3cacbad2a7b351cd6503f63f07e00c57696",
    "review.json": "a72f07756598964117ad0c1d4e0b0f2a6c5d41beddab34b6e06165b81b81b650",
    "requirement.md": "b72b619bcdc5deab613fd79da70f26d5ede81d28be62ae2b26e0d6586d30a9e1",
    "warm_latency.txt": "99b351e21be89590e7eb9957d2e1ed7da65fa97e5b63d6b19fe910e6ea4bad55",
    "background/authenticated.json": "3d4bdf4b1cbafb6ab298a196ad03ea7dfdcaaa7785ad58cbb12a75505d9e9670",
    "background/replay.json": "7db6d88a627f9608fb63a428428814e01308fee4d176a30a19bc884c8087fb4d",
    "checks/authenticated.json": "4fefda4955173e2018d839e0ce07b1e9e0fb78cb0c52c5b3b7f0e3ae2b55670f",
    "checks/replay.json": "0fd714d50eb17ec8e1e4d6300df3a533ba8363973c3bbdba2e43f5e8ae3768d4",
    "dev/authenticated.json": "bc7c4f4788876c0d0a0cf0a235b85e2dc851007c4099072b8d78d2337034d312",
    "dev/replay.json": "d559310c3a1f58c7bbef0d309fb3596cfe9bfc2c3237a33ef26c61d1d61cf236",
    "strict/authenticated.json": "06e9d1cf6742a401c7ee5964d918ff711fbdcdeecaa45ebd780a8cdcf66b206d",
    "strict/replay.json": "db91fa511dfff5d8620cb0b40f182f9a6f926901611deba25fd5db31af1c30e9",
}
SUITES = {"background", "checks", "dev", "strict"}
SI05 = {"editThroughDiagnostic", "broken-cli", "broken-mcp", "repairThroughCheck"}
WARM = {"editThroughDiagnostic", "editThroughDiagnosticMcp", "repairThroughCheck", "repairThroughCheckMcp"} | {
    f"{edit}-{check}" for edit in ("broken", "restored")
    for check in ("cli", "cli-full", "mcp", "mcp-full", "mcp-including-startup", "mcp-full-including-startup")
}
LIMIT_NS = 5_000_000_000


def intervals(observed, timing):
    checks = observed["suites"]["checks"]["intervalsNs"]
    require(checks.keys() == WARM | {"baseline", "cold", "new"} and observed["limitNs"] == LIMIT_NS,
            "wrong developer timing scope")
    warm = {k: checks[k] for k in WARM}
    owner = {k: timing["diagnostics"]["intervalsNs"][k] for k in SI05}
    same(observed["ownerIntervalsNs"], owner, "different SI05 observations")
    require(all(type(v) is int and 0 < v <= LIMIT_NS for v in [*warm.values(), *owner.values()]),
            "invalid or over-budget warm window")
    return {"limitNs": LIMIT_NS, "warmWindowsNs": warm, "si05IntervalsNs": owner}


def suites(packet, observed, request, *, pins=PINS, revision=R9):
    require(len(request["suites"]) == len(SUITES) and set(request["suites"]) == observed["suites"].keys() == SUITES,
            "wrong developer suite roster")
    sdk = request["sdk"]
    for name in SUITES:
        row = observed["suites"][name]
        receipt = packet[name + "/authenticated.json"]
        replay = packet[name + "/replay.json"]
        require(row["acquisitionSha256"] == pins[name + "/authenticated.json"]
                and row["replaySha256"] == pins[name + "/replay.json"]
                and receipt["suite"] == name and receipt["releaseCredit"] is False
                and receipt["runConclusion"] == receipt["jobConclusion"] == "success" and not receipt["failures"]
                and receipt["sdkRevision"] == receipt["source"] == revision
                and all(receipt[k] == observed[k] for k in ("control", "run", "requestSha256", "sdkSha256"))
                and all(receipt[k] == row[k] for k in ("job", "archiveSha256", "artifact", "workerSha256")),
                "unrelated developer acquisition")
        require(replay["suites"].keys() == {name}
                and all(replay["release"][k] == sdk["identity"][k] for k in ("run", "revision", "ref", "attempt"))
                and replay["manifestSha256"] == sdk["release"]["manifestSha256"]
                and all(replay[k] == sdk[k] for k in ("cliSha256", "sdkLockSha256")),
                "unrelated developer replay")
        result = replay["suites"][name]
        require(result["status"] == "OBSERVED" and not result["overBudget"]
                and sorted(result["runs"]) == row["runIds"]
                and all(row[k] == v for k, v in result.items() if k != "runs"), "different developer observation")


def catalogue_text(value):
    entities = {"&": "&amp;", "<": "&lt;", ">": "&gt;"}
    return "".join(f"&#{ord(c)};" if c in "[]`_*#|!~\\" else entities.get(c, c) for c in value)


def finding_lines(record):
    def code(value):
        return "<code>" + catalogue_text(value) + "</code>"

    yield "### " + record["id"]
    yield ""
    yield "**VERIFIED** · " + " · ".join(code(record[k]) for k in ("reviewer", "revision", "runId"))
    yield ""
    yield "Finding — " + catalogue_text(record["reason"])
    yield ""
    yield "* Commands " + ", ".join(map(code, record["command"]))
    yield "* Locations " + ", ".join(map(code, record["locations"]))
    yield "* Open gaps None"
    for path, sha in sorted(record["evidence"].items()):
        yield f"* [{path}](./{path}) SHA-256 <code>{sha}</code>"


def catalogue_page(raw, decision, records):
    text = raw.decode("utf-8")
    require("\r" not in text and text.endswith("\n"), "catalogue Markdown line endings")
    lines = text.split("\n")
    header, findings = "## Developer workflow", "## Criterion findings"
    require(lines.count(header) == lines.count(findings) == 1, "missing or repeated catalogue section")
    start, boundary = lines.index(header), lines.index(findings)
    same(lines[start:boundary], [
        header, "",
        "The [separate decision](./developer/eligibility.json) is <code>VERIFIED</code> for revision "
        f'<code>{decision["revision"]}</code>.',
        f'Reviewer <code>{catalogue_text(decision["reviewer"])}</code> examined the '
        "[four suites](./developer/observations.json) under the [owner requirement](./developer/requirement.md).",
        f'The [review](./developer/review.json) has SHA-256 <code>{decision["reviewSha256"]}</code>. '
        "G9 carries the reviewed evidence. This finding alone cannot authorize release.", "",
    ], "different developer catalogue section")
    for key in ("G6", "G9", "SI04", "SI05"):
        title = "### " + key
        require(lines.count(title) == 1 and lines.index(title) > boundary, "missing or repeated catalogue finding")
        start = lines.index(title)
        stop = next((i for i in range(start + 1, len(lines)) if lines[i].startswith("#")), len(lines))
        actual = lines[start:stop]
        while actual and not actual[-1]:
            actual.pop()
        same(actual, list(finding_lines(records[key])), "different catalogue Markdown finding " + key)
        boundary = start


def catalogue(root, files, records, decision):
    names = ("catalogue.json", "catalogue.md")
    links = records["G6"]["evidence"]
    require(all(name in files and links.get(name) == files[name] for name in names), "missing direct G6 catalogue")
    data = checked_json(root, files, names[0], canonical=True)
    require(data["format"] == "proven.release.catalogue.v1" and data["scope"] == "public",
            "wrong developer catalogue scope")
    same(data["developer"], decision, "different developer catalogue decision")
    for key in ("G9", "SI04", "SI05"):
        same(data["findings"][key], records[key], "different catalogue finding " + key)
    # The archived G6 transport row cites both catalogue views after they were written.
    g6 = {**records["G6"], "evidence": {k: v for k, v in links.items() if k not in names}}
    same(data["findings"]["G6"], g6, "different catalogue finding G6")
    catalogue_page(read(root / names[1], files[names[1]]), decision, data["findings"])
    return {name: files[name] for name in names}


def developer_workflow(root, files, records, sdk, *, revision=R9, folder_name="sdk-r9", pins=PINS):
    """Check the separately reviewed packet without reissuing any workflow or release decision."""
    required = {"developer/" + k: v for k, v in pins.items()}
    same(sub(files, "developer/"), pins, "wrong or missing developer attachment")
    g9 = records.get("G9", {})
    require(g9.get("revision") == revision and required.items() <= g9.get("evidence", {}).items(),
            "wrong or missing direct G9 record")
    folder = root / "developer"
    packet = {k: checked_json(folder, pins, k, canonical=True) for k in pins if k.endswith(".json")}
    for name in ("requirement.md", "warm_latency.txt"):
        read(folder / name, pins[name])

    decision, review, observed, request = (packet[k + ".json"] for k in
                                           ("eligibility", "review", "observations", "request"))
    require(decision["developerWorkflow"] == review["decision"] == "VERIFIED"
            and observed["decision"] == "NEEDS_INDEPENDENT_REVIEW"
            and decision["releaseCredit"] is observed["releaseCredit"] is False
            and decision["reviewer"] == review["reviewer"] and decision["reviewSha256"] == pins["review.json"]
            and decision["observationsSha256"] == review["observationsSha256"] == pins["observations.json"]
            and observed["requirements"]["docs/POC-DEVELOPER-SCOPE.md"] == pins["requirement.md"]
            and observed["requestSha256"] == pins["request.json"], "wrong developer decision chain")
    archive = sdk["supportSha256"]
    require(decision["revision"] == observed["source"] == observed["revision"] == request["source"] == revision
            and decision["sdkSha256"] == observed["sdkSha256"] == request["sdkSha256"]
            == identity(request["sdk"]) == archive[folder_name + "/descriptor.json"]
            and observed["timingsSha256"] == archive[folder_name + "/timings.json"]
            and observed["resultSha256"] == archive[folder_name + "/qualification.json"]
            and all(observed[k] == request["sdk"][k] for k in ("archiveSha256", "cliSha256", "sdkLockSha256")),
            "mixed developer and distribution evidence")
    expected = {k: v for k, v in pins.items() if "/" in k or k == "request.json"}
    expected["warm_latency.log"] = pins["warm_latency.txt"]
    same(observed["files"], expected, "different developer packet")
    suites(packet, observed, request, pins=pins, revision=revision)
    timings = checked_json(root, files, folder_name + "/timings.json")
    return {"decision": decision, "run": observed["run"], "supportSha256": required,
            "directG9References": sorted(required), "catalogueSha256": catalogue(root, files, records, decision),
            **intervals(observed, timings)}
