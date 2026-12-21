"""Offline inspection of current LAT evidence. Imports no operator or product code."""

import re
from pathlib import Path

from developer import PINS as DEV_FILES
from developer import catalogue_text, finding_lines
from files import (
    checked_json,
    digest,
    direct,
    encode,
    identity,
    parse,
    pin,
    read,
    regular,
    relative,
    require,
    sub,
)
from views import same

ROOT = Path(__file__).absolute().parents[2]
# SHA-256 of compact sorted JSON with LF over the independently reviewed
# transfer authority mapping. The approval and baseline are separate values.
HISTORY = "7775b4c1f090dc625f0851ff858cb573d433a5704b0883020770aa00d78cfbb7"
ANCESTOR = "ab1c8ea8592c099c95281011c6e5560fe3d2ca39"
RULE = "21e8e02827ae24c2cceb629e982bbc6915b77b4ea568df4b34a890c349403fc9"
SUITES = ("endpoint", "domain", "prove", "build", "background")
CODES = ("LAT01", "LAT02", "LAT03", "LAT04", "LAT04")
VIEWS = ("baseline", "edited", "broken", "repair")
ROSTER = {"request.json", "plan.json"} | {
    f"{key}/{name}.json" for key in SUITES for name in ("authenticated", "replay")
}
FILES = ROSTER | {"eligibility.json", "review.json", "observations.json", "requirement.md"}
METADATA = {f"{prefix}/{name}.json" for prefix in ("metadata", "after")
            for name in ("commit", "run", "job", "jobs", "artifacts")}
SDK = ("descriptor.json", "qualification.json", "timings.json", "differences.json", "REVIEW.md")
HEAD = "## Iteration latency"
FORMAT = "proven.iteration.report.v1"


def trusted(name):
    """Use only the separately selected trusted reader tree, never the submitted release."""
    path = direct(ROOT / relative(name))
    regular(path)
    return path.read_bytes()


def tools():
    fixed = {"tests/sdk/probes.py", "tests/decision/audit.py", "toolchain/developer/collect.py",
             "toolchain/actions.py"}
    fixed.update("toolchain/iteration/" + k + ".py" for k in ("assignment", "collect", "hosted", "controls", "qualification"))
    fixed.update("toolchain/install-checks/" + k + ".py" for k in ("common", "ledger", "proofs"))
    for directory in ("tests/sdk/iteration", "tests/sdk/developer"):
        fixed.update(p.relative_to(ROOT).as_posix() for p in (ROOT / directory).glob("*.py"))
    found = {name: digest(trusted(name)) for name in fixed}
    oracle = {"probes.py": found["tests/sdk/probes.py"]}
    for folder, entries in (("developer", "capture cases jobs subjects"),
                            ("iteration", "fixtures limits observe scenarios run domain")):
        for stem in entries.split():
            oracle[stem + ".py"] = found[f"tests/sdk/{folder}/{stem}.py"]
    return {
        "observerSha256": identity(found),
        "oracleSha256": digest(encode(oracle)[:-1]),
        "guestSha256": digest(trusted("tests/sdk/iteration/guest.sh")),
        "workflowSha256": digest(trusted(".github/workflows/iteration.yml")),
    }


def approved(revision):
    """An applicant-provided hash cannot select a new candidate or authorize a trial."""
    permission = parse(trusted("toolchain/developer/transfer.json"))
    require(permission["format"] == "proven.study.admission.v1" and permission["decision"] == "ADMIT"
            and permission.keys() == {"format", "decision", "previous", "authority", "candidate", "baseline", "developer", "iterationReview"}
            and permission["previous"] == ANCESTOR and identity(permission["authority"]) == HISTORY
            and all(digest(trusted(k)) == v for k, v in permission["authority"].items()),
            "unknown release source or missing iteration approval")
    subject = permission["candidate"]
    label = subject["release"]
    require(re.fullmatch("r[1-9][0-9]+", label) and re.fullmatch("[0-9a-f]{40}", revision)
            and revision == subject["revision"] == permission["baseline"]["revision"]
            and subject["sdkSha256"] != permission["authority"]["docs/evidence/sdk-r9/descriptor.json"],
            "unknown release source or different approved baseline")
    folder = "sdk-" + label
    sdk = {k: digest(trusted(f"docs/evidence/{folder}/{k}")) for k in SDK}
    require(sdk["descriptor.json"] == subject["sdkSha256"], "unrelated reviewed SDK")
    result = {"folder": folder, "sdk": sdk}
    for kind, names, selection in (("developer", DEV_FILES, "developer"), ("iteration", FILES, "iterationReview")):
        decision = permission[selection]
        pins = {}
        for name in names:
            if name == "eligibility.json":
                pins[name] = identity(decision)
            elif name == "requirement.md":
                pins[name] = digest(trusted(f"docs/POC-{kind.upper()}-SCOPE.md"))
            else:
                leaf = "warm_latency.log" if name == "warm_latency.txt" else name
                pins[name] = digest(trusted(f"docs/evidence/{kind}-{label}/{leaf}"))
        require(decision["revision"] == revision and decision["sdkSha256"] == sdk["descriptor.json"]
                and decision["observationsSha256"] == pins["observations.json"]
                and decision["reviewSha256"] == pins["review.json"] and decision["releaseCredit"] is False,
                "different independent " + kind + " finding")
        result[kind] = pins
    require(result["iteration"]["requirement.md"] == RULE
            and result["developer"]["requirement.md"] == DEV_FILES["requirement.md"],
            "changed reviewed owner requirements")
    return result


def blocked(root, files):
    """Keep archived results readable without letting them claim the new qualification."""
    require(not sub(files, "iteration/"), "pre-amendment iteration attachments")
    denied = {"format": FORMAT, "status": "BLOCKED", "criteria": dict.fromkeys(CODES, "BLOCKED"),
              "releaseCredit": False}
    if "catalogue.json" in files:
        catalog = checked_json(root, files, "catalogue.json")
        require("iterationReview" not in catalog, "pre-amendment iteration approval")
        same(catalog.get("iteration", denied), denied, "pre-amendment LAT claim")
    if "catalogue.md" in files:
        text = read(root / "catalogue.md", files["catalogue.md"]).decode()
        require(not any(f"### {code} " in text for code in CODES), "pre-amendment LAT claim")
    return denied


def number(value):
    return type(value) is int and value > 0


def exact(value, fields):
    require(type(value) is dict and value.keys() == set(fields.split()), "unexpected iteration fields")


def plans(doc):
    exact(doc["projects"], "endpoint domain")
    proof = "proofs/Lib.antt"
    for kind, item in doc["projects"].items():
        simple = kind == "endpoint"
        exact(item, "project publication snapshots")
        require(re.fullmatch("[a-z][a-z0-9_-]{0,62}", item["project"])
                and re.fullmatch("[a-z][a-z0-9_]{0,62}", item["publication"]), "wrong application")
        states = item["snapshots"]
        exact(states, "baseline edited broken repair")
        sources = []
        for view in VIEWS:
            value = states[view]
            exact(value, "rules files authoritySha256")
            policy = "iteration-" + ("repair" if view == "broken" else view)
            if simple:
                policy = "hello" if view == "edited" else "hello-edited"
            files = value["files"]
            require(value["rules"] == "reviews/" + policy + ".json" and value["authoritySha256"] is None
                    and proof in files and files.keys() == states["baseline"]["files"].keys()
                    and all(relative(k) and re.fullmatch("[a-zA-Z0-9._/-]+", k)
                            and not {".git", "out"}.intersection(k.split("/")) and pin(v)
                            for k, v in files.items()), "unbound plan files, rules or authority")
            sources.append(files)
        cold, change, reject, repair = sources
        require({k for k in repair if reject[k] != repair[k]} == {proof}, "different broken edit")
        for prior in (cold, repair):
            delta = {k for k in change if change[k] != prior[k]} - {proof}
            require(delta, "unchanged input")
            if not simple:
                require(any(k.startswith("bodies/") and k.endswith(".rt") for k in delta)
                        and any(k.startswith("specs/") and k.endswith(".antt") for k in delta),
                        "missing business change or proof dependency")
        require((item["project"] == item["publication"] == "hello" and cold == repair) if simple
                else (item["project"] == item["publication"] == "admission" and cold != repair),
                "wrong warmup or repair inputs")


def packet(data, pins, sdk, revision, folder, observers):
    decision, review, observed, request, plan = (data[k + ".json"] for k in
                                                ("eligibility", "review", "observations", "request", "plan"))
    exact(review, "format decision reviewer author participantsExcluded independent observationsSha256 findings")
    exact(review["findings"], "LAT01 LAT02 LAT03 LAT04 installation timing edits execution")
    exact(observed, "format decision releaseCredit revision sdkSha256 source control run author requirementsSha256 "
          "requestSha256 oracleSha256 files suites")
    same(decision, {
        "format": "proven.iteration.eligibility.v1", "reviewer": review["reviewer"], "revision": revision,
        "reviewSha256": pins["review.json"], "observationsSha256": pins["observations.json"],
        "sdkSha256": identity(sdk), "iterationLatency": "VERIFIED", "releaseCredit": False,
    }, "wrong iteration decision")
    require(review["format"] == "proven.iteration.review.v1" and review["decision"] == "VERIFIED"
            and review["participantsExcluded"] is review["independent"] is True
            and re.fullmatch("[a-z0-9][a-z0-9._-]{2,63}", review["reviewer"])
            and review["reviewer"] not in (review["author"], "coordinator", "root")
            and review["author"] == observed["author"] == "codex-coordinator"
            and review["observationsSha256"] == pins["observations.json"]
            and all(type(v) is str and v.strip() for v in review["findings"].values()),
            "missing independent iteration review")
    require(observed["format"] == "proven.iteration.observations.v1"
            and observed["decision"] == "NEEDS_INDEPENDENT_REVIEW" and observed["releaseCredit"] is False
            and observed["requirementsSha256"] == pins["requirement.md"] == RULE
            and observed["sdkSha256"] == identity(sdk) and observed["source"] == observed["revision"] == revision
            and re.fullmatch("[0-9a-f]{40}", observed["control"]) and observed["control"] != revision
            and number(observed["run"]) and observed["suites"].keys() == set(SUITES)
            and observed["oracleSha256"] == observers["oracleSha256"]
            and observed["requestSha256"] == pins["request.json"]
            and observed["files"] == {k: pins[k] for k in ROSTER}, "wrong guest or replay roster")
    source = sdk["identity"]
    require(sdk["signed"] is True and sdk["format"] == "proven.operator.sdk.v1"
            and sdk["release"]["format"] == "proven.operator.release.v1"
            and sdk["release"]["authority"]["policy"]["sourceRevision"] == source["revision"] == revision
            and source["ref"] == "refs/tags/" + sdk["release"]["tag"]
            and re.fullmatch(r"sdk-v\d+\.\d+\.\d+-" + folder[4:], sdk["release"]["tag"])
            and re.fullmatch("ubuntu24/[^@]+@sha256:[0-9a-f]{64}", source["image"])
            and number(source["attempt"]) and source["attempt"] == 1 and number(source["run"])
            and source["runId"] == f"gh-{source['run']}-1"
            and pin(source["sourcesSha256"]) and pin(sdk["release"]["manifestSha256"])
            and all(pin(sdk[k + "Sha256"]) for k in ("archive", "cli", "compiler", "sdkLock", "receipt")),
            "unsigned or unrelated installed iteration release")
    same(request, {
        "format": "proven.iteration.request.v1", "sdk": sdk, "sdkSha256": identity(sdk),
        "source": revision, "workflowSha256": observers["workflowSha256"], "requirementsSha256": RULE,
        "oracleSha256": observers["oracleSha256"], "author": review["author"], "suites": list(SUITES),
    }, "changed assignment or toolchain")
    same(plan, {
        "format": "proven.iteration.v1", "session": f"gh-{observed['run']}-1", "revision": revision,
        "cliSha256": sdk["cliSha256"], "sdkLockSha256": sdk["sdkLockSha256"],
        "oracleSha256": observers["oracleSha256"], "projects": plan["projects"],
    }, "different reviewed plan or guest session")
    plans(plan)
    return decision, observed, plan


def acquisition(name, auth, record, observed, pins, observers):
    exact(auth, "format scope suite lane requestSha256 sdkRevision sdkSha256 control source tree parents "
          "sourcesSha256 workflowSha256 observerSha256 workerSha256 guestSha256 installedVerificationSha256 "
          "run job attempt runConclusion jobConclusion failures releaseCredit artifact archiveSha256 manifestSha256 "
          "metadataSha256 files bytesWithManifest closedBackgroundJobs closedCheckerRecords replaySha256 planSha256")
    artifact = auth["artifact"]
    exact(artifact, "name digest size_in_bytes id")
    parents = auth["parents"]
    require(auth["format"] == "proven.iteration.transport.v1" and auth["scope"] == "signed-suite-transport"
            and auth["suite"] == auth["lane"] == name
            and all(auth[k] == observed[k] for k in ("requestSha256", "sdkSha256", "control", "source", "run"))
            and auth["sdkRevision"] == observed["revision"] and re.fullmatch("[0-9a-f]{40}", auth["tree"])
            and type(parents) is list and 1 <= len(parents) == len(set(parents)) <= 2
            and parents[-1] == observed["source"] and observed["control"] not in parents
            and all(re.fullmatch("[0-9a-f]{40}", k) for k in parents)
            and all(auth[k] == observers[k] for k in ("observerSha256", "workflowSha256", "guestSha256"))
            and auth["metadataSha256"].keys() == METADATA and all(map(pin, auth["metadataSha256"].values()))
            and all(pin(auth[k]) for k in ("archiveSha256", "manifestSha256", "workerSha256",
                                            "installedVerificationSha256", "sourcesSha256"))
            and all(number(auth[k]) for k in ("attempt", "run", "job", "files", "bytesWithManifest", "closedCheckerRecords"))
            and auth["attempt"] == 1 and auth["runConclusion"] == auth["jobConclusion"] == "success"
            and auth["failures"] == [] and auth["releaseCredit"] is False
            and auth["closedCheckerRecords"] == record["checkerRecords"]["count"]
            and type(auth["closedBackgroundJobs"]) is int
            and auth["closedBackgroundJobs"] == (4 if name == "background" else 0)
            and number(artifact["id"]) and number(artifact["size_in_bytes"])
            and artifact["name"] == f"iteration-{name}-1" and re.fullmatch("sha256:[0-9a-f]{64}", artifact["digest"])
            and auth["planSha256"] == pins["plan.json"] and auth["replaySha256"] == pins[name + "/replay.json"],
            "unrelated or incomplete iteration acquisition")
    same(observed["suites"][name], {
        "acquisitionSha256": pins[name + "/authenticated.json"],
        **{k: auth[k] for k in ("job", "artifact", "archiveSha256", "manifestSha256", "replaySha256", "planSha256")},
    }, "wrong acquisition summary")


def check_series(name, code, windows):
    dev = name in ("endpoint", "domain")
    cap = 3_000_000_000 if name == "endpoint" else 10_000_000_000
    wait = 0
    published, pids = [], set()
    require(type(windows) is list and len(windows) == 4, "incomplete cold or warm series")
    for pos, event in enumerate(windows):
        exact(event, "suite criterion view warm startNs stopNs elapsedNs upperNs ceilingExclusiveNs missed result "
              "runId snapshot inputsSha256 dependenciesSha256 stateSha256 actionsSha256 verdictSha256 "
              "publicationSha256 proofSha256 elfSha256 servicePid wireSha256")
        a, b = event["startNs"], event["stopNs"]
        elapsed, upper = event["elapsedNs"], event["upperNs"]
        require(event["suite"] == name and event["criterion"] == code and event["view"] == VIEWS[pos]
                and event["warm"] is bool(pos) and event["missed"] is False
                and all(map(number, (a, b, elapsed, upper))) and a + elapsed == b
                and upper >= elapsed and b - upper >= wait
                and re.fullmatch("p-[0-9a-f]{32}", event["runId"])
                and all(pin(event[k]) for k in ("snapshot", "inputsSha256", "dependenciesSha256",
                                                "stateSha256", "actionsSha256")),
                "invalid guest clock, order, run or action evidence")
        wait = b
        if pos:
            require(type(event["ceilingExclusiveNs"]) is int and event["ceilingExclusiveNs"] == cap
                    and max(elapsed, upper) < cap, "missed exclusive " + code + " deadline")
        else:
            require(upper == elapsed and event["ceilingExclusiveNs"] is None, "missing cold observation")
        if pos == 2:
            negative = {"endpoint": "RELOAD_FAILED", "domain": "RELOAD_FAILED", "background": "FAILED"}
            require(event["result"] == negative.get(name, "REJECTED")
                    and all(event[k] is None for k in ("proofSha256", "wireSha256", "publicationSha256",
                                                       "elfSha256", "servicePid", "verdictSha256")),
                    "failed edit did not reject cleanly")
            continue
        pid = event["servicePid"]
        expected = ("RELOADED" if pos else "STARTING") if dev else "PROVED"
        require(event["result"] == expected
                and pin(event["elfSha256"]) == event["verdictSha256"] == event["publicationSha256"]
                and pin(event["wireSha256"]) and pin(event["proofSha256"])
                and ((number(pid) and pid > 1 and pid not in pids) if dev else pid is None),
                "incomplete strict verdict, publication or response")
        if published:
            require(all(event[k] != published[-1][k] for k in ("snapshot", "inputsSha256", "elfSha256", "wireSha256")),
                    "stale successful edit")
        pids.add(pid)
        published.append(event)


def checked_suites(data, pins, sdk, observed, plan, observers):
    suites = {}
    seen, witness, responses = set(), {}, {}

    def unique(key, value):
        require((key, value) not in seen, "repeated " + key)
        seen.add((key, value))

    for name, code in zip(SUITES, CODES, strict=True):
        auth, replay = (data[f"{name}/{kind}.json"] for kind in ("authenticated", "replay"))
        result = replay["suites"][name]
        same(replay, {
            "format": "proven.iteration.audit.v1", "requirementsSha256": RULE,
            "session": plan["session"], "planSha256": pins["plan.json"], "revision": observed["revision"],
            "sdkLockSha256": sdk["sdkLockSha256"], "cliSha256": sdk["cliSha256"],
            "compilerSha256": sdk["compilerSha256"], "manifestSha256": sdk["release"]["manifestSha256"],
            "status": "OBSERVED", "suites": {name: result},
        }, "unrelated iteration replay")
        exact(result, "criterion project publication status sessionSha256 eventsSha256 measuredSha256 "
              "checkerRecords setupNs windows")
        exact(result["checkerRecords"], "count recordsSha256")
        app = "endpoint" if name == "endpoint" else "domain"
        # Three publications and one rejection. Each asynchronous job
        # adds its own measured display requests as well as worker gates.
        count = result["checkerRecords"]["count"]
        complete = number(count) and (3 * 5 + 3 + 4 <= count <= 3 * 5 + 3 + 4 * 10_000
                                      if name == "background" else count == 3 * 3 + 2)
        require(result["criterion"] == code and result["status"] == "OBSERVED"
                and number(result["setupNs"]) and complete
                and all(result[k] == plan["projects"][app][k] for k in ("project", "publication")),
                "different project, status or setup")
        acquisition(name, auth, result, observed, pins, observers)
        for key in ("parents", "tree", "sourcesSha256", "installedVerificationSha256"):
            require(auth[key] == data["endpoint/authenticated.json"][key], "mixed source trees")
        for key in ("job", "workerSha256", "archiveSha256", "manifestSha256"):
            unique(key, auth[key])
        for key in ("metadata/job.json", "after/job.json"):
            unique(key, auth["metadataSha256"][key])
        for key in ("id", "digest"):
            unique(key, auth["artifact"][key])
        for key in ("sessionSha256", "eventsSha256", "measuredSha256"):
            unique(key, pin(result[key]))
        unique("checker ledger", pin(result["checkerRecords"]["recordsSha256"]))
        check_series(name, code, result["windows"])
        for event in result["windows"]:
            for key in ("runId", "actionsSha256", "stateSha256"):
                unique(key, event[key])
            if event["proofSha256"]:
                unique("proofSha256", event["proofSha256"])
                image, wire = event["elfSha256"], event["wireSha256"]
                require(image not in responses or responses[image] == wire, "conflicting responses for one program")
                responses[image] = wire
            view = event["view"]
            if app == "endpoint" and view == "repair":
                view = "baseline"
            state = tuple(event[k] for k in ("snapshot", "inputsSha256", "dependenciesSha256", "wireSha256"))
            if (app, view) in witness:
                require(witness[app, view] == state, "edited source, dependencies or oracle drifted")
            else:
                for k in ("snapshot", "inputsSha256", "dependenciesSha256"):
                    unique(k, event[k])
                if event["wireSha256"]:
                    unique("wireSha256", event["wireSha256"])
                witness[app, view] = state
        suites[name] = {**result, "acquisition": observed["suites"][name]}
    return {"format": FORMAT, "status": "VERIFIED", "releaseCredit": False, "revision": observed["revision"],
            "run": observed["run"], "requirementsSha256": RULE, "criteria": dict.fromkeys(CODES, "VERIFIED"),
            "suites": suites}


def section(decision, measured, gate):
    yield HEAD
    yield ""
    yield (f"Reviewer <code>{catalogue_text(decision['reviewer'])}</code> verified the "
           f"[five suites](./iteration/observations.json) for revision <code>{decision['revision']}</code> "
           f"in hosted run <code>{measured['run']}</code>.")
    yield (f"The [independent review](./iteration/review.json) has SHA-256 <code>{decision['reviewSha256']}</code>. "
           f"{gate} links the [decision](./iteration/eligibility.json) and "
           "[owner requirements](./iteration/requirement.md). This finding alone cannot authorize release.")
    yield ""
    yield "Times are in nanoseconds. Setup and the cold baseline precede the three separately limited warm edits."
    for name in SUITES:
        item = measured["suites"][name]
        yield ""
        yield f"### {item['criterion']} · {name} · VERIFIED"
        yield ""
        yield (f"[Job {item['acquisition']['job']}](./iteration/{name}/authenticated.json) · "
               f"[Replay](./iteration/{name}/replay.json) · Setup {item['setupNs']} ns")
        yield ""
        yield "| Case | Start | Stop | Elapsed | Upper bound | Exclusive limit | Result | Run |"
        yield "| --- | ---: | ---: | ---: | ---: | ---: | --- | --- |"
        for event in item["windows"]:
            cells = [str(event[k]) for k in ("view", "startNs", "stopNs", "elapsedNs", "upperNs")]
            cells.extend((str(event["ceilingExclusiveNs"] or "Cold"), event["result"],
                          "<code>" + event["runId"] + "</code>"))
            yield "| " + " | ".join(cells) + " |"
    yield ""


def catalogue(root, files, records, decision, measured, scope):
    names = ("catalogue.md", "catalogue.json")
    links = records["G6"]["evidence"]
    require(all(k in files and links.get(k) == files[k] for k in names), "missing direct iteration catalogues")
    machine = checked_json(root, files, "catalogue.json", canonical=True)
    require(machine["format"] == "proven.release.catalogue.v1" and machine["scope"] == scope,
            "wrong iteration catalogue scope")
    same(machine["iterationReview"], decision, "wrong iteration review in catalogue")
    same(machine["iteration"], measured, "different iteration windows in catalogue")
    gate = "G6" if scope == "native" else "G9"
    original = {**records["G6"], "evidence": {k: v for k, v in links.items() if k not in names}}
    same(machine["findings"]["G6"], original, "different G6 catalogue finding")
    if gate == "G9":
        same(machine["findings"]["G9"], records["G9"], "different G9 catalogue finding")
    raw = read(root / "catalogue.md", files["catalogue.md"])
    require(raw.endswith(b"\n") and b"\r" not in raw, "different iteration Markdown line endings")
    lines = raw.decode().split("\n")
    boundary = "## Developer workflow" if scope == "public" else "## Criterion findings"
    require(lines.count(HEAD) == lines.count(boundary) == 1
            and len([line for line in lines if line.startswith("### LAT")]) == len(SUITES),
            "missing or repeated iteration section")
    same(lines[lines.index(HEAD):lines.index(boundary)], list(section(decision, measured, gate)),
         "different iteration Markdown timing table")
    title = "### " + gate
    require(lines.count(title) == 1 and lines.index(title) > lines.index(boundary),
            "missing direct iteration Markdown finding")
    i = lines.index(title)
    stop = next((p for p in range(i + 1, len(lines)) if lines[p].startswith("#")), len(lines))
    selected = lines[i:stop]
    while selected and not selected[-1]:
        selected.pop()
    same(selected, list(finding_lines(machine["findings"][gate])), "different iteration Markdown evidence")


def inspect(root, files, records, scope, revision, authorization):
    folder, pins = authorization["folder"], authorization["iteration"]
    require(pins.keys() == FILES, "missing iteration support pins")
    same(sub(files, "iteration/"), pins, "wrong or missing iteration records")
    descriptor = folder + "/descriptor.json"
    required = {descriptor: authorization["sdk"]["descriptor.json"],
                **{"iteration/" + k: v for k, v in pins.items()}}
    holder = "G6" if scope == "native" else "G9"
    row = records[holder]
    require(required.items() <= files.items() and required.items() <= row["evidence"].items()
            and row["id"] == holder and row["status"] == "VERIFIED"
            and set(CODES) <= set(re.findall(r"\bLAT[0-9]{2}\b", row["reason"]))
            and row["revision"] == revision and row["gaps"] == [],
            "different direct iteration evidence")
    sdk = checked_json(root, files, descriptor, canonical=True)
    read(root / "iteration/requirement.md", RULE)
    data = {k: checked_json(root / "iteration", pins, k, canonical=True) for k in FILES if k.endswith(".json")}
    observers = tools()
    decision, observed, plan = packet(data, pins, sdk, revision, folder, observers)
    measured = checked_suites(data, pins, sdk, observed, plan, observers)
    catalogue(root, files, records, decision, measured, scope)
    return {**measured, "decision": decision, "supportSha256": required, "directGate": holder,
            "catalogueSha256": {k: files[k] for k in ("catalogue.json", "catalogue.md")}}
