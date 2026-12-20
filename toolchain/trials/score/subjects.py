"""Assemble content-addressed first-attempt observations. No scoring or authorization."""

from campaign import RECORDS, dispatch
from inputs import (
    confirm,
    direct,
    fields,
    identity,
    linked,
    local,
    natural,
    path_of,
    pin,
    require,
    same,
    text,
    token,
)
from oracle import observe
from proof import proof
from session import costs, measured

INCIDENTS = {
    "PRESTART_UNAVAILABLE": "UNAVAILABLE",
    "WORKER_LOST": "ERROR",
    "INFRASTRUCTURE": "ERROR",
    "CLIENT_FAILURE": "ERROR",
    "MALFORMED_EXCHANGE": "ERROR",
    "INCOMPLETE": "ERROR",
    "TIMEOUT": "TIMEOUT",
}


def links(root, entries):
    require(type(entries) is dict, "expected link map")
    for label, item in entries.items():
        token(label)
        confirm(root, item)
        if label in ("worker", "testLog", "seed"):
            require(path_of(root, item).stat().st_size, "empty critical evidence link")


def incident(root, ref, name, cfg, measurement, control):
    row = linked(root, ref)
    fields(row, "format cell trial assignmentSha256 kind state exit reason logs")
    require(
        row["format"] == "proven.study.incident.v1"
        and row["cell"] == name
        and row["trial"] == cfg["trial"]
        and row["assignmentSha256"] == identity(cfg)
        and row["kind"] in INCIDENTS
        and text(row["reason"])
        and row["logs"]
        and (row["exit"] is None or type(row["exit"]) is int)
        and (row["state"] is None or token(row["state"])),
        "unrelated or missing incident record",
    )
    links(root, row["logs"])
    earlier = row["kind"] == "PRESTART_UNAVAILABLE"
    require(earlier or control, "no issued ticket or pre-start interruption")
    info = {}
    if measurement is not None:
        require(
            not earlier
            and row["state"] == measurement["state"]
            and row["exit"] == measurement["exit"]
            and (row["kind"] == "TIMEOUT") == (row["state"] == "timeout")
            and (row["state"] != "interrupted" or row["kind"] == "CLIENT_FAILURE")
            and (row["state"] != "infrastructure" or row["kind"] == "INFRASTRUCTURE")
            and (row["state"] != "submitted" or row["kind"] in {"INFRASTRUCTURE", "INCOMPLETE"}),
            "incident contradicts authenticated client capture",
        )
    else:
        logs = row["logs"]
        if "config" in logs:
            same(linked(root, logs["config"]), cfg, "unrelated failed client")
        if "process" in logs:
            process = linked(root, logs["process"])
            require(
                process["state"] == row["state"] and process["returncode"] == row["exit"],
                "different incident process",
            )
            info.update(
                warnings=process.get("warnings"),
                stderrSha256=pin(process["stderrDigest"]),
                clientToolCalls=process.get("toolCalls"),
                usage=process.get("usage"),
            )
            if "usage" in process:
                info.update(costs(process["usage"], process["state"] == "submitted"))
        if "start" in logs:
            start = linked(root, logs["start"])
            info["start"] = natural(start["start"])
            info["deadline"] = natural(start["deadline"])
        if "end" in logs:
            end = linked(root, logs["end"])
            require(
                end["trial"] == cfg["trial"] and end["state"] == row["state"],
                "different failed session",
            )
            info.update(
                end=natural(end["end"]),
                elapsedNs=natural(end["elapsedNs"]),
                sourceSha256=pin(end["source"]),
                recordedResponses=len(end["observations"]),
            )
        require(
            not earlier or not ({"start", "end", "process", "events"} & logs.keys()),
            "measurement incorrectly marked unavailable",
        )
    return {**row, "partial": info}


def sample(root, doc, schedule_pin, packs, identifier, control, item, driver):
    fields(item, "session archive post oracle incident support")
    cfg = doc["cells"][identifier]
    task = cfg["task"]
    links(root, item["support"])
    session = formal = assessment = issue = None
    if item["archive"] is not None:
        session, final = measured(
            direct(local(root, item["session"]), True),
            identifier,
            cfg,
            packs[identifier],
            schedule_pin,
            doc["createdAtNs"],
            control,
            path_of(root, item["archive"]),
            linked(root, item["archive"], True),
        )
        if item["post"] is not None:
            formal = proof(
                root,
                item["post"],
                cfg,
                packs[identifier],
                session,
                final,
                packs[task + "-B"]["instructions"],
            )
        if item["oracle"] is not None:
            require((formal is None) == (task in RECORDS), "unbound oracle or mixed proof scope")
            assessment = observe(
                root,
                item["oracle"],
                cfg,
                session,
                formal,
                item["archive"]["sha256"],
                schedule_pin,
                driver,
            )
    else:
        require(
            item["session"] is item["post"] is item["oracle"] is None,
            "unverified archive cannot support a submission",
        )
    if item["incident"] is not None:
        issue = incident(root, item["incident"], identifier, cfg, session, control)
    else:
        require(
            session
            and session["state"] == "submitted"
            and (not assessment or assessment["status"] != "UNAVAILABLE"),
            "need original incident and logs for unavailable or interrupted assessment",
        )
    require(
        assessment or issue or "testLog" in item["support"],
        "missing evaluator or independent failure evidence",
    )
    return {
        "format": "proven.study.subject.v1",
        "cell": identifier,
        "attempt": 1,
        "scheduleSha256": schedule_pin,
        "assignmentSha256": identity(cfg),
        "task": task,
        "trial": cfg["trial"],
        "arm": cfg["arm"],
        "project": cfg["project"],
        "control": control,
        "client": cfg["client"],
        "controller": doc["source"],
        "sdkSha256": identity(cfg["sdk"]),
        "sdkLockSha256": cfg["sdk"]["sdkLockSha256"],
        "inputs": doc["protocol"]["tasks"][task],
        "budget": cfg["budget"],
        "links": item,
        "measurement": session,
        "proof": formal,
        "oracle": assessment,
        "incident": issue,
    }


def collect(root, doc, schedule_pin, packs, ledger):
    fields(ledger, "format scheduleSha256 driverSha256 tickets cells")
    require(
        ledger["format"] == "proven.study.ledger.v1"
        and ledger["scheduleSha256"] == schedule_pin
        and ledger["cells"].keys() == doc["cells"].keys(),
        "missing or unrelated cell ledger",
    )
    driver = pin(ledger["driverSha256"])
    issued = dispatch(root, doc, ledger["tickets"])
    observations = {}
    seen = set()
    jobs = {}
    for cell in doc["chart"]["order"]:
        name = cell["id"]
        try:
            item = sample(
                root,
                doc,
                schedule_pin,
                packs,
                name,
                issued.get(name),
                ledger["cells"][name],
                driver,
            )
            unique = []
            if item["measurement"]:
                worker = item["measurement"]["host"]
                control = item["control"]
                require(
                    jobs.setdefault(control, worker["run"]) == worker["run"],
                    "worker not part of assigned batch",
                )
                unique += [
                    ("job", worker["worker"]["id"]),
                    ("artifact", worker["artifact"]["id"]),
                    ("archive", worker["archiveSha256"]),
                    ("session", item["links"]["session"]),
                ]
                if "preparation" in worker:
                    unique.append(("run", worker["preparation"]["runId"]))
            if item["oracle"]:
                unique.append(("run", item["oracle"]["runId"]))
            elif item["proof"]:
                unique.append(("run", item["proof"]["runId"]))
            require(
                len(set(unique)) == len(unique) and not (set(unique) & seen),
                "reused worker, artifact, client or output run",
            )
            seen.update(unique)
            observations[name] = item
        except (ValueError, KeyError, TypeError, IndexError, OSError, AttributeError) as error:
            raise ValueError(f"{name} rejected ({error})") from error
    require(len(jobs) == len(set(jobs.values())), "reused job batch")
    return observations
