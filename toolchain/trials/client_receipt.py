"""Recheck a client log against a separately frozen schedule and private materials."""

from pathlib import Path

from toolchain import artifacts
from toolchain.trials import measure
from toolchain.trials.channel import canonical, decode, digest, identity, require
from toolchain.trials.files import fingerprint, visible

CAPTURE = ("config.json", "start.json", "end.json", "submission.json", "receipt.json")


def confirm(scheduled, pack, session):
    kept = {}

    def raw(name):
        target = session / name
        require(
            target.resolve(strict=True) == target.absolute()
            and target.is_file()
            and target.stat().st_nlink == 1,
            "indirect session source",
        )
        data = target.read_bytes()
        kept[name] = digest(data)
        return data

    def read(name):
        content = raw(name)
        data = decode(content)
        require(canonical(data) == content, "noncanonical session input")
        return data

    cfg, start, end, submission, receipt = [read(key) for key in CAPTURE]
    measured = identity(kept)
    require(
        scheduled == cfg
        and cfg["trial"] == end["trial"]
        and identity(pack) == cfg["client"]["pack"]
        and raw("prompt.txt") == pack["prompt"].encode(),
        "prompt or assigned cell changed",
    )
    initial = visible(pack["application"], cfg["arm"])
    control = read("controller.json")
    process = read("process.json")
    probe = read("probe.json")
    client = cfg["client"]
    require(
        probe
        == {
            "clientSha256": client["binary"],
            "cwd": "/work",
            "hostSha256": client["host"],
            "isolation": "pass",
            "network": "denied",
            "profileSha256": client["permissions"],
        }
        and control["permissionProbe"] == probe
        and control["trial"] == cfg["trial"]
        and control["controller"] == cfg["source"]
        and control["harness"] == client
        and control["command"]
        == [*measure.CLIENT_ARGS, "--model", client["model"], "-"]
        and control["login"] == "ChatGPT"
        and control["humanInterventions"] == 0
        and control["workspace"] == fingerprint(initial)
        and control["sdk"] == identity(cfg["sdk"])
        and control["operatorOpenedNs"] <= start["start"]
        and control["queueAndInstallNs"] >= 0
        and read("initial.json") == initial
        and raw("changes.patch")
        == measure.source_diff(initial, submission["files"]).encode(),
        "changed workspace, command, permission or tool assignment",
    )
    require(
        receipt["recorded"] == identity(submission)
        and submission["record"] == identity(end)
        and submission["finish"] == end["state"] == process["state"]
        and end["source"] == identity(submission["files"])
        and start["deadline"] - start["start"] == cfg["budget"]["activeSeconds"] * 10**9
        and receipt["attempted"] == len(end["observations"]),
        "receipt or budget differs",
    )
    messages = calls = 0
    usage = []
    errors = False
    events = raw("events.jsonl").splitlines(keepends=True)
    observed = start["start"]
    for i, buf in enumerate(events, 1):
        row = decode(buf)
        event = row["event"]
        require(
            row["ordinal"] == i
            and canonical(row) == buf
            and observed <= row["observedNs"] <= end["end"],
            "inconsistent order or client event time",
        )
        observed = row["observedNs"]
        if event["type"] == "turn.completed":
            usage.append(event["usage"])
        if event["type"] == "turn.failed":
            errors = True
        if event["type"] == "item.completed":
            item = event["item"]["type"]
            require(item in measure.PERMITTED, "unexpected tool output")
            messages += int(item == "agent_message")
            calls += int(item not in ("agent_message", "todo_list"))
    require(
        process["events"] == len(events)
        and process["messages"] == messages
        and process["toolCalls"] == calls
        and process["usage"] == usage
        and process["turnFailed"] == errors,
        "missing event or inconsistent token accounting",
    )
    if end["state"] == "submitted":
        require(
            not errors and process["returncode"] == 0 and usage and messages,
            "unsubmitted cell",
        )
    return {
        "measurementSha256": measured,
        "clientFiles": kept,
        "toolCalls": calls,
        "usage": usage,
        "controllerOpenedNs": control["operatorOpenedNs"],
        "queueAndInstallNs": control["queueAndInstallNs"],
        "interventions": control["humanInterventions"],
    }


def verify(schedule, pin, cfg, directory):
    require(schedule and artifacts.digest(schedule) == pin, "unrecognized campaign")
    meta = decode(schedule.read_bytes())
    matches = [k for k, v in meta["cells"].items() if v == cfg]
    require(
        len(matches) == 1
        and meta["source"] == cfg["source"]
        and meta["createdAtNs"]
        < decode((directory / "start.json").read_bytes())["start"]
        and meta["chart"]["protocolSha256"]
        == cfg["protocolSha256"]
        == identity(meta["protocol"])
        and meta["protocol"]["budget"] == cfg["budget"]
        and cfg["client"]["model"] == meta["protocol"]["fixed"]["model"]
        and cfg["client"]["reasoning"] == meta["protocol"]["fixed"]["reasoning"]
        and meta["protocol"]["fixed"]["sdk"] == identity(cfg["sdk"]),
        "unrelated assignment or late freeze",
    )
    cell = matches[0]
    require(
        Path(cell).name == cell
        and len(cell) <= 20
        and sum(
            row["id"] == cell
            and row["task"] == cfg["task"]
            and row["arm"] == cfg["arm"]
            for row in meta["chart"]["order"]
        )
        == 1,
        "wrong task or arm",
    )
    pack = decode((schedule.parent / "packs" / (cell + ".json")).read_bytes())
    result = confirm(cfg, pack, directory)
    return {**result, "cell": cell, "schedule": pin, "pack": identity(pack)}
