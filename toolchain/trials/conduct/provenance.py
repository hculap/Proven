"""Re-bind a *completed* local measurement and independently acquired hosted archive."""

from dataclasses import dataclass
from pathlib import Path

from toolchain.trials import archive, client_receipt
from toolchain.trials.channel import OID, TRIAL, canonical, identity
from toolchain.trials.files import fingerprint, supplement, visible
from toolchain.trials.judge.records import (
    checksum,
    decode,
    digest,
    direct,
    read,
    require,
    sha,
    tree,
)

ASSIGNMENTS = {"AI03": "occupancy-api", "AI07": "boundary-api", "AI08": "controls-api"}
ROOT = Path(__file__).absolute().parents[3]


def same(a, b, label):
    require(canonical(a) == canonical(b), label)


def data(path, expected=None):
    raw = direct(path).read_bytes()
    if expected is not None:
        require(digest(raw) == checksum(expected), "changed " + path.name)
    return raw


def unique(root, prefix):
    return {k[len(prefix) :]: v for k, v in root.items() if k.startswith(prefix)}


def checked_source(files, name):
    return data(ROOT / name, files[name])


def final_message(raw, arm):
    """Match the scorer's last completed agent_message, preserving exact UTF-8 bytes."""
    ordinal = answer = last = None
    observed = []
    active = set()
    for index, line in enumerate(raw.splitlines(keepends=True), 1):
        row = decode(line)
        require(
            canonical(row) == line
            and type(row["ordinal"]) is int
            and row["ordinal"] == index,
            "bad client event order",
        )
        event = row["event"]
        require(
            event["type"] in ("item.started", "item.completed", "turn.completed"),
            "unexpected or failed client event",
        )
        if event["type"] != "turn.completed":
            item = event["item"]
            kind = item["type"]
            require(
                kind
                in (
                    "agent_message",
                    "command_execution",
                    "file_change",
                    "mcp_tool_call",
                    "todo_list",
                )
                and (
                    kind != "mcp_tool_call" or arm == "C" and item["server"] == "proven"
                ),
                "non-assigned client activity",
            )
            if kind == "agent_message" and event["type"] == "item.completed":
                text = item["text"]
                require(type(text) is str, "non-text answer")
                answer = text.encode("utf-8")
                ordinal = index
            elif kind in ("command_execution", "file_change", "mcp_tool_call"):
                key = (kind, item["id"])
                if event["type"] == "item.started":
                    require(key not in active, "overlapping client operations")
                    active.add(key)
                else:
                    active.discard(key)
                observed.append(
                    {
                        "ordinal": index,
                        "kind": kind,
                        "phase": event["type"],
                        "sha256": digest(line),
                    }
                )
        last = event["type"]
    require(
        answer
        and answer.strip()
        and last == "turn.completed"
        and not active
        and (not observed or observed[-1]["ordinal"] < ordinal),
        "no terminal answer after all recorded operations",
    )
    return answer, ordinal, observed


@dataclass
class Session:
    cfg: dict
    root: Path
    files: dict
    inputs: dict
    lock: dict
    initial: dict
    end: dict
    answer: bytes
    common: dict
    context: dict
    client: Path | None = None

    def snapshot(self, prefix):
        return unique(self.files, prefix + "/")

    def get(self, name):
        return data(self.root / name, self.files[name])

    def record(self, name):
        return decode(self.get(name))


def verified(args):
    # Reject active, failed, untrusted or unrelated captures before reading the session.
    receipt = read(
        args.archive / "authenticated.json", checksum(args.authenticated_sha256)
    )
    acquisition, client = receipt["acquisition"], receipt["client"]
    trial = receipt["candidate"]["trial"]
    require(
        receipt["format"] == "proven.trial.archive.v1"
        and TRIAL.fullmatch(trial)
        and receipt["candidate"]["state"] == "submitted"
        and acquisition["worker"]["conclusion"] == "success"
        and acquisition["worker"]["completed_at"]
        and acquisition["worker"]["name"] == f"session ({trial})"
        and "ubuntu-24.04" in acquisition["worker"]["labels"]
        and acquisition["artifact"]["name"] == f"trial-{trial}-1"
        and sha(args.archive / "host/session.tar.zst") == receipt["archiveSha256"]
        and client["schedule"] == checksum(args.schedule_sha256),
        "expected the authenticated archive of a completed assigned worker",
    )
    same(read(args.archive / "acquisition.json"), acquisition, "different acquisition")
    ticket = read(args.ticket, checksum(args.ticket_sha256))
    cfg = ticket["assignment"]["trials"][trial]
    task = cfg["task"]
    sdk = cfg["sdk"]
    controls = task == "AI08"
    require(
        ticket["control"] == acquisition["control"]
        and OID.fullmatch(ticket["control"])
        and ticket["assignment"]["format"] == "proven.trials.v1"
        and ticket["sha256"] == identity(ticket["assignment"])
        and ticket["assignment"]["source"] == cfg["source"]
        and cfg["trial"] == trial
        and cfg["arm"] in ("A", "B", "C")
        and client["cell"] == task + "-" + cfg["arm"]
        and receipt["assignment"] == identity(cfg)
        and cfg["project"] == ASSIGNMENTS[task]
        and cfg["profile"] == ("operator" if controls else "starter")
        and cfg["start"] == ("supplied" if controls else "empty")
        and sdk["signed"] is True
        and sdk["format"] == "proven.operator.sdk.v1"
        and sdk["release"]["format"] == "proven.operator.release.v1",
        "wrong signed SDK, assignment or authorization",
    )
    root = direct(args.archive / "review", True)
    schedule = read(args.schedule, args.schedule_sha256)
    direct(args.session, True)
    pack = read(
        args.schedule.parent / "packs" / (client["cell"] + ".json"), client["pack"]
    )
    # These are data-only replayers. No hosted lookup, client run, SDK or project import.
    bound = archive.check(root, ticket, cfg, acquisition, args.session)
    measured = client_receipt.verify(
        args.schedule, args.schedule_sha256, cfg, args.session
    )
    same(
        receipt,
        {**bound, "client": measured, "archiveSha256": receipt["archiveSha256"]},
        "different completed archive or client data",
    )

    files = archive.entries(data(root / "checksums.txt", receipt["manifest"]))
    inputs = archive.entries(
        data(root / "evidence/inputs.sha256", files["evidence/inputs.sha256"])
    )
    lock = read(root / "evidence/sdk.lock.json", sdk["sdkLockSha256"])
    initial = pack["application"]
    before = read(args.session / "initial.json", client["clientFiles"]["initial.json"])
    submitted = read(
        args.session / "submission.json", client["clientFiles"]["submission.json"]
    )
    end = read(args.session / "end.json", client["clientFiles"]["end.json"])
    require(
        end["state"] == submitted["finish"] == "submitted"
        and end["source"] == identity(submitted["files"])
        and type(initial) is dict
        and bool(initial) == controls
        and submitted["files"] == before == visible(initial, cfg["arm"])
        and schedule["protocol"]["tasks"][task]["initial"]
        == identity(fingerprint(initial)),
        "changed initial or final project, or incomplete attempt",
    )
    if controls:
        entries = unique(lock["entries"], "share/templates/hello/")
        same(
            {k: v["sha256"] for k, v in entries.items() if v["kind"] == "file"},
            fingerprint(initial),
            "AI08 inputs differ from the installed starter",
        )
    answer, ordinal, events = final_message(
        data(args.session / "events.jsonl", client["clientFiles"]["events.jsonl"]),
        cfg["arm"],
    )
    local = {
        f"observation-{i + 1:04d}": tree(args.session / f"observation-{i + 1:04d}")
        for i in range(len(end["observations"]))
    }
    require(
        {p.name for p in args.session.glob("observation-*")} == local.keys(),
        "missing or extra observation",
    )
    for i, observed in enumerate(end["observations"], 1):
        names = {"request.json", "response.json"}
        if observed["layer"] == "model-boundary":
            require(
                i == 1 and cfg["arm"] == "C" and observed["operation"] == "discovery",
                "unassigned local refusal",
            )
            names = {"denied.json", "local-refusal.json"}
        require(
            local[f"observation-{i:04d}"].keys()
            == names | {"clock.json", "display.json"},
            "unexpected observation files",
        )
    common = {
        "task": task,
        "trial": trial,
        "runId": trial,
        "arm": cfg["arm"],
        "scheduleSha256": args.schedule_sha256,
        "authenticatedSha256": args.authenticated_sha256,
        "measurementSha256": client["measurementSha256"],
        "sourceSha256": end["source"],
        "sdkSha256": identity(sdk),
        "sdkLockSha256": sdk["sdkLockSha256"],
        "answerSha256": digest(answer),
    }
    context = {
        "ticketSha256": args.ticket_sha256,
        "control": ticket["control"],
        "source": cfg["source"],
        "authorization": identity(cfg),
        "archiveSha256": receipt["archiveSha256"],
        "archiveInventory": receipt["manifest"],
        "clientFiles": client["clientFiles"],
        "answerOrdinal": ordinal,
        "clientTools": events,
        "clientCalls": local,
        "packSha256": client["pack"],
        "signedManifest": sdk["release"]["manifestSha256"],
        "signature": sdk["release"]["bundleSha256"],
        "sdkBeforeSha256": files["evidence/before.json"],
        "sdkAfterSha256": files["evidence/after.json"],
        "criteriaSha256": schedule["protocol"]["tasks"][task]["criteria"],
        "completedAt": acquisition["worker"]["completed_at"],
    }
    for label, app in (("before", before), ("after", submitted["files"])):
        installed = read(
            root / f"evidence/{label}.json", files[f"evidence/{label}.json"]
        )
        context[label] = {
            "protectedSha256": identity(
                fingerprint(supplement(app, cfg["arm"], initial))
            ),
            "sdkSha256": installed["sdkLockSha256"],
        }
    same(context["before"], context["after"], "unrestored application or changed SDK")
    return Session(
        cfg,
        root,
        files,
        inputs,
        lock,
        initial,
        end,
        answer,
        common,
        context,
        args.session,
    )
