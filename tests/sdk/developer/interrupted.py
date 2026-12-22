"""Account for the proofs that an edit or the final signal stopped, and for every preview.

An edit usually leaves no sealed state, so nothing here relies on a summary by
the host. The input map is rebuilt from the reviewed source and the generated
tree of the run, then compared with the digest in its command record.
"""

import ledger
from authorizations import once, stages
from probes import require, sha
from subjects import checksum, direct, files, identity, local, read, token

PREVIEW = "PREVIEW_UNVERIFIED"


def reply(raw, frame):
    return read(direct(raw, frame["file"]), frame["sha256"])


def watched(measured):
    """The events of the session by name, for example `reload-2`."""
    return {
        row["file"].removeprefix("watch/").removesuffix(".output"): row
        for row in measured["frames"]
        if row["file"].startswith("watch/")
    }


def generations(measured, raw):
    """Source and time bounds of each generation whose proof was stopped."""
    events = watched(measured)
    result = {}
    for name, frame in events.items():
        kind, number, *rest = name.split("-")
        if kind != "reload":
            continue
        require(not rest, "unexpected reload event")
        if {f"generation-{number}", f"unreviewed-{number}-1"} & events.keys():
            continue
        end = events.get(f"superseded-{number}")
        result[int(number)] = {
            "snapshot": reply(raw, events[f"preview-{number}"])["snapshot"],
            "after": frame["receivedUtcNs"] // 1000,
            "before": end and end["receivedUtcNs"] // 1000,
        }
    return result


def receipts(run):
    """All archived checker records in the order in which they were made."""
    rows = []
    for path in local(run, "acceptance").iterdir():
        session = read(direct(path, "session.json"))
        rows.append(
            (session["operatorUnixMicros"], f"acceptance/{path.name}/receipt.json")
        )
    return [name for _, name in sorted(rows)]


def rebuilt(key, run, review, subjects, view):
    """The state that this run would have sealed for the same source."""
    generated = files(local(run, "generated"))
    inputs = review.before | {"generated/" + k: v for k, v in generated.items()}
    del inputs["scope/generated-absent"]
    return {
        "schemaVersion": 1,
        "runId": key,
        "project": "hello",
        "profile": "general-v1",
        "revision": review.revision,
        "sourceId": subjects.source_id(view),
        "inputs": inputs,
        "after": inputs,
        "generated": generated,
        "checkerReceipts": receipts(run),
        "proof": None,
    }


def no_result(run):
    products = run / "build/link/products"
    require(
        not (run / "bin").exists()
        and (not products.exists() or not files(products))
        and not (run / "build/link/engine.json").exists(),
        "a stopped proof left a program or a verdict",
    )


def stopped(measured, app, raw, subjects, policy, seen):
    links = {}
    windows = generations(measured, raw)
    for key, item in measured["stopped"].items():
        once(seen, token(key))
        once(seen, token(item["invocation"]))
        run = local(app, "out/" + key)
        view = item["view"]
        review = policy(view)
        state = rebuilt(key, run, review, subjects, view)
        if item["stateSha256"] is None:
            require(not (run / "state.json").exists(), "an unreported state")
        else:
            sealed = read(direct(run, "state.json"), item["stateSha256"])
            require(
                {k: sealed[k] for k in state} == state,
                "sealed state differs from its source and records",
            )
        source = local(run, "source")
        require(files(source) == review.source, "different source of a stopped proof")
        scope = ledger.compare_world(
            state,
            key,
            subjects.release,
            subjects.bundle,
            review.source,
            state["generated"],
        )
        row = read(
            direct(run, "commands/" + item["invocation"] + ".json"),
            item["commandSha256"],
        )
        elapsed = row.pop("elapsedMs")
        require(
            type(elapsed) is int
            and elapsed >= 0
            and row
            == {
                "command": "dev",
                "invocation": item["invocation"],
                "runId": key,
                "source": state["sourceId"],
                "inputs": identity(state["inputs"]),
                "exit": item["exit"],
            },
            "different command or inputs of a stopped proof",
        )
        operation = {
            "background": None,
            "command": "dev",
            "exit": 0,
            "stopped": True,
            "invocation": item["invocation"],
        }
        gates = stages(run, review, scope, state, operation, seen)
        # The recorder stopped each of them while its proof tools were busy.
        require(
            [gate["step"] for gate in gates] == ["generate", "build"],
            "the build of a stopped proof was not authorized",
        )
        no_result(run)
        matching = [
            number
            for number, window in windows.items()
            if window["snapshot"] == state["sourceId"]
            and window["after"] <= gates[0]["timeMicros"]
            and (
                window["before"] is None or gates[-1]["timeMicros"] <= window["before"]
            )
        ]
        require(len(matching) == 1, "a stopped proof matches no single generation")
        window = windows.pop(matching[0])
        require(
            window["before"] is not None or item["exit"] == 6,
            "the signal left the result of an edit",
        )
        links[key] = {
            "scope": scope,
            "gates": gates,
            "generation": matching[0],
            "outcome": "CANCELLED" if window["before"] is None else "SUPERSEDED",
            "command": {
                "record": {**row, "elapsedMs": elapsed},
                "sha256": item["commandSha256"],
            },
            "stateSha256": item["stateSha256"],
        }
    # The recorder saved these again before their proofs had opened the SDK.
    require(sorted(windows) == measured["unopened"], "a stopped generation has no run")
    return links


def previews(measured, app, raw, private):
    """No file of a run or of the checker holds or names a preview program."""
    shown = {}
    for name, frame in watched(measured).items():
        doc = reply(raw, frame)
        if doc["result"] == PREVIEW:
            shown[name] = checksum(doc["data"]["preview"]["sha256"])
    if not shown:
        return shown
    names = [pin.encode() for pin in shown.values()]
    checked = 0
    for root in (local(app, "out"), private):
        for path in sorted(root.rglob("*")):
            if path.is_dir():
                continue
            data = direct(root, path.relative_to(root).as_posix()).read_bytes()
            require(
                sha(path) not in shown.values()
                and not any(name in data for name in names),
                "a preview entered the records of a proof",
            )
            checked += 1
    require(checked, "no proof records to compare with the previews")
    return shown
