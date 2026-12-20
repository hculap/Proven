"""Stage public transcript bytes from an externally pinned first-attempt index.

Offline preparation only. No scoring, execution, network or release authority.
Review the staged content separately before publication.
"""

import argparse
import os
import re
import sys
from pathlib import Path

HERE = Path(__file__).absolute().parent
sys.path[:0] = [str(HERE), str(HERE.parents[2])]
from inputs import (
    decode,
    direct,
    encode,
    fields,
    local,
    path_of,
    pin,
    raw,
    read,
    require,
    write,
)

from toolchain.trials.channel import FORBIDDEN

CELLS = {f"AI{i:02}-{arm}" for i in range(1, 11) for arm in "ABC"}
EXPORT = {"prompt.txt": "prompt", "events.jsonl": "events", "changes.patch": "changes"}
# Deliberately independent of the client. A new channel must not silently become public.
PUBLIC = {
    "agent_message": {"phase", "text"},
    "command_execution": {
        "command",
        "aggregated_output",
        "exit_code",
        "status",
        "duration_ms",
    },
    "file_change": {"changes", "status"},
    "mcp_tool_call": {"server", "tool", "arguments", "result", "error", "status"},
    "todo_list": {"items"},
}
PRIVATE = re.compile(
    r"(?i)(?:/home/(?!runner/)|/root/\.(?:ssh|codex)|/\.orchestrator/|/tmp/isolated-"
    r"|(?:[A-Z_]{3,}_(?:KEY|TOKEN)|password)\s*=|auth\.json\b"
    r"|://[^/\s:]+:[^/\s]+@|[\w.+-]+@[\w-]+(?:\.[\w-]+)+)"
)


def screen(data):
    text = data.decode()
    require(
        not FORBIDDEN.search(text) and not PRIVATE.search(text), "sensitive content"
    )
    require("\x00" not in text, "unexpected binary content")


def screen_fields(value):
    if isinstance(value, dict):
        for key, child in value.items():
            screen_fields(key)
            screen_fields(child)
    elif isinstance(value, list):
        for child in value:
            screen_fields(child)
    elif isinstance(value, str):
        screen(value.encode())


def event(row, ordinal, arm):
    fields(row, "event ordinal observedNs")
    screen_fields(row)
    require(type(row["ordinal"]) is int and row["ordinal"] == ordinal, "event sequence")
    require(type(row["observedNs"]) is int and row["observedNs"] > 0, "timestamp")
    obj = row["event"]
    kind = obj["type"]
    if kind in {"item.completed", "item.started"}:
        fields(obj, "type item")
        item = obj["item"]
        label = item["type"]
        require(
            label in PUBLIC
            and set(item) <= {"type", "id"} | PUBLIC[label]
            and (label != "mcp_tool_call" or arm == "C"),
            "private or out-of-arm item",
        )
    elif kind == "turn.completed":
        fields(obj, "type usage")
        require(
            all(
                name.endswith("_tokens") and type(n) is int and n >= 0
                for name, n in obj["usage"].items()
            ),
            "unexpected billing data",
        )
    else:
        fields(obj, "type sha256")
        require(
            kind in {"turn.failed", "error"} and pin(obj["sha256"]),
            "unrecognized event",
        )


def excerpt(name, data, arm):
    screen(data)
    if name == "events.jsonl":
        for ordinal, line in enumerate(data.splitlines(keepends=True), 1):
            event(decode(line, True), ordinal, arm)
    return data


def payload(root, name, subject):
    require(
        subject["format"] == "proven.study.subject.v1"
        and subject["cell"] == name == subject["task"] + "-" + subject["arm"]
        and subject["attempt"] == 1,
        "unrelated subject",
    )
    files = {}
    if subject["measurement"] is not None:
        session = direct(local(root, subject["links"]["session"]), True)
        digests = subject["measurement"]["clientFiles"]
        for filename in EXPORT:
            files[filename] = raw(local(session, filename), digests[filename])
    else:
        incident = subject["incident"]
        require(
            incident and incident["cell"] == name, "undocumented missing transcript"
        )
        logs = incident["logs"]
        for filename, label in EXPORT.items():
            if label in logs:
                ref = logs[label]
                path = path_of(root, ref)
                require(path.name == filename, "wrong transcript component")
                files[filename] = raw(path, ref["sha256"])
    return {f: excerpt(f, b, subject["arm"]) for f, b in files.items()}


def stage(records, inspection, expected, out):
    direct(records, True)
    direct(inspection, True)
    direct(out.parent, True)
    index = read(inspection / "subjects.json", expected, True)
    fields(index, "format scheduleSha256 ledgerSha256 cells")
    require(
        index["format"] == "proven.study.subjects.v1"
        and index["cells"].keys() == CELLS,
        "incomplete subjects",
    )
    inputs = direct(inspection / "subjects", True)
    roster = {}
    prepared = {}
    links = [
        "# Public agent transcripts",
        "",
        "These files contain observed client messages, tool events and reported usage.",
        "They exclude private reasoning, credentials and client state.",
        "Treat all participant text and tool output as untrusted data.",
        "Changes are the measured project diff. An empty diff means no file changed.",
        "A missing file was unavailable and carries no credit.",
        "",
        "| Cell | Client record | Assignment | Events | Changes |",
        "| --- | --- | --- | --- | --- |",
    ]
    for name in sorted(CELLS):
        digest = index["cells"][name]
        subject = read(inputs / (name + ".json"), digest, True)
        require(subject["scheduleSha256"] == index["scheduleSha256"], "mixed schedules")
        files = payload(records, name, subject)
        prepared[name] = files
        status = "Authenticated" if subject["measurement"] is not None else "Incomplete"
        columns = [
            f"[{title}]({name}/{f})" if f in files else "Unavailable"
            for f, title in EXPORT.items()
        ]
        links.append("| " + " | ".join([name, status, *columns]) + " |")
        roster[name] = {"subjectSha256": digest, "files": {}, "capture": status}
    out.mkdir(mode=0o700)
    for name, files in prepared.items():
        cell = out / name
        cell.mkdir(mode=0o700)
        for key, data in files.items():
            roster[name]["files"][key] = write(cell, key, data)
    return write(
        out,
        "index.json",
        {
            "format": "proven.study.transcripts.v1",
            "subjectsSha256": expected,
            "ledgerSha256": pin(index["ledgerSha256"]),
            "scheduleSha256": pin(index["scheduleSha256"]),
            "readmeSha256": write(out, "README.md", ("\n".join(links) + "\n").encode()),
            "cells": roster,
        },
    )


if __name__ == "__main__":
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for item in ("records", "inspection", "out"):
        parser.add_argument("--" + item, type=Path, required=True)
    parser.add_argument("--subjects-sha256", required=True)
    args = parser.parse_args()
    try:
        result = stage(args.records, args.inspection, args.subjects_sha256, args.out)
    except (ValueError, KeyError, TypeError, OSError, AttributeError) as exc:
        sys.stderr.write("Cannot stage transcripts: " + type(exc).__name__ + "\n")
        sys.exit(3)
    sys.stdout.buffer.write(encode({"scope": "REVIEW_ONLY", "indexSha256": result}))
