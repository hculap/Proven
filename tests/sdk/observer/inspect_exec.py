"""Bind a passive collection to operator launch records, independently of the SDK."""

import argparse
import hashlib
import json
import struct
import sys
from pathlib import Path

if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import decode
else:
    from . import decode


def preflight(report):
    """Only these synthetic launches are expected. Never award a product result."""
    expected = {
        "short": ["native"],
        "burst": ["native"] * 17,
        "nested": ["native", "native", "python"],
        "script": ["native", "python"],
        "replace": ["native", "python"],
    }
    found = {name: [event["kind"] for event in stream] for name, stream in report["commands"].items()}
    decode.need(found == expected, f"unexpected fixture launches {found!r}")
    decode.need([e["kind"] for e in report["operator"]] == ["python"], "operator scope mismatch")
    commands = report["commands"]
    decode.need(commands["replace"][0]["pid"] == commands["replace"][1]["pid"], "missed exec replacement")
    decode.need(len({e["pid"] for e in commands["nested"]}) == 3, "missing descendant")
    decode.need(
        set(report["needsReview"]) == {"nested/2", "script/1", "replace/1"}, "wrong interpreter findings"
    )


def collect(folder, session_path, images_path, decoded=None):
    paths = {
        "metadata": folder / "collector.json",
        "stream": folder / "events.perf",
        "session": session_path,
        "images": images_path,
    }
    decode.need(
        all(path.is_file() and not path.is_symlink() for path in paths.values()),
        "missing or linked observer data",
    )
    inputs = {k: decode.sha(path) for k, path in paths.items()}
    meta = decode.read(paths["metadata"])
    session = decode.read(session_path)
    events = decode.records(paths["stream"].read_bytes())
    if decoded:
        with decoded.open("x") as stream:
            for event in events:
                print(json.dumps(event), file=stream)
    report = decode.attribute(meta, session, events, decode.read(images_path))
    key = hashlib.sha256(json.dumps(inputs, sort_keys=True).encode()).hexdigest()
    report.update(
        inputHashes=inputs,
        sessionSha256=inputs["session"],
        observationId=key,
        runnerExit=meta["runnerExit"],
        eventCount=len(events),
    )
    return report


def decide(report, review_path):
    """An authenticated, external source review supplies roles where metadata is insufficient."""
    if not review_path:
        return 6 if report["needsReview"] else 0
    review = decode.read(review_path)
    decode.need(review["observationId"] == report["observationId"] and review["reviewer"], "unbound review")
    decisions = review["decisions"]
    index = {event["eventId"]: event for group in report["commands"].values() for event in group}
    decode.need(
        set(report["needsReview"]) <= decisions.keys() <= index.keys(), "missing or unknown review item"
    )
    rejected = []
    for event_id, result in decisions.items():
        evidence = review_path.parent
        for part in result["file"].split("/"):
            decode.need(part not in ("", ".", ".."), "out-of-scope review reference")
            evidence /= part
            decode.need(not evidence.is_symlink(), "linked review file")
        decode.need(
            evidence.is_file()
            and evidence.stat().st_size
            and decode.sha(evidence) == result["sha256"]
            and result["reason"].strip(),
            "missing or altered review evidence",
        )
        role = result["role"]
        if role == "delegated-cli":
            rejected.append(event_id)
        elif role == "native-tool":
            decode.need(index[event_id]["kind"] != "python", "misidentified interpreter")
        else:
            decode.need(role in ("host-utility", "test-oracle", "bootstrap-utility"), "unknown purpose")
    report.update(reviewSha256=decode.sha(review_path), delegation=rejected)
    return 3 if rejected else 0


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("folder", type=Path)
    parser.add_argument("session", type=Path)
    parser.add_argument("images", type=Path)
    parser.add_argument("--decoded", type=Path)
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--preflight", action="store_true")
    modes.add_argument("--review", type=Path)
    args = parser.parse_args()
    report = {}
    code = 6
    try:
        report = collect(args.folder, args.session, args.images, args.decoded)
        decode.need(report["runnerExit"] == 0, "runner exited unsuccessfully")
        if args.preflight:
            preflight(report)
            code = 0
        else:
            code = decide(report, args.review)
    except (OSError, ValueError, TypeError, KeyError, AttributeError, IndexError, struct.error) as error:
        report["error"] = str(error)
    print(json.dumps({**report, "exit": code, "preflight": args.preflight}, sort_keys=True))
    return code


if __name__ == "__main__":
    sys.exit(main())
