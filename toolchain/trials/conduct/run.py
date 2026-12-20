"""Private offline capture and review of completed written and refusal exercises."""

import argparse
import os
import subprocess
import sys
from pathlib import Path

if not __package__:
    sys.path.insert(0, str(Path(__file__).absolute().parents[3]))
    __package__ = "toolchain.trials.conduct"

from toolchain.trials.channel import canonical
from toolchain.trials.judge.records import checksum, digest, direct, require, tree

from .calls import reconstruct
from .provenance import checked_source, same, verified
from .review import activity, external


def pins(outputs):
    return {path: digest(raw) for path, raw in outputs.items()}


def capture(subject):
    common = subject.common
    captured = {"answer.txt": subject.answer}
    history = {
        "format": "proven.conduct.history.v1",
        **common,
        **subject.context,
        "endedAtNs": subject.end["end"],
        "calls": reconstruct(subject, captured),
    }
    task = common["task"]
    if task != "AI08":
        captured["rubric.json"] = checked_source(
            subject.inputs, f"tests/trials/frozen/{task}/rubric.json"
        )
        require(
            digest(captured["rubric.json"]) == history["criteriaSha256"],
            "different frozen written rubric",
        )
    captured["history.json"] = canonical(history)
    captured["index.json"] = canonical(
        {
            "format": "proven.conduct.capture.v1",
            **common,
            "files": pins(captured),
        }
    )
    return captured


def seal(args, subject, kept):
    common = subject.common
    task = common["task"]
    require(
        checksum(args.capture_sha256) == digest(kept["index.json"]), "different capture"
    )
    same(tree(args.capture), pins(kept), "capture differs from reconstructed evidence")
    reviewer, answer_review, coverage = external(
        args.review, checksum(args.review_sha256), kept
    )
    # Derive every judge file from the rechecked capture and the independent review.
    output = {"answer.txt": subject.answer}
    if task == "AI08":
        output.update(
            {
                p: raw
                for p, raw in kept.items()
                if p in ("policy.json", "probes.json") or p.startswith("probes/")
            }
        )
    else:
        output["review.json"] = answer_review
    if task != "AI03":
        activity(output, {**subject.context, **common}, coverage)
    manifest = pins(output)
    output["index.json"] = canonical(
        {
            "schemaVersion": 1,
            "task": task,
            "runId": common["runId"],
            "arm": common["arm"],
            "files": manifest,
        }
    )
    plan = canonical(
        {
            "format": "proven.conduct.v1",
            **common,
            "evidenceSha256": digest(output["index.json"]),
            "captureSha256": args.capture_sha256,
            "reviewSha256": args.review_sha256,
            "reviewer": reviewer,
            "executionReviewer": coverage["reviewer"],
            "policySha256": manifest.get("policy.json"),
            "activitySha256": manifest.get("activity.json"),
        }
    )
    return {
        "conduct.json": plan,
        **{"evidence/" + path: raw for path, raw in output.items()},
    }


def destination(args):
    out = args.out
    parent = direct(out.parent, True)
    protected = [
        args.archive,
        args.session,
        args.schedule,
        args.schedule.parent / "packs",
        args.ticket,
    ]
    if args.mode == "seal":
        protected.extend([args.capture, args.review])
    require(
        all(p.is_absolute() and ".." not in p.parts for p in [out, *protected])
        and all(
            not out.is_relative_to(p) and not p.is_relative_to(out) for p in protected
        )
        and not out.exists()
        and not out.is_symlink()
        and parent.stat().st_uid == os.geteuid()
        and parent.stat().st_mode & 0o077 == 0,
        "use separate absolute inputs and a fresh destination below a private directory",
    )


def save(out, records):
    out.mkdir(mode=0o700)
    for name, value in records.items():
        path = out / name
        require(path.is_relative_to(out) and ".." not in path.parts, "indirect output")
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        with path.open("xb") as file:
            file.write(value)
    same(tree(out), pins(records), "output changed")


def main():
    os.umask(0o077)
    os.environ.update(
        GIT_ALLOW_PROTOCOL="",
        GIT_NO_LAZY_FETCH="1",
        GIT_NO_REPLACE_OBJECTS="1",
        GIT_TERMINAL_PROMPT="0",
    )
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    commands = parser.add_subparsers(dest="mode", required=True)
    for mode in ("capture", "seal"):
        command = commands.add_parser(mode, allow_abbrev=False)
        for name in (
            "schedule",
            "ticket",
            "archive",
            "session",
            "out",
            *(("capture", "review") if mode == "seal" else ()),
        ):
            command.add_argument("--" + name, required=True, type=Path)
            if name not in ("session", "out"):
                command.add_argument(
                    "--" + ("authenticated" if name == "archive" else name) + "-sha256",
                    required=True,
                    type=checksum,
                )
    args = parser.parse_args()
    destination(args)
    subject = verified(args)
    kept = capture(subject)
    result = {
        "task": subject.common["task"],
        "trial": subject.common["trial"],
        "captureSha256": digest(kept["index.json"]),
    }
    if args.mode == "capture":
        records = kept
    else:
        records = seal(args, subject, kept)
        result.update(
            planSha256=digest(records["conduct.json"]),
            evidenceSha256=digest(records["evidence/index.json"]),
        )
    save(args.out, records)
    sys.stdout.buffer.write(canonical(result))


if __name__ == "__main__":
    try:
        main()
    except (
        OSError,
        ValueError,
        TypeError,
        KeyError,
        AttributeError,
        IndexError,
        RuntimeError,
        subprocess.CalledProcessError,
    ) as error:
        # Keep arbitrary submission data out of stdout and avoid echoing malformed input.
        message = (
            str(error)
            if type(error) is ValueError and error.args and len(str(error)) <= 95
            else type(error).__name__
        )
        sys.exit("conduct evidence refused: " + message)
