"""Produce a candidate SI review pin from a separate trusted Git revision.

Never consult HEAD, index, working-tree contents, revision aliases or
candidate scripts. The operator supplies a full Git ID and two measured
generation trees produced from that same revision. An independent reviewer
must inspect the result and freeze its digest outside the candidate.
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve(strict=True).parent))
from authority import (
    INTENT_REVISION,
    INTENT_SHA,
    SHARED_TREES,
    digest,
    direct,
    disjoint,
    hashes,
    key,
    permissions,
    require,
    reviewed_inputs,
    slug,
    snapshot,
    sub,
    verify_pin,
    write,
)


def git(repo, *args, data=b""):
    return subprocess.run(
        ["/usr/bin/git", "--no-replace-objects", "--git-dir=" + str(direct(repo / ".git", True)), *args],
        cwd=repo,
        input=data,
        capture_output=True,
        check=True,
        timeout=120,
        env={
            "PATH": "/usr/bin:/bin",
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": "/dev/null",
            "GIT_NO_LAZY_FETCH": "1",
            "GIT_OPTIONAL_LOCKS": "0",
            "GIT_TERMINAL_PROMPT": "0",
        },
    ).stdout


def committed(repo, revision, project):
    require(re.fullmatch(r"[a-f0-9]{40}", revision), "expected an immutable Git revision")
    require(git(repo, "cat-file", "-t", revision) == b"commit\n", "a commit object is required")
    fixed = reviewed_inputs(project)
    prefix = "examples/" + slug(project) + "/"
    ids = {}
    listing = git(repo, "ls-tree", "-r", "-z", "--full-tree", revision)
    for row in listing.rstrip(b"\0").split(b"\0"):
        meta, name = row.decode().split("\t", 1)
        if name in fixed or name.startswith((prefix, *SHARED_TREES)):
            perms, kind, oid = meta.split(" ")
            require(
                perms in {"100644", "100755"} and kind == "blob" and name not in ids, "invalid baseline tree"
            )
            ids[key(name)] = oid
    require(fixed <= ids.keys(), f"missing controller inputs {sorted(fixed - ids.keys())}")
    batch = "".join(oid + "\n" for oid in ids.values()).encode()
    records = git(repo, "cat-file", "--batch", data=batch)
    pos = 0
    files = {}
    for name, oid in ids.items():
        end = records.index(b"\n", pos)
        observed, kind, size = records[pos:end].decode().split(" ")
        require(observed == oid and kind == "blob", f"unrelated Git input {name}")
        pos = end + 1 + int(size)
        require(records[pos : pos + 1] == b"\n", "truncated Git object")
        files[name] = records[end + 1 : pos]
        pos += 1
    require(pos == len(records), "unexpected extra Git objects")
    intent = git(repo, "cat-file", "blob", INTENT_REVISION + ":docs/reviews/intent-v1.md")
    require(
        files["docs/reviews/intent-v1.md"] == intent and digest(intent) == INTENT_SHA, "owner intent drift"
    )
    return sub(files, prefix[:-1]), {k: v for k, v in files.items() if not k.startswith(prefix)}


def freeze(repo, revision, project, first, second):
    disjoint(first, second)
    trusted, controller = committed(repo, revision, project)
    generated = hashes(snapshot(first))
    require(
        generated == hashes(snapshot(second))
        and {
            "bindings.json",
            "ir.json",
            "instance.json",
            "sources.json",
            "openapi.json",
            "app/specs/Lib.antt",
            "app/src/main.rt",
        }
        <= generated.keys(),
        "baseline generation changed or is incomplete",
    )
    result = {
        "format": 1,
        "revision": revision,
        "project": project,
        "application": hashes(trusted),
        "generated": generated,
        "controller": hashes(controller),
        "permissions": permissions(controller, project),
        "intentRevision": INTENT_REVISION,
    }
    verify_pin(result, project)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for name in ("repo", "first", "second", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--revision", required=True)
    parser.add_argument("--project", required=True, choices=["inventory", "hello", "echo"])
    args = parser.parse_args()
    result = freeze(
        args.repo.absolute(), args.revision, args.project, args.first.absolute(), args.second.absolute()
    )
    encoded = (json.dumps(result, sort_keys=True, indent=2, ensure_ascii=False) + "\n").encode()
    write(args.output.absolute(), encoded)
    print(
        json.dumps(
            {
                "project": args.project,
                "revision": args.revision,
                "sha256": digest(encoded),
                "approval": "UNREVIEWED",
            }
        )
    )


if __name__ == "__main__":
    main()
