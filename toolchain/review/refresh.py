"""An externally pinned framework delta for the three original operation sets.

This is deliberately not a mechanism for approving changed application rules.
Build the supplement from immutable Git objects and two external exports of
each generator. Reconstruct the prior bytes at use time and verify them with
the original digests before running the complete independent comparison.
"""

from __future__ import annotations

import argparse
import difflib
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve(strict=True).parent))
from authority import (
    HERE,
    compact,
    digest,
    disjoint,
    hashes,
    object_at,
    pinned,
    require,
    snapshot,
    stamp,
    verify_pin,
    write,
)
from freeze import committed, freeze
from mapping import EXTRA, MAIN, TYPED
from report import publish, record

ORIGINAL = "de28c482d2ff1cc4a87f7ca0156a68032f4d671f"
REFERENCE = "8bba6c2e9f7f410794b0fa3e02fdcf4ab24996cf"
PINS = {
    "inventory": "3232932f732b2789eb948478d8e5e20a6e4cfb8383c40dba9c25fa499c1176cf",
    "hello": "246df98dd05ae785f83293a0a25add5ec852fcc0d2eda31a1bc4ff83261be5af",
    "echo": "07b3c396f7dd1f919c5313053d4a47b5a2db1a7aa4e982ad0ec67ee467d6e30c",
}
# Even an operator-generated replacement cannot refresh a project, grant,
# clause, framework definition or any other file by adding a row to the delta.
FRAMEWORK = {
    "tools/proven/Cargo.lock": "9dabb5f6e0a45beb023d67a7ed8e3918ee1d2d5e25a02a1a5872291a9adf6d3f",
    "tools/proven/Cargo.toml": "00b33c7b4f27b55dcecf87b1da10cf7395ab3b3fbd3d1287e14eb00aacb5ad6a",
    TYPED: "343514376735c8ea302efb4b8fdac0def26d630666bf3b7a5c1101126a0fbba8",
    "tools/proven/src/generation/server.rs": "a405a346386928b0a0859be5a5831f974ec4b80f23d0bcd62a3bb0d3c8b270a6",
    "tools/proven/src/generation/generality/capture.rs": "6b39422457fc3970bc79a0759475839835552b4aaf196d8a45d601a70f8bf778",
}
OUTPUTS = {MAIN, "sources.json"}


def baseline(project):
    pin = PINS[project]
    base = pinned(HERE / "baselines" / (project + ".json"), pin)
    verify_pin(base, project)
    require(base["revision"] == ORIGINAL, "wrong historical baseline")
    return base


def inverse(previous, current):
    """Retain the lost lines, not a second executable copy of the old source."""
    a, b = [v.decode().splitlines(keepends=True) for v in (current, previous)]
    return [
        [first, end, "".join(b[start:stop])]
        for op, first, end, start, stop in difflib.SequenceMatcher(None, a, b, autojunk=False).get_opcodes()
        if op != "equal"
    ]


def restore(raw, rows):
    lines = raw.decode().splitlines(keepends=True)
    boundary = len(lines)
    for start, stop, original in reversed(rows):
        require(type(start) is type(stop) is int and 0 <= start <= stop <= boundary, "invalid line delta")
        lines[start:stop] = [original]
        boundary = start
    return "".join(lines).encode()


def historical_generation(current):
    # The only permitted executable edit fully qualifies the same two names.
    # Prove this by reversing exactly three literal edits and authenticating
    # every byte of the result, including the rest of the generated program.
    main = current[MAIN]
    for after, before in (
        (
            b"use runtime::{http, router};\n",
            b"use runtime::core::{Response, Frame};\nuse runtime::{http, router};\n",
        ),
        (
            b"frame: &runtime::core::Frame) -> Result<ProvenInput, runtime::core::Response>",
            b"frame: &Frame) -> Result<ProvenInput, Response>",
        ),
        (
            b"fn render(effect: ProvenReply) -> runtime::core::Response {",
            b"fn render(effect: ProvenReply) -> Response {",
        ),
    ):
        require(main.count(after) == 1, "unexpected runtime type qualification")
        main = main.replace(after, before)
    locations = object_at(current, "sources.json")
    rows = locations["assembly"]
    require(
        current["sources.json"] == compact(locations) + b"\n"
        and [row["source"]["path"] for row in rows[-2:]] == list(EXTRA),
        "unexpected source map extension",
    )
    return current | {MAIN: main, "sources.json": compact(locations | {"assembly": rows[:-2]}) + b"\n"}


def target(base, pin, extension):
    project = base["project"]
    require(
        pin == PINS[project]
        and base == baseline(project)
        and extension.keys()
        == {"schemaVersion", "sourceRevision", "referenceRevision", "controller", "projects"}
        and type(extension["schemaVersion"]) is int
        and extension["schemaVersion"] == 1
        and extension["sourceRevision"] == ORIGINAL
        and extension["referenceRevision"] == REFERENCE
        and extension["projects"].keys() == PINS.keys()
        and extension["controller"].keys() == FRAMEWORK.keys(),
        "unexpected supplement scope",
    )
    for app, entry in extension["projects"].items():
        require(
            entry.keys() == {"baselineSha256", "generated"}
            and entry["baselineSha256"] == PINS[app]
            and entry["generated"].keys() == OUTPUTS,
            "wrong supplement application or output set",
        )
    for name, row in extension["controller"].items():
        require(
            row.keys() == {"before", "after", "restore"}
            and row["before"] == base["controller"][name]
            and row["after"] == FRAMEWORK[name],
            "unexpected framework update",
        )
    active = base | {
        "revision": REFERENCE,
        "controller": base["controller"] | FRAMEWORK,
        "generated": base["generated"] | extension["projects"][project]["generated"],
    }
    verify_pin(active, project)
    return active


def recover(base, extension, current):
    historical = dict(current["controller"])
    for name, row in extension["controller"].items():
        require(digest(historical[name]) == FRAMEWORK[name], "different measured framework")
        historical[name] = restore(historical[name], row["restore"])
    prior = current | {"generated": historical_generation(current["generated"]), "controller": historical}
    for section in ("application", "generated", "controller"):
        require(
            hashes(prior[section]) == base[section], f"restored {section} differs from external baseline"
        )
    return prior


def audit(base, pin, extension, current, revision, run_id):
    """Preserve the ordinary rejection of protected changes and both full mappings."""
    active = target(base, pin, extension)
    for section in ("application", "generated", "controller"):
        require(hashes(current[section]) == active[section], f"unexpected supplemental {section}")
    prior = recover(base, extension, current)
    history = record(pin, base, prior, current, revision, run_id)
    update = record(stamp(active), active, current, current, revision, run_id)
    diff = history["comparison"]
    changed = {("controller", path) for path in FRAMEWORK} | {("generated", path) for path in OUTPUTS}
    require(
        history["decision"] == "REJECTED"
        and update["decision"] == "UNCHANGED"
        and all(row["kind"] == "CHANGED" and row["to"] == row["from"] for row in diff["files"])
        and {(row["section"], row["from"]) for row in diff["files"]} == changed
        and {(row["section"], row["path"]) for row in diff["protected"]} == changed
        and not any(
            diff[k]
            for k in (
                "changes",
                "sourceDefinitions",
                "generatedDefinitions",
                "affected",
                "unresolved",
                "witness",
            )
        )
        and diff["source"]["old"] == diff["source"]["new"]
        and diff["permissions"]["old"] == diff["permissions"]["new"]
        and history["intent"] == update["intent"],
        "supplement changed an application contract, authority or reference",
    )
    old, new = diff["binding"]["old"], diff["binding"]["new"]
    require(
        old == new | {"sourceMap": new["sourceMap"][:-2]} and new == update["comparison"]["binding"]["new"],
        "supplement changed a binding",
    )
    return history, update


def evidence(base, pin, path, sha, current, revision, run_id, out):
    """Write the full two comparisons with a separate parent link for the publication."""
    extension = pinned(path, sha)
    old, new = audit(base, pin, extension, current, revision, run_id)
    chain = {
        "scope": "EXACT_FRAMEWORK_DELTA",
        "sourceRevision": ORIGINAL,
        "referenceRevision": REFERENCE,
        "baselineSha256": pin,
        "supplementSha256": sha,
        "activeBaselineSha256": stamp(new["baseline"]),
        "protectedDelta": publish(out / "original", old),
        "protectedSubjectSha256": old["subjectSha256"],
        "activeReference": publish(out / "reference", new),
        "referenceSubjectSha256": new["subjectSha256"],
        "intentSha256": old["subject"]["intentSha256"],
        "additionalMaps": new["comparison"]["binding"]["old"]["sourceMap"][-2:],
        "authority": "No approval or change to project rights. The protected framework delta requires external operator review.",
    }
    require(extension == pinned(path, sha), "changed supplement")
    return chain


def select(base, pin, path, sha):
    require((path is None) == (sha is None), "supplement requires a separate operator digest")
    if path is None:
        return base, pin
    active = target(base, pin, pinned(path, sha))
    return active, stamp(active)


def prepare(repo, previous, current):
    disjoint(previous, current)
    projects, controller = {}, None
    references = {}
    for project, pin in PINS.items():
        base = baseline(project)
        require(
            freeze(repo, ORIGINAL, project, previous / (project + "-A"), previous / (project + "-B"))
            == base,
            "historical generation or source changed",
        )
        refreshed = freeze(repo, REFERENCE, project, current / (project + "-A"), current / (project + "-B"))
        _, old = committed(repo, ORIGINAL, project)
        app, next_ = committed(repo, REFERENCE, project)
        delta = {
            name: {
                "before": digest(old[name]),
                "after": digest(next_[name]),
                "restore": inverse(old[name], next_[name]),
            }
            for name in sorted(FRAMEWORK)
        }
        require(controller is None or controller == delta, "inconsistent shared generator")
        controller = delta
        projects[project] = {
            "baselineSha256": pin,
            "generated": {path: refreshed["generated"][path] for path in sorted(OUTPUTS)},
        }
        references[project] = {
            "application": app,
            "controller": next_,
            "generated": snapshot(current / (project + "-A")),
        }
    packet = {
        "schemaVersion": 1,
        "sourceRevision": ORIGINAL,
        "referenceRevision": REFERENCE,
        "controller": controller,
        "projects": projects,
    }
    for project, subject in references.items():
        audit(baseline(project), PINS[project], packet, subject, REFERENCE, "cross-check-" + project)
    return packet


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for name in ("repo", "previous", "current", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    packet = prepare(args.repo.absolute(), args.previous.absolute(), args.current.absolute())
    raw = (json.dumps(packet, indent=2, sort_keys=True) + "\n").encode()
    write(args.output.absolute(), raw)
    print("UNREVIEWED", REFERENCE, digest(raw))


if __name__ == "__main__":
    main()
