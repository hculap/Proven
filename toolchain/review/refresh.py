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
R4 = "b74b54673819aca898c15fd008427fe68ecacf2f"
R4_PATH = HERE / "baselines/supplement-r4.json"
R4_SHA = "27e659ef7ee211c9a0ab9f57485013cf2095e3a9d3f420d6f661913c0060af4b"
R5 = "a7323d854651f4a87a89dfca94da26d17fab1bab"
CARGO_014 = {
    "tools/proven/Cargo.lock": "167901931337bc6a544563c5093c5f6e5bbf1e27817815a1f4038a52f7d5ca63",
    "tools/proven/Cargo.toml": "217ad497106f98656f25114f73d57e096100c167351d2b86544c6d3937bb0719",
}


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


def version_packet():
    """Only the fixed 0.1.3 to 0.1.4 transition. No editable paths or generation overrides."""
    earlier = pinned(R4_PATH, R4_SHA)
    projects = {}
    for project, pin in PINS.items():
        old = target(baseline(project), pin, earlier)
        projects[project] = {
            "baselineSha256": pin,
            "generatedSha256": stamp(old["generated"]),
            "r4BaselineSha256": stamp(old | {"revision": R4}),
        }
    return {
        "schemaVersion": 2,
        "sourceRevision": ORIGINAL,
        "referenceRevision": R5,
        "predecessor": {
            "sourceRevision": R4,
            "referenceRevision": REFERENCE,
            "supplementSha256": R4_SHA,
        },
        "version": {"package": "proven", "before": "0.1.3", "after": "0.1.4"},
        "controller": {
            path: {"before": FRAMEWORK[path], "after": expected}
            for path, expected in CARGO_014.items()
        },
        "projects": projects,
    }


def before_version(current):
    files = dict(current["controller"])
    line = b'name = "proven"\nversion = "0.1.4"\n'
    for path, expected in CARGO_014.items():
        raw = files[path]
        require(digest(raw) == expected and raw.count(line) == 1, "wrong local package version")
        files[path] = raw.replace(line, b'name = "proven"\nversion = "0.1.3"\n')
        require(digest(files[path]) == FRAMEWORK[path], "wrong predecessor package metadata")
    return current | {"controller": files}


def target(base, pin, extension):
    if extension.get("schemaVersion") == 2:
        require(compact(extension) == compact(version_packet()), "unexpected R5 supplement")
        old = target(base, pin, pinned(R4_PATH, R4_SHA))
        active = old | {"revision": R5, "controller": old["controller"] | CARGO_014}
        verify_pin(active, base["project"])
        return active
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
    if extension.get("schemaVersion") == 2:
        require(compact(extension) == compact(version_packet()), "unexpected R5 supplement")
        return recover(base, pinned(R4_PATH, R4_SHA), before_version(current))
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
    changed = {("controller", path) for path in FRAMEWORK} | {("generated", path) for path in OUTPUTS}
    return compare_pair(base, pin, prior, current, active, revision, run_id, changed, added_maps=True)


def compare_pair(base, pin, prior, current, active, revision, run_id, changed, *, added_maps):
    """Run the same conservative comparison for a framework or version-only change."""
    history = record(pin, base, prior, current, revision, run_id)
    update = record(stamp(active), active, current, current, revision, run_id)
    diff = history["comparison"]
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
    expected = new | {"sourceMap": new["sourceMap"][:-2]} if added_maps else new
    require(
        old == expected and new == update["comparison"]["binding"]["new"],
        "supplement changed a binding",
    )
    return history, update


def version_audit(base, pin, extension, current, revision, run_id):
    active = target(base, pin, extension)
    previous = target(base, pin, pinned(R4_PATH, R4_SHA)) | {"revision": R4}
    older = before_version(current)
    for section in ("application", "generated", "controller"):
        require(
            hashes(older[section]) == previous[section] and hashes(current[section]) == active[section],
            f"unexpected version-only {section}",
        )
    changed = {("controller", path) for path in CARGO_014}
    return compare_pair(
        previous, stamp(previous), older, current, active, revision, run_id, changed, added_maps=False
    )


def evidence(base, pin, path, sha, current, revision, run_id, out):
    """Write the full two comparisons with a separate parent link for the publication."""
    extension = pinned(path, sha)
    old, new = audit(base, pin, extension, current, revision, run_id)
    chain = {
        "scope": "EXACT_FRAMEWORK_DELTA",
        "sourceRevision": ORIGINAL,
        "referenceRevision": extension["referenceRevision"],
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
    if extension["schemaVersion"] == 2:
        delta, unchanged = version_audit(base, pin, extension, current, revision, run_id)
        require(unchanged == new, "different R5 comparison result")
        chain["predecessor"] = evidence(
            base, pin, R4_PATH, R4_SHA, before_version(current), R4, run_id, out / "r4"
        )
        chain["versionDelta"] = publish(out / "version", delta)
        chain["versionSubjectSha256"] = delta["subjectSha256"]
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


def prepare_version(repo, previous, current, r4, r5):
    """Reproduce the existing de28 comparison, both releases and the exact edge."""
    disjoint(previous, current, r4, r5)
    original = prepare(repo, previous, current)
    require(original == pinned(R4_PATH, R4_SHA), "R4 supplement differs")
    packet = version_packet()
    for project, pin in PINS.items():
        base = baseline(project)
        old = target(base, pin, original) | {"revision": R4}
        active = target(base, pin, packet)
        for revision, outputs, expected in ((R4, r4, old), (R5, r5, active)):
            require(
                freeze(repo, revision, project, outputs / (project + "-A"), outputs / (project + "-B"))
                == expected,
                f"different measured version input {revision} {project}",
            )
        app, controller = committed(repo, R5, project)
        subject = {
            "application": app,
            "controller": controller,
            "generated": snapshot(r5 / (project + "-A")),
        }
        name = "version-audit-" + project
        _, complete = audit(base, pin, packet, subject, R5, name)
        _, edge = version_audit(base, pin, packet, subject, R5, name)
        require(complete == edge, "inconsistent 0.1.4 comparison")
    return packet


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for name in ("repo", "previous", "current", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--r4", type=Path, help="paired 0.1.3 release exports")
    parser.add_argument("--r5", type=Path, help="paired 0.1.4 release exports")
    args = parser.parse_args()
    inputs = args.repo.absolute(), args.previous.absolute(), args.current.absolute()
    require((args.r4 is None) == (args.r5 is None), "both release exports are required")
    packet = (
        prepare(*inputs)
        if args.r5 is None
        else prepare_version(*inputs, args.r4.absolute(), args.r5.absolute())
    )
    raw = (json.dumps(packet, indent=2, sort_keys=True) + "\n").encode()
    write(args.output.absolute(), raw)
    print("UNREVIEWED", packet["referenceRevision"], digest(raw))


if __name__ == "__main__":
    main()
