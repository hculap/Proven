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
from dataclasses import dataclass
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
from freeze import committed, freeze, git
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
R5_RELEASE = "e3e2d4ef1c64905306d41a75a3599aa48f7998e1"
R5_PATH = HERE / "baselines/supplement-r5.json"
R5_SHA = "76f17e830d9de69f4b8f1236861e0c19612c22f8f35b9fac147f151234e713e3"
R6 = "9f7a2e821550cd5d8ebe0cd1b4ba716eb8d9608a"
R6_RELEASE = "64916fd78fb5caae1594e6f947affdd383a748bf"
R6_PATH = HERE / "baselines/supplement-r6.json"
R6_SHA = "8e26612a110afdec839befb7dd41ef4a28bec1240c6d51ea991e10f68d7b72f4"
R7 = "a0003a2fb9fa51505f46f2523757892b71bb002f"
R7_RELEASE = "7401ad6ebaa7fc51324fbec66a004ba59309ebcb"
R7_PATH = HERE / "baselines/supplement-r7.json"
R7_SHA = "87c0cc692a40b738d6a5607e73ee3042b75d913e753c0e7276e44aca244ba0da"
R8 = "37178295e2f00fc31d5c58f8a463b0dc26ef6a9a"
R8_RELEASE = "7dde37421827058d57ae24aa291c838d573a4dab"
R8_PATH = HERE / "baselines/supplement-r8.json"
R8_SHA = "774cd66cf941190e76a0e7e3b85b24c079a0431f032dfe030dd5f22a80538c16"
R9 = "3569861804e7c3dd5fc952a5991e88e100946491"
VERSION_SCHEMAS = (2, 3, 4, 5, 6)
CARGO_014 = {
    "tools/proven/Cargo.lock": "167901931337bc6a544563c5093c5f6e5bbf1e27817815a1f4038a52f7d5ca63",
    "tools/proven/Cargo.toml": "217ad497106f98656f25114f73d57e096100c167351d2b86544c6d3937bb0719",
}
CARGO_015 = {
    "tools/proven/Cargo.lock": "74bdec6d3e5166ced9fa89386c1b2ca25ce6959fce4045d33de6c853a141c365",
    "tools/proven/Cargo.toml": "03bec8b7ce5df72f177fc6960638d0cbd3fa40325c4714c5356e3e2e03c714bd",
}
CARGO_016 = {
    "tools/proven/Cargo.lock": "2ec29c7840cf690632b5cc9ae8ed5f7c26bc3419318a2a218a1d0498c3e88de0",
    "tools/proven/Cargo.toml": "faa918fe8af2d0f727dc21a56e307b5ec0d7df0de7ed2a8ece39c5e8cb8d890c",
}
CARGO_017 = {
    "tools/proven/Cargo.lock": "5647e688a5bfb3c9d0978a560f84b72cbf0e4483b0031968ac40f5b89c7618d7",
    "tools/proven/Cargo.toml": "a06917e3f0c4b06e99ff26b8ce0dd654412849c81ab65047a4fe6cc1eb29f380",
}
CARGO_018 = {
    "tools/proven/Cargo.lock": "5602ec21f40c58a54ff54d258ce322c829044456166d61f39cfbcbb0d1926c99",
    "tools/proven/Cargo.toml": "f8b6372c50c34b5937484ae4e47a5bf766de7682af34237384e1630233205441",
}
# The dev supervisor introduces signal-hook and its pinned transitive packages.
# Reverse only their exact line ranges and the two local package versions.
R9_RESTORE = {
    "tools/proven/Cargo.lock": [
        [53, 63, ""], [119, 120, 'version = "0.1.7"\n'], [124, 125, ""],
        [192, 212, ""], [271, 286, ""],
    ],
    "tools/proven/Cargo.toml": [[2, 3, 'version = "0.1.7"\n'], [11, 12, ""]],
}
# The reader and general profile affect request reachability. The generator
# changes large OpenAPI constants. Restore all three before the earlier steps.
R7_FILES = {
    "runtime/src/json/reader.rt": {
        "before": "ed2a8d4ff7a4cf3cbb40bdcd1a0e37b51e08adfe7b470df8cfbb29d77821828d",
        "after": "6ce9c18f29ef7d738803f703289211a65f198c19738df071a4471ebe6271cc8f",
        "restore": [
            [159, 166, "                return Some(Value::Text(self.string()?));\n"],
            [237, 237, "        if !self.flat && text.len() > 256 {\n            self.violation = true;\n        }\n"],
        ],
    },
    "framework/GENERALITY.md": {
        "before": "1bb5ded45aff938310f6c6f8086973ea50c74bcd02cfaa4f52766c44bca22835",
        "after": "d290dc7b082da366b6c1666cd4df6f9a7ebb5993b9b5f75a487a82be8710ca62",
        "restore": [
            [102, 105, "has at most 256 bytes. Lists have at most 64 items or their lower declared\n"],
        ],
    },
    "tools/proven/src/generation/server.rs": {
        "before": "a405a346386928b0a0859be5a5831f974ec4b80f23d0bcd62a3bb0d3c8b270a6",
        "after": "edce1338238b46a35013fdd3f3255ee1c2c018720f0c7e9fbf54401e3ff4b6c5",
        "restore": [
            [108, 127, ""],
            [181, 184, ""],
            [186, 189, "                \"\\npub fn {}() -> String {{ include_str!(\\\"openapi.json\\\").to_string() }}\",\n                op.operation_id\n"],
            [347, 385, ""],
        ],
    },
}
FIXTURE = "tests/membernames/project"
RECORDS = {
    FIXTURE + "/api.toml": "65a4abb75e0d4966c9d4ab69b9741e1f038cce71d5a2fcf9e759e264036ffa7c",
    FIXTURE + "/specs/Contract.antt": "18555f2c88022170048c67e61dbbf6c3917d416207ddf3edb2ba94325595267d",
    FIXTURE + "/bodies/wider.rt": "36fb347185bc7f1597c94dc68f9173358eae98d3c046285344406e23ddc58d7a",
    "docs/reviews/r7-member-names.md": "6d72d6351ed7a8c2afb2baac92f4016fd43f7f8bbe273394b19093af68e0efe3",
    "docs/reviews/r6/MEMBER-NAMES.md": "58f89ecf7d3295d58cd05429365144dabd15a6488de3aa3414a0d76acb83c11b",
}
SCHEMA_RECORDS = {
    FIXTURE + "/policy/documentation.json": "7098ded898bd047417cc57dec1e1b89d360223097b59907c10fb6c4e1fec7685",
    "tests/membernames/compare.py": "790279a88fc14109485f8968a75bd1c5c929a772e4a7c46ec556d79df1c3849f",
    "tools/proven/src/action/binding/server.rs": "d6411f6c76a511e48c69b80e9005769e9b0d660a9f06588cc50d5663857dd8b7",
}


@dataclass(frozen=True)
class Package:
    release: str
    parent: str
    supplement: Path
    pin: str
    reference: str
    before: str
    after: str
    previous: dict
    current: dict
    directory: str


def package(schema):
    """Each step binds the earlier review and the actual published source separately."""
    require(type(schema) is int and schema in VERSION_SCHEMAS, "unrecognized package transition")
    if schema == 2:
        return Package(R4, REFERENCE, R4_PATH, R4_SHA, R5, "0.1.3", "0.1.4", FRAMEWORK, CARGO_014, "r4")
    if schema == 3:
        return Package(R5_RELEASE, R5, R5_PATH, R5_SHA, R6, "0.1.4", "0.1.5", CARGO_014, CARGO_015, "r5")
    if schema == 5:
        return Package(R7_RELEASE, R7, R7_PATH, R7_SHA, R8, "0.1.6", "0.1.7", CARGO_016, CARGO_017, "r7")
    if schema == 6:
        return Package(R8_RELEASE, R8, R8_PATH, R8_SHA, R9, "0.1.7", "0.1.8", CARGO_017, CARGO_018, "r8")
    old = CARGO_015 | {path: row["before"] for path, row in R7_FILES.items()}
    new = CARGO_016 | {path: row["after"] for path, row in R7_FILES.items()}
    return Package(R6_RELEASE, R6, R6_PATH, R6_SHA, R7, "0.1.5", "0.1.6", old, new, "r6")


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


def member_names():
    """Scope of the reviewed interpretation. Neither a run receipt nor an approval."""
    return {
        "scope": "Specified request reachability change for general-v1. Verify native HTTP separately.",
        "records": dict(RECORDS),
        "fixture": FIXTURE,
        "operation": "POST /keys/257",
        "name": "k" * 257,
        "value": True,
        "encodings": {"literalBytes": 266, "firstLetterEscapedBytes": 271},
        "oldOutcome": {"status": 422, "body": {"error": "invalid_input"}, "entered": False},
        "newOutcome": {"status": 200, "body": {"k" * 257: True}, "entered": True},
        "effect": "No state access. Require an exact declared identifier after decoding.",
        "limits": {"encodedBodyBytes": 1024, "stringValueBytes": 256, "enumLabelBytes": 256},
    }


def schema_embedding():
    """Distinguish source generation from proof and live schema delivery."""
    return {
        "scope": "Generation only. Verify proof, publication and HTTP response separately.",
        "records": dict(SCHEMA_RECORDS),
        "fixture": FIXTURE,
        "schemaBytes": 10206,
        "schemaSha256": "c3ff22f325abcc67674a3563803749f3bfc4f3d14ea6e0debda17e0755c0f116",
        "oldExpression": "include_str!",
        "newExpression": "ordered push_str calls on UTF-8 boundaries",
        "includeThroughBytes": 8192,
        "maxChunkBytes": 4096,
        "fixtureChunkBytes": [4096, 4096, 2014],
    }


def version_packet(schema=2):
    """No editable paths, version strings or generation overrides from the caller."""
    step = package(schema)
    earlier = pinned(step.supplement, step.pin)
    require(earlier["referenceRevision"] == step.parent, "wrong package predecessor")
    key = step.directory + "BaselineSha256"
    projects = {}
    for project, pin in PINS.items():
        old = target(baseline(project), pin, earlier)
        projects[project] = {
            "baselineSha256": pin,
            "generatedSha256": stamp(old["generated"]),
            key: stamp(old | {"revision": step.release}),
        }
    return {
        "schemaVersion": schema,
        "sourceRevision": ORIGINAL,
        "referenceRevision": step.reference,
        "predecessor": {
            "sourceRevision": step.release,
            "referenceRevision": step.parent,
            "supplementSha256": step.pin,
        },
        "version": {"package": "proven", "before": step.before, "after": step.after},
        "controller": {
            path: {"before": step.previous[path], "after": expected}
            for path, expected in step.current.items()
        },
        "projects": projects,
        **({"memberNames": member_names(), "schemaEmbedding": schema_embedding()} if schema == 4 else {}),
    }


def before_version(current, schema=2):
    step = package(schema)
    files = dict(current["controller"])
    line = f'name = "proven"\nversion = "{step.after}"\n'.encode()
    old = f'name = "proven"\nversion = "{step.before}"\n'.encode()
    for path, expected in step.current.items():
        raw = files[path]
        require(digest(raw) == expected, "different release input " + path)
        if schema == 4 and path in R7_FILES:
            files[path] = restore(raw, R7_FILES[path]["restore"])
        elif schema == 6:
            files[path] = restore(raw, R9_RESTORE[path])
        else:
            require(raw.count(line) == 1, "wrong local package version")
            files[path] = raw.replace(line, old)
        require(digest(files[path]) == step.previous[path], "wrong predecessor bytes " + path)
    return current | {"controller": files}


def target(base, pin, extension):
    schema = extension.get("schemaVersion")
    if schema in VERSION_SCHEMAS:
        require(compact(extension) == compact(version_packet(schema)), "unexpected package supplement")
        step = package(schema)
        old = target(base, pin, pinned(step.supplement, step.pin))
        active = old | {"revision": step.reference, "controller": old["controller"] | step.current}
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
    schema = extension.get("schemaVersion")
    if schema in VERSION_SCHEMAS:
        require(compact(extension) == compact(version_packet(schema)), "unexpected package supplement")
        step = package(schema)
        return recover(base, pinned(step.supplement, step.pin), before_version(current, schema))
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
    if extension["schemaVersion"] in (4, 5, 6):
        changed |= {("controller", path) for path in R7_FILES}
    return compare_pair(base, pin, prior, current, active, revision, run_id, changed, added_maps=True)


def compare_pair(base, pin, prior, current, active, revision, run_id, changed, *, added_maps):
    """Run the same conservative comparison against the exact protected file roster."""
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
    schema = extension["schemaVersion"]
    step = package(schema)
    active = target(base, pin, extension)
    previous = target(base, pin, pinned(step.supplement, step.pin)) | {"revision": step.release}
    older = before_version(current, schema)
    for section in ("application", "generated", "controller"):
        require(
            hashes(older[section]) == previous[section] and hashes(current[section]) == active[section],
            f"unexpected release {section}",
        )
    changed = {("controller", path) for path in step.current}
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
    schema = extension["schemaVersion"]
    if schema in VERSION_SCHEMAS:
        step = package(schema)
        delta, unchanged = version_audit(base, pin, extension, current, revision, run_id)
        require(unchanged == new, "different package comparison result")
        chain["predecessor"] = evidence(
            base,
            pin,
            step.supplement,
            step.pin,
            before_version(current, schema),
            step.release,
            run_id,
            out / step.directory,
        )
        chain["versionDelta"] = publish(out / "version", delta)
        chain["versionSubjectSha256"] = delta["subjectSha256"]
        if schema == 4:
            chain["memberNames"] = extension["memberNames"]
            chain["schemaEmbedding"] = extension["schemaEmbedding"]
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


def measure_version(repo, schema, prior_exports, next_exports):
    """Rebuild the signed predecessor and proposed reference from independent pairs."""
    disjoint(prior_exports, next_exports)
    step = package(schema)
    original = pinned(step.supplement, step.pin)
    packet = version_packet(schema)
    for project, pin in PINS.items():
        base = baseline(project)
        old = target(base, pin, original) | {"revision": step.release}
        active = target(base, pin, packet)
        for revision, outputs, expected in (
            (step.release, prior_exports, old),
            (step.reference, next_exports, active),
        ):
            require(
                freeze(repo, revision, project, outputs / (project + "-A"), outputs / (project + "-B"))
                == expected,
                f"different measured version input {revision} {project}",
            )
        app, controller = committed(repo, step.reference, project)
        subject = {
            "application": app,
            "controller": controller,
            "generated": snapshot(next_exports / (project + "-A")),
        }
        name = "version-audit-" + project
        _, complete = audit(base, pin, packet, subject, step.reference, name)
        _, edge = version_audit(base, pin, packet, subject, step.reference, name)
        require(complete == edge, "inconsistent " + step.after + " comparison")
    return packet


def prepare_version(repo, previous, current, r4, r5):
    """Reproduce de28, R4 and both ends of the R5 transition."""
    disjoint(previous, current, r4, r5)
    require(prepare(repo, previous, current) == pinned(R4_PATH, R4_SHA), "R4 supplement differs")
    return measure_version(repo, 2, r4, r5)


def prepare_release(repo, previous, current, r4, r5, signed_r5, r6):
    disjoint(previous, current, r4, r5, signed_r5, r6)
    require(
        prepare_version(repo, previous, current, r4, r5) == pinned(R5_PATH, R5_SHA),
        "R5 supplement differs",
    )
    return measure_version(repo, 3, signed_r5, r6)


def prepare_r7(repo, previous, current, r4, r5, signed_r5, r6, signed_r6, r7):
    exports = previous, current, r4, r5, signed_r5, r6
    disjoint(*exports, signed_r6, r7)
    require(prepare_release(repo, *exports) == pinned(R6_PATH, R6_SHA), "R6 supplement differs")
    for path, pin in (RECORDS | SCHEMA_RECORDS).items():
        require(digest(git(repo, "cat-file", "blob", R7 + ":" + path)) == pin, "different " + path)
    return measure_version(repo, 4, signed_r6, r7)


def prepare_r8(repo, previous, current, r4, r5, signed_r5, r6, signed_r6, r7, signed_r7, r8):
    exports = previous, current, r4, r5, signed_r5, r6, signed_r6, r7
    disjoint(*exports, signed_r7, r8)
    require(prepare_r7(repo, *exports) == pinned(R7_PATH, R7_SHA), "R7 supplement differs")
    return measure_version(repo, 5, signed_r7, r8)


def prepare_r9(repo, previous, current, r4, r5, signed_r5, r6, signed_r6, r7, signed_r7, r8, signed_r8, r9):
    exports = previous, current, r4, r5, signed_r5, r6, signed_r6, r7, signed_r7, r8
    disjoint(*exports, signed_r8, r9)
    require(prepare_r8(repo, *exports) == pinned(R8_PATH, R8_SHA), "R8 supplement differs")
    return measure_version(repo, 6, signed_r8, r9)


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for name in ("repo", "previous", "current", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--r4", type=Path, help="paired 0.1.3 release exports")
    parser.add_argument("--r5", type=Path, help="paired 0.1.4 SI03 reference exports")
    parser.add_argument("--signed-r5", type=Path, help="paired 0.1.4 signed release source exports")
    parser.add_argument("--r6", type=Path, help="paired 0.1.5 SI03 reference exports")
    parser.add_argument("--signed-r6", type=Path, help="paired 0.1.5 signed release source exports")
    parser.add_argument("--r7", type=Path, help="paired 0.1.6 SI03 reference exports")
    parser.add_argument("--signed-r7", type=Path, help="paired 0.1.6 signed release source exports")
    parser.add_argument("--r8", type=Path, help="paired 0.1.7 SI03 reference exports")
    parser.add_argument("--signed-r8", type=Path, help="paired 0.1.7 signed release source exports")
    parser.add_argument("--r9", type=Path, help="paired 0.1.8 SI03 reference exports")
    args = parser.parse_args()
    inputs = args.repo.absolute(), args.previous.absolute(), args.current.absolute()
    require((args.r4 is None) == (args.r5 is None), "both release exports are required")
    require(
        (args.signed_r5 is None) == (args.r6 is None) and (args.r6 is None or args.r5 is not None),
        "R6 requires the complete predecessor chain and both new exports",
    )
    require(
        (args.signed_r6 is None) == (args.r7 is None) and (args.r7 is None or args.r6 is not None),
        "R7 requires the complete predecessor chain and both new exports",
    )
    require(
        (args.signed_r7 is None) == (args.r8 is None) and (args.r8 is None or args.r7 is not None),
        "R8 requires the complete predecessor chain and both new exports",
    )
    require(
        (args.signed_r8 is None) == (args.r9 is None) and (args.r9 is None or args.r8 is not None),
        "R9 requires the complete predecessor chain and both new exports",
    )
    if args.r9 is not None:
        packet = prepare_r9(
            *inputs, args.r4.absolute(), args.r5.absolute(), args.signed_r5.absolute(),
            args.r6.absolute(), args.signed_r6.absolute(), args.r7.absolute(),
            args.signed_r7.absolute(), args.r8.absolute(), args.signed_r8.absolute(),
            args.r9.absolute(),
        )
    elif args.r8 is not None:
        packet = prepare_r8(
            *inputs, args.r4.absolute(), args.r5.absolute(), args.signed_r5.absolute(),
            args.r6.absolute(), args.signed_r6.absolute(), args.r7.absolute(),
            args.signed_r7.absolute(), args.r8.absolute(),
        )
    elif args.r7 is not None:
        packet = prepare_r7(
            *inputs, args.r4.absolute(), args.r5.absolute(), args.signed_r5.absolute(),
            args.r6.absolute(), args.signed_r6.absolute(), args.r7.absolute(),
        )
    elif args.r6 is not None:
        packet = prepare_release(
            *inputs, args.r4.absolute(), args.r5.absolute(), args.signed_r5.absolute(), args.r6.absolute()
        )
    elif args.r5 is not None:
        packet = prepare_version(*inputs, args.r4.absolute(), args.r5.absolute())
    else:
        packet = prepare(*inputs)
    raw = (json.dumps(packet, indent=2, sort_keys=True) + "\n").encode()
    write(args.output.absolute(), raw)
    print("UNREVIEWED", packet["referenceRevision"], digest(raw))


if __name__ == "__main__":
    main()
