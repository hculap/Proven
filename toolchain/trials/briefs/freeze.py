"""Private benchmark inputs. No authority, model, generated clients or project imports."""

import argparse
import json
import os
import re
import stat
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import controls
import profiles
from data import (
    FROZEN,
    INTENT_SHA,
    PROJECTS,
    PUBLIC,
    ROOT,
    START,
    compact,
    fixtures,
    formatted,
    line,
    require,
    sha,
)

INTENT = ROOT / "docs/reviews/intent-v1.md"
OWNER = ROOT / "docs/operator/owner-intent.txt"
COMMON = ROOT / "docs/trials/general-assignment.md"
ORACLES = ROOT / "tests/trials/oracles"
ORACLE_FILES = (
    "document.py",
    "observe.py",
    "refusal.py",
    "reviews.py",
    "run.py",
    "scenarios.py",
    "support.py",
)
DECLARED = {"AI04", "AI05", "AI08", "AI10"}
PREDECESSOR = {"AI02", "AI06"}
MANUAL = {"AI03", "AI07"}
NAMES = ("AGENTS.md", "CLAUDE.md")
PREFIXES = ("skills/", ".agents/skills/", ".claude/skills/")
SDK_SOURCE = "share/templates/hello/"
EVALUATOR_PIN = "01a663c3dcb90dbef39ed13edf429c7481d3fcbd9bd6cc08c14498555f75af1f"


def digest(value):
    return type(value) is str and bool(re.fullmatch(r"[a-f0-9]{64}", value))


def parse(raw):
    def pairs(items):
        data = dict(items)
        require(len(items) == len(data), "duplicate JSON key")
        return data

    def reject(s):
        raise ValueError(f"unapproved JSON number {s}")

    obj = json.loads(raw.decode("utf-8"), object_pairs_hook=pairs, parse_float=reject, parse_constant=reject)
    line(obj)  # Reject escaped lone surrogate code units.
    return obj


def direct(path):
    require(path.is_absolute() and path.resolve(strict=True) == path and path.is_dir(), "indirect directory")
    return path


def read(path, limit=8 << 20):
    direct(path.parent)
    m = path.lstat()
    require(
        stat.S_ISREG(m.st_mode) and not m.st_mode & 0o7111 and m.st_nlink == 1 and m.st_size <= limit,
        "unsafe source file",
    )
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as f:
        data = f.read(limit + 1)
        n = os.fstat(f.fileno())
    require(
        os.path.samestat(m, n) and m.st_size == len(data) and n.st_ctime_ns == m.st_ctime_ns,
        "source changed while reading",
    )
    require("\0" not in data.decode("utf-8"), "non-text input")
    return data


def tree(root):
    result = {}
    pending = [direct(root)]
    total = 0
    count = 0
    while pending:
        parent = direct(pending.pop())
        children = list(parent.iterdir())
        count += len(children)
        require(children and count <= 1500, "empty or oversized input directory")
        for p in children:
            require(
                re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,124}", p.name)
                or p.name in (".claude", ".agents"),
                "invalid input path",
            )
            if stat.S_ISDIR(p.lstat().st_mode):
                pending.append(p)
                continue
            key = p.relative_to(root).as_posix()
            raw = read(p)
            total += len(raw)
            require(total <= 24 << 20, "oversized input package")
            result[key] = raw
    return result


def pins(mapping):
    return {path: sha(raw) for path, raw in sorted(mapping.items())}


def sub(mapping, prefix):
    return {k[len(prefix) :]: v for k, v in mapping.items() if k.startswith(prefix)}


def prefix(folder, mapping):
    return {f"{folder}/{k}": data for k, data in mapping.items()}


def public(task, arm):
    require(arm in (("G7",) if task == "G7" else ("A", "B", "C")), "incorrect arm")
    parts = [read(PUBLIC / (task + ".md"))]
    if task not in MANUAL | {"AI08"}:
        parts.append(read(COMMON))
    if task == "AI08" and arm == "C":
        parts.append(read(PUBLIC / "AI08-C.md"))
    return b"\n".join(parts)


def source_manifest():
    data = dict(fixtures())
    data.update(controls.records())
    for project, emit in profiles.SUPPLIED.items():
        # Source identities are frozen *outside* the starting projects.
        # Never refresh them from a candidate or editable working tree.
        directory = "definitions/" + project
        files = parse(read(FROZEN / directory / "mapping.json"))["sourceFiles"]
        require(all(digest(v) for v in files.values()), "invalid protected source mapping")
        data.update(prefix(directory, emit(files)))
    for task in PREDECESSOR:
        data.update(prefix(task + "/predecessor", profiles.predecessor(task)))
    actual = sorted(p.name for p in ORACLES.glob("*.py") if not p.name.startswith("test_"))
    require(tuple(actual) == ORACLE_FILES, "different independent evaluator modules")
    evaluators = pins({key: read(ORACLES / key) for key in ORACLE_FILES})
    require(sha(compact(evaluators).encode()) == EVALUATOR_PIN, "independent evaluator changed")
    require(
        sha(read(INTENT)) == INTENT_SHA and b"target=" + INTENT_SHA.encode() + b"\n" in read(OWNER),
        "different operation intent",
    )
    references = [
        INTENT,
        OWNER,
        COMMON,
        ROOT / "docs/reviews/intent-technical.md",
        ROOT / "docs/reviews/owner-decisions.md",
        ROOT / "Proven-PRD.md",
        *(ROOT / f"docs/POC-{part}-SCOPE.md" for part in ("SDK", "AGENT", "TRUST")),
    ]
    trusted = {p.relative_to(ROOT).as_posix(): read(p) for p in references}
    trusted.update({"docs/trials/briefs/" + p: raw for p, raw in tree(PUBLIC).items()})
    trusted.update(
        {
            "toolchain/trials/briefs/" + name: read(Path(__file__).with_name(name))
            for name in ("data.py", "controls.py", "freeze.py", "profiles.py")
        }
    )
    tasks = {}
    for task, project in PROJECTS.items():
        delivery = {arm: sha(public(task, arm)) for arm in (("G7",) if task == "G7" else ("A", "B", "C"))}
        tasks[task] = {"project": project, "start": START[task], "publicSha256": delivery}
    return data, {
        "format": "proven.trials.materials.v1",
        "status": "UNREVIEWED",
        "intentRevision": "5a6e00d2efa708ff7462b4469e13e8ed6258f393",
        "suppliedRevision": "85d6a44f1776381657c17eb3626b5a4143e0ece8",
        "intentSha256": INTENT_SHA,
        "evaluatorSha256": EVALUATOR_PIN,
        "evaluators": evaluators,
        "references": pins(trusted),
        "fixtures": pins(data),
        "tasks": tasks,
    }


def validate():
    expected, manifest = source_manifest()
    raw = formatted(manifest)
    require(tree(FROZEN) == {**expected, "manifest.json": raw}, "frozen material mismatch")
    return expected, raw


def constant(task, data, manifest):
    entries = {
        "intent.md": read(INTENT),
        "owner.txt": read(OWNER),
        "brief.md": public(task, "G7" if task == "G7" else "A"),
        "evidence/materials.json": manifest,
    }
    for k, raw in sub(data, task + "/").items():
        entries[k if k in {"criteria.json", "checks.json"} else "evidence/" + k] = raw
    if task == "AI08":
        entries["evidence/AI08-C.md"] = read(PUBLIC / "AI08-C.md")
    if PROJECTS[task] in profiles.SUPPLIED and START[task] == "supplied":
        frozen = definitions(sub(data, "definitions/" + PROJECTS[task] + "/"))
        path = "evidence/predecessor/definitions" if task in PREDECESSOR else "definitions"
        entries.update(prefix(path, frozen))
    return entries


def sdk_pins(raw):
    sdk = parse(raw)
    require(
        sdk["intentSha256"] == INTENT_SHA
        and all(digest(sdk[k]) for k in ("sdkLockSha256", "cliSha256", "operatorSha256")),
        "SDK target or owner intent differs",
    )
    return sdk


def starter_inputs(starter, lock_raw, sdk):
    require(sha(lock_raw) == sdk["sdkLockSha256"], "wrong SDK manifest")
    lock = parse(lock_raw)
    require(
        lock["origin"]["sourceRevision"] == sdk["identity"]["revision"]
        and "bin/proven" not in lock["entries"]
        and lock["entries"]["bin/proven-prepare"]["sha256"] == sdk["operatorSha256"],
        "unrelated SDK revision or operator",
    )
    expected = {}
    for path, item in sub(lock["entries"], SDK_SOURCE).items():
        require(item["kind"] in {"file", "directory"}, "indirect starter")
        if item["kind"] == "file":
            require(item["executable"] is False, "executable in starter")
            expected[path] = item["sha256"]
    require(expected and pins(starter) == expected, "different SDK starter")
    originals = pins(starter)
    for edit in controls.EDITS.values():
        require(
            originals.get(edit["path"]) == edit["beforeSha256"], "AI08 control no longer targets this starter"
        )
    return training(starter)


def training(base):
    selected = {k: v for k, v in base.items() if k in NAMES or k.startswith(PREFIXES)}
    require(
        selected["AGENTS.md"] == selected["CLAUDE.md"]
        and selected["skills/proven-endpoint/SKILL.md"]
        and all(any(k.startswith(p) for k in selected) for p in PREFIXES),
        "incomplete public training sources",
    )
    return selected


def definitions(files):
    named = {"claims.json", "reference.json", "mutations.json", "mapping.json", "review.md"}
    require(
        named <= files.keys()
        and set(files) - named
        and all(re.fullmatch(r"clauses/[A-Za-z0-9_.-]+[.]txt", k) for k in files.keys() - named),
        "the supplied full project needs exact pre-start definitions and clause anchors",
    )
    for k in named:
        require(files[k].strip(), "missing review input")
        if k.endswith(".json"):
            parse(files[k])
    return files


def assemble(task, data, manifest, sdk_raw, lock, starter, base=None, defined=None):
    sdk = sdk_pins(sdk_raw)
    materials = starter_inputs(starter, lock, sdk)
    inputs = {**constant(task, data, manifest), "sdk.json": sdk_raw}
    require((base is not None) == (START[task] == "supplied"), "wrong base role")
    require((defined is not None) == (task == "AI08"), "wrong external definition role")
    if task in MANUAL:
        return inputs
    if base is not None:
        if task == "AI08":
            require(base == starter, "AI08 needs the untouched installed starter")
        else:
            require(not any(k in NAMES or k.startswith(PREFIXES) for k in base), "expected unaugmented base")
            base = {**base, **materials}
            mapped = parse(data[f"definitions/{PROJECTS[task]}/mapping.json"])
            require(pins(base) == mapped["sourceFiles"], "different supplied starting files")
        inputs.update(prefix("base", base))
    else:
        inputs.update(prefix("training", materials))
    if defined is not None:
        inputs.update(prefix("definitions", definitions(defined)))
    return inputs


def audit(task, inputs, data, manifest, expected):
    require(digest(expected) and sha(line(pins(inputs))) == expected, "different retained oracle")
    sdk_pins(inputs["sdk.json"])
    fixed = constant(task, data, manifest)
    require(all(inputs[k] == v for k, v in fixed.items()), "task or hidden data mismatch")
    allowed = {*fixed, "sdk.json"}
    if task in DECLARED:
        supplied = definitions(sub(inputs, "definitions/"))
        allowed.update(prefix("definitions", supplied))
    if task not in MANUAL:
        key = "base" if START[task] == "supplied" else "training"
        reference = sub(inputs, key + "/")
        materials = training(reference)
        require(key == "base" or reference == materials, "unexpected new-project material")
        if key == "base":
            path = "evidence/predecessor/definitions/" if task in PREDECESSOR else "definitions/"
            mapped = parse(inputs[path + "mapping.json"])
            require(pins(reference) == mapped["sourceFiles"], "different base or definitions")
        allowed.update(prefix(key, reference))
    require(inputs.keys() == allowed, "undeclared oracle input")


def stage(opts, data, manifest):
    paths = [p for p in (opts.sdk, opts.lock, opts.starter, opts.base, opts.definitions) if p]
    require(
        all(not (opts.out.is_relative_to(p) or p.is_relative_to(opts.out)) for p in paths),
        "overlapping proposal and input roots",
    )
    parent = direct(opts.out.parent).stat()
    require(
        stat.S_IMODE(parent.st_mode) == 0o700 and parent.st_uid == os.geteuid(), "use a private 0700 parent"
    )
    inputs = assemble(
        opts.task,
        data,
        manifest,
        read(opts.sdk),
        read(opts.lock, 32 << 20),
        tree(opts.starter),
        tree(opts.base) if opts.base else None,
        tree(opts.definitions) if opts.definitions else None,
    )
    root = opts.out
    root.mkdir(mode=0o700)
    for name, raw in sorted(inputs.items()):
        destination = root / name
        destination.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        with destination.open("xb") as f:
            f.write(raw)
            f.flush()
            os.fchmod(f.fileno(), 0o400)
            os.fsync(f.fileno())
    expected = sha(line(pins(inputs)))
    audit(opts.task, tree(root), data, manifest, expected)
    return expected


def main():
    os.umask(0o077)
    cli = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    modes = cli.add_subparsers(dest="mode", required=True)
    modes.add_parser("verify", allow_abbrev=False)
    for action in ("stage", "public", "audit"):
        subcommand = modes.add_parser(action, allow_abbrev=False)
        subcommand.add_argument("task", choices=tuple(PROJECTS))
        if action == "stage":
            for arg in ("sdk", "lock", "starter", "base", "definitions", "out"):
                subcommand.add_argument("--" + arg, type=Path, required=arg not in ("base", "definitions"))
        elif action == "public":
            subcommand.add_argument("--arm", choices=("G7", "A", "B", "C"), required=True)
        else:
            subcommand.add_argument("--oracle", type=Path, required=True)
            subcommand.add_argument("--pin", required=True)
    opts = cli.parse_args()
    try:
        data, manifest = validate()
        result = {"status": "UNREVIEWED", "materialsSha256": sha(manifest), "exit": 0}
        if opts.mode == "public":
            sys.stdout.buffer.write(public(opts.task, opts.arm))
            return 0
        if opts.mode == "stage":
            result["inputsSha256"] = stage(opts, data, manifest)
        if opts.mode == "audit":
            audit(opts.task, tree(opts.oracle), data, manifest, opts.pin)
            result["inputsSha256"] = opts.pin
        print(compact(result))
        return 0
    except (OSError, ValueError, KeyError, TypeError, RecursionError) as e:
        print(compact({"exit": 3, "status": "REJECTED", "reason": str(e)}), file=sys.stderr)
        return 3


if __name__ == "__main__":
    sys.exit(main())
