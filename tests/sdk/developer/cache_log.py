"""Independent attribution of module reuse from the native AnTT diagnostic stream.

The accepted phrases come from the pinned antt-elab/src/session checker.
An artifact with unchanged bytes need not have been read. Rebuilt modules,
abandoned sessions, accounting lines and per-declaration records do not count.
"""

import json
import re
from pathlib import Path

from probes import require, sha
from subjects import (
    APP,
    GOAL,
    PROOF,
    SDK,
    checksum,
    digest,
    direct,
    files,
    identity,
    local,
    read,
    sub,
)

HIT = re.compile(
    r"(?:"
    r"loaded \(when it was needed\)"
    r"|loaded \(([0-9]+) kernel items, admitted on trust\)"
    r"|loaded \(([0-9]+) of ([0-9]+) kernel items, admitted on trust; the others when they are asked for\)"
    r"|([0-9]+) reads of other modules asked: valid, left unopened"
    r"|stands as judged; (?:it and all that it reaches are unchanged|nothing that it read has changed); not (?:read|visited)"
    r")"
)
MODULE = re.compile(r"antt: cache: ([\w'-]+(?:\.[\w'-]+)*): (.*)")

# Derived from the pinned compiler, independently of SDK cache metadata.
# Lib.antt is mounted as the root of the authored Proofs library. Theorems
# consumes the answers after Needs and the specification have already loaded.
PROOFS = "Rattle-hello-crate-proofs"
THEOREMS = "Rattle-hello-crate-theorems"
EARLIER = {
    "Rattle-hello-specs",
    "Rattle-hello-crate-needs",
    "Rattle-hello-crate-goals",
    "Rattle-hello-crate-given",
}


def module_file(name):
    raw = name.encode()
    return (name if len(raw) <= 128 else "long/" + digest(raw)) + ".oantt"


def proof_source(run, broken):
    source = direct(run, "source/" + PROOF).read_bytes()
    generated = direct(run, "generated/app/" + PROOF).read_bytes()
    term = (GOAL + " known = " + ("?" if broken else "specs.witnesses")).encode()
    require(
        source.splitlines()[1].startswith(b"mod proofs ")
        and source.splitlines()[8] == term
        and generated.startswith(source)
        and generated.count(term) == 1,
        "different generated proof module or changed clause",
    )
    return digest(generated.replace(term, b"", 1))


def final_attempt(trace):
    events = []
    for row in trace:
        if row.endswith((": the check starts over", "; this attempt is given up")):
            events.clear()
        else:
            events.append(row)
    return events


def dependency_cause(events, repair):
    """Prove that the consumer named this answer, within the final attempt."""
    # checking.rs checks file_states_a_refusal before source equality.
    # Only an immediately preceding single rejected proof can explain that.
    why = (
        "its checked file states 1 declaration(s) that were refused: "
        "it is kept for the modules that import this one, and this module is checked again"
        if repair
        else "the source changed"
    )
    edited = f"antt: cache: {PROOFS}: elaborating ({why})"
    dependent = (
        f"antt: cache: {THEOREMS}: elaborating (something that it read has changed: "
        f"scope {PROOFS}.{GOAL} reads differently)"
    )
    require(
        [
            row
            for row in events
            if row.startswith(
                (
                    f"antt: cache: {PROOFS}: elaborating (",
                    f"antt: cache: {THEOREMS}: elaborating (",
                )
            )
        ]
        == [edited, dependent],
        "no named dependency on the edited answer in the final trace",
    )
    return [edited, dependent]


def dependency_witness(old, unit, trace, *, filter_changed=False, repair=False):
    """Only direct observations of the affected pair and earlier work count."""
    proof = "app/" + PROOF
    require(
        old["inputs"].keys() == unit["inputs"].keys()
        and {k for k, v in old["inputs"].items() if unit["inputs"][k] != v} == {proof},
        "expected the isolated proof edit",
    )
    hits = set(unit["observedModules"])
    rebuilt = set(unit["rebuiltModules"])
    for name in (PROOFS, THEOREMS):
        path = module_file(name)
        require(
            name in rebuilt
            and name not in hits
            and path not in unit["reused"]
            and path in unit["before"]
            and path in unit["invalidated"],
            "no independent recheck of " + name,
        )
    unaffected = sorted(
        name
        for name in EARLIER & hits
        if name not in rebuilt
        and module_file(name) in unit["reused"]
        and unit["before"][module_file(name)] == unit["after"][module_file(name)]
    )
    require(unaffected, "no observed reuse of independent prerequisite")
    events = final_attempt(trace)
    return {
        "beforeProofSha256": old["inputs"][proof],
        "afterProofSha256": unit["inputs"][proof],
        "changed": PROOFS,
        "consumer": THEOREMS,
        "unaffected": unaffected,
        "filterChanged": filter_changed,
        "repair": repair,
        "cause": None if filter_changed else dependency_cause(events, repair),
        "groupRecords": [
            row
            for row in events
            if row.startswith(
                (
                    f"antt: cache: {PROOFS}: {GOAL}: ",
                    f"antt: cache: {THEOREMS}: initial: ",
                )
            )
        ],
    }


def cache_events(rows):
    used = set()
    rebuilt = set()
    excluded = set()
    for line in rows:
        if line.endswith((": the check starts over", "; this attempt is given up")):
            used.clear()
            rebuilt.clear()
            continue
        match = MODULE.fullmatch(line)
        if not match:
            continue
        module, event = match.groups()
        if event.startswith("artifact refused: "):
            used.discard(module)
            excluded.add(module)
        if event.startswith(
            (
                "elaborating (",
                "artifact encoded and written in ",
                "artifact not written: ",
                "source-only (",
                "no checked file in part (",
            )
        ):
            used.discard(module)
            rebuilt.add(module)
            excluded.add(module)
        positive = HIT.fullmatch(event)
        if positive:
            # antt-elab/src/session/files.rs open_by_need includes lower
            # modules in loader.brought. The header covers just one module.
            for count in positive.groups():
                if count is None:
                    continue
                require(
                    len(count) <= 20
                    and int(count) < 2**64
                    and str(int(count)) == count,
                    "invalid native item count",
                )
            if module not in excluded:
                used.add(module)
    return used, rebuilt


def observations(log, trace_path, unit):
    trace = json.loads(trace_path.read_bytes())
    raw = [
        s
        for s in log.read_bytes().decode().split("\n")[:-1]
        if s.startswith("antt: cache: ")
    ]
    # Unknown rows are still available in the original stderr. They cannot
    # stand in for observed module loads or obscure a restart.
    require(isinstance(trace, list), "missing cache trace")
    iterator = iter(raw)
    require(
        all(line in iterator for line in trace), "cache records are absent or reordered"
    )

    def named(rows):
        return [
            line
            for line in final_attempt(rows)
            if line.startswith(
                (f"antt: cache: {PROOFS}: ", f"antt: cache: {THEOREMS}: ")
            )
        ]

    require(named(trace) == named(raw), "incomplete named module evidence")
    used, rebuilt = cache_events(raw)
    require(
        cache_events(trace) == (used, rebuilt)
        and sorted(used) == sorted(unit["observedModules"])
        and sorted(rebuilt) == sorted(unit["rebuiltModules"]),
        "false module-level claim",
    )
    before, after = unit["before"], unit["after"]
    valid = {module_file(name) for name in used}
    accountable = {k for k in valid if k in before and before[k] == after.get(k)}
    rechecked = {module_file(name) for name in rebuilt}
    require(
        set(unit["invalidated"])
        == {k for k in before if before[k] != after.get(k) or k in rechecked},
        "unexplained invalidation or unaccounted change",
    )
    require(
        set(unit["reused"]) == accountable,
        "reuse lacks an observed hit in the authenticated prior cache",
    )
    return {"traceSha256": sha(trace_path), "hits": len(used), "rebuilt": len(rebuilt)}


def cache_identity(subjects, generated):
    project = identity(
        [str(APP), "hello", "general-v1", subjects.bundle, subjects.revision]
    )
    app = sub(generated, "app/")
    return identity(
        [
            "proven.incremental.v1",
            project,
            [str(SDK), subjects.release["sdkLockSha256"]],
            subjects.cli,
            "hello",
            sub(subjects.bundle, "runtime/"),
            app["BUILD.bazel"],
            sorted(app),
        ]
    )


def private_path(subjects, granted):
    if granted:
        return Path("/work/controller")
    key = identity([str(APP), subjects.release["sdkLockSha256"]])
    return Path("/work/guest/cache/proven") / key


def launcher(unit, generated, previous, compiler):
    checksum(unit["launcherSha256"])
    runfiles = unit["runfiles"]
    name = unit["target"].removeprefix("//app:")
    require(
        runfiles["rattle+/rattle"] == compiler
        and runfiles["_main/app/" + name] == unit["launcherSha256"]
        and all(checksum(pin) for pin in runfiles.values()),
        "missing installed compiler or runfile",
    )
    app = {k for k in generated if k.startswith("app/")}
    require(
        {k for k in app if k.endswith(".antt") or k == "app/src/main.rt"}
        <= unit["inputs"].keys()
        and unit["inputs"].keys() == {k for k in app if "_main/" + k in runfiles},
        "incomplete launcher input set",
    )
    for k, pin in unit["inputs"].items():
        require(
            generated[k] == pin and runfiles["_main/" + k] == pin,
            "stale generated runfile",
        )
    if previous:
        require(
            previous["launcherSha256"] == unit["launcherSha256"]
            and previous["runfiles"].keys() == runfiles.keys()
            and all(
                previous["runfiles"][k] == pin
                or k.removeprefix("_main/") in unit["inputs"]
                for k, pin in runfiles.items()
            ),
            "development launcher or non-application dependency changed",
        )


def terminal(state, remote, key, last):
    path = local(state, remote.relative_to("/work").as_posix())
    metadata = direct(path, "seal.json")
    seal = read(metadata)
    data = files(local(path, "data"))
    expected = {name: pair[0] for name, pair in last.items()}
    require(
        seal == {"key": key, "origins": expected, "files": data},
        "unsealed or different terminal development state",
    )
    for name, (_, unit) in last.items():
        subset = sub(data, name + "/")
        require(
            subset[name] == unit["launcherSha256"]
            and sub(subset, name + ".runfiles/") == unit["runfiles"]
            and sub(subset, "state/theorem.cache/") == unit["after"],
            "last launcher, runfiles or cache do not exist on disk",
        )
    return sha(metadata)
