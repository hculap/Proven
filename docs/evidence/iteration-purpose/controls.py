"""Mutate copies of authenticated records in memory. Every negative must refuse for its stated reason."""
from copy import deepcopy

import ancestry
import commands
import launcher
import roster
import trial
from records import (BIN, E, OBS, RULES, Refusal, identity, keyed, lines, need, one, parse,
                     raw, read, stream)


def changed(pin):
    return ("0" if pin[0] != "0" else "1") + pin[1:]


def run(c, report):
    need(report["finding"] == "CONSISTENT_WITH_NATIVE_TRIAL" and report["original"]["observerExit"] == 6
         and report["decisionsIssued"] == 0 and not report["approval"]
         and report["original"]["gaps"] == [dict(eventId=c.gap, reason=roster.GAP)], "positive-control")
    cases = []

    def refuse(test, expected, invoke, *args):
        try:
            invoke(*args)
        except Refusal as exc:
            observed = str(exc)
        else:
            observed = "accepted"
        need(observed == expected, "self-test-" + test)
        cases.append(dict(control=test, expected=expected, observed=observed))

    from diagnostic import enroll
    refuse("wrong-enrollment", "enrollment-hash", enroll, changed(c.pin))
    refuse("duplicate-key", "duplicate-key", parse, b'{"a":1,"a":2}')
    refuse("changed-observer-exit", "original-disposition", ancestry.replay,
           c.index | {"observerExit": 0}, c.pins, c.files)
    refuse("rebound-observation", "original-disposition", ancestry.replay,
           c.index | {"observationId": changed(c.index["observationId"])}, c.pins, c.files)
    skipped = c.index["pending"].copy()
    skipped.pop(c.pending[0])
    refuse("omitted-pending-event", "pending-roster", ancestry.replay,
           c.index | {"pending": skipped}, c.pins, c.files)
    perf = raw(OBS / "events.perf")
    refuse("perf-loss-record", "perf-kind-size-or-loss", ancestry.decode, b"\x02\0\0\0" + perf[4:])
    refuse("perf-truncated", "perf-kind-size-or-loss", ancestry.decode, perf[:-1])
    rows = ancestry.decode(perf)
    pos = next(i for i, v in enumerate(rows) if v["type"] == "fork")
    refuse("ambiguous-pid-reuse", "missing-parent-or-pid-reuse", ancestry.lineage,
           rows[:pos + 1] + rows[pos:], read(OBS / "collector.json"), keyed(c.session["steps"], "name"),
           ancestry.images_by_key(read(OBS / "images.json"), c.files))

    def reconcile(index):
        clean = {k: v | {"pendingEvents": []} for k, v in c.captures.items()}
        roster.reconcile(index, c.events, c.pending, c.parents, clean, c.uncached)

    refuse("gap-erased", "gap-change", reconcile, c.index | {"gaps": []})
    extra = c.index["gaps"] + [dict(eventId=c.check[2]["pendingEvents"][-1], reason=roster.GAP)]
    refuse("another-gap", "gap-change", reconcile, c.index | {"gaps": extra})
    changed_pending = c.index["pending"].copy()
    changed_pending[c.gap] = changed_pending[c.gap] | {"compilerPathReferences": 1}
    refuse("invented-compiler-reference", "pending-attribution", reconcile, c.index | {"pending": changed_pending})
    focus = c.check[-1]
    stale = focus | {"worker": next(v["worker"] for v in c.captures.values() if v["worker"] != focus["worker"])}
    refuse("different-worker", "trial-worker", trial.select,
           c.captures | {focus["eventId"]: stale}, c.gap, c.pins)
    other = focus | {"runId": next(v["runId"] for v in c.captures.values() if v["runId"] != focus["runId"])}
    refuse("different-run", "trial-run-identity", trial.select, c.captures | {focus["eventId"]: other}, c.gap, c.pins)
    wrong = focus | {"argv": [*focus["argv"][:-1], "//app:hello.dev"]}
    refuse("wrong-bazel-target", "trial-bazel-scope", trial.select, c.captures | {focus["eventId"]: wrong},
           c.gap, c.pins)
    refuse("nonempty-test-spawn-log", "gap-log", commands.require_gap, raw(c.link / "dev/0/spawns.json"),
           focus["spawns"])
    refuse("conflicting-test-spawn-summary", "gap-log", commands.require_gap, b"", c.check[2]["spawns"])

    def observe(events, parents):
        trial.observed(events, parents, c.check, c.gap, c.root, c.files)

    event = c.events[c.gap]
    for i, field in enumerate(("device-major", "device-minor", "inode")):
        key = event["key"].copy()
        key[i] += 1
        refuse(field, "compiler-identity", observe, c.events | {c.gap: event | {"key": key}}, c.parents)
    refuse("compiler-path", "compiler-identity", observe,
           c.events | {c.gap: event | {"exe": event["exe"] + ".stale"}}, c.parents)
    earlier = report["process"]["sameFileEarlier"][0]
    refuse("prior-inode-drift", "compiler-identity", observe,
           c.events | {earlier: c.events[earlier] | {"key": c.events["check/0"]["key"]}}, c.parents)
    refuse("missing-prior-launch", "development-lineage", observe,
           {k: v for k, v in c.events.items() if k != earlier}, c.parents)
    alias = c.pending[0]
    refuse("cross-command-image-alias", "conflicting-compiler-alias", observe,
           c.events | {alias: c.events[alias] | {"key": event["key"]}}, c.parents)
    refuse("foreign-parent", "development-lineage", observe, c.events,
           c.parents | {c.gap: c.parents[earlier]})
    refuse("uncovered-diagnostic-exec", "uncovered-diagnostic-execution", observe,
           c.events | {"check/extra": event}, c.parents)
    script_parent = c.parents[c.gap][-1]
    refuse("different-shell-inode", "shell-identity", observe,
           c.events | {script_parent: c.events[script_parent] | {"key": event["key"]}}, c.parents)
    refuse("same-pid-compiler", "development-lineage", observe,
           c.events | {c.gap: event | {"pid": c.events[script_parent]["pid"]}}, c.parents)

    state = read(c.link.parent.parent / "state.json")
    refuse("claimed-verdict", "trial-not-verdict", trial.trial_only, c.cli | {"complete": True}, state, c.incremental)
    refuse("claimed-proof", "trial-not-verdict", trial.trial_only, c.cli, state | {"proof": {}}, c.incremental)
    refuse("warm-cache", "trial-cache-scope", trial.trial_only, c.cli, state, c.incremental | {"mode": "WARM"})
    refuse("strict-result", "trial-cache-scope", trial.trial_only, c.cli, state, c.incremental | {"strict": True})
    session = deepcopy(c.session)
    step = one((v for v in session["steps"] if v["name"] == "check"), "test-step")
    step["inputs"]["api.toml"] = changed(step["inputs"]["api.toml"])
    refuse("different-current-source", "starter-inputs", trial.snapshot, c.check, session, c.pins, c.files, c.library)
    refuse("stale-toolchain-world", "current-world", trial.snapshot, c.check, c.session,
           c.pins | {"checkWorldSha256": changed(c.pins["checkWorldSha256"])}, c.files, c.library)

    graph = launcher.Graph(read(c.link / "program.json"))
    entries = read(E / "sdk.lock.json")["entries"]
    dev = c.link / "dev/0/spawns.json"

    def tamper_reference():
        for row in stream(dev):
            if row["mnemonic"] == "Genrule":
                row["actualOutputs"][0]["digest"]["hash"] = changed(c.pins["compilerSha256"])
            yield row

    refuse("compiler-copy-substitution", "bootstrap-copy", launcher.closure,
           graph, tamper_reference(), c.check[2], c.inputs, c.library, entries, c.setup)
    deps, _ = launcher.closure(graph, stream(dev), c.check[2], c.inputs, c.library, entries, c.setup)
    template = raw(RULES / "dev.bzl").decode().split('_SCRIPT = """')[1].split('"""', 1)[0]
    unit = c.incremental["units"][1]

    def reconstruct(item, text=template):
        launcher.reconstruct(graph, deps, c.inputs, item, 1, text)

    refuse("altered-template", "complete-runfiles", reconstruct, unit, template.replace("theorem ", "build ", 1))
    for label, key in (("stale-trial-source", "_main/app/src/main.rt"), ("substituted-runfile", "rattle+/rattle"),
                       ("launcher-hash", "_main/app/hello.tests.dev"), ("stale-records", "_main/runtime/runtime.contracts.records")):
        copy = deepcopy(unit)
        copy["runfiles"][key] = changed(copy["runfiles"][key])
        refuse(label, "complete-runfiles", reconstruct, copy)
    copy = deepcopy(unit)
    copy["inputs"].pop("app/src/witnesses.rt")
    refuse("omitted-test-source", "current-unit-inputs", reconstruct, copy)
    copy = deepcopy(unit)
    copy["runfiles"].pop("_main/app/proofs/Lib.antt")
    refuse("omitted-proof-input", "complete-runfiles", reconstruct, copy)
    refuse("different-unit-launcher", "unit-identity-or-reuse", reconstruct, unit | {"launcherSha256": changed(unit["launcherSha256"])})
    key = BIN + "app/hello.tests.theorem"
    args = graph.actions[key][0]["arguments"]
    refuse("removed-tests-flag", "unsupported-theorem", launcher.script, template, [a for a in args if a != "--tests"], 1)
    refuse("extra-theorem-flag", "unsupported-theorem", launcher.script, template, args + ["--only"], 1)
    graph.actions[key].append(graph.actions[key][0])
    refuse("ambiguous-theorem", "ambiguous-graph-action", reconstruct, unit)


    folder = c.link / "dev/1"
    rows = lines(folder / "events.jsonl")
    uid = rows[0]["started"]["uuid"]
    process = c.events[focus["eventId"]]
    root, progress, sequence = commands.common(rows, focus, process, "run", uid)
    need(root == c.root, "test-workspace")

    def build_events(items):
        commands.common(items, focus, process, "run", uid)

    copy = deepcopy(rows)
    copy[0]["started"]["serverPid"] = str(process["pid"] + 1)
    refuse("wrong-bazel-server", "bep-session", build_events, copy)
    copy = deepcopy(rows)
    copy[0]["started"]["workingDirectory"] += "/other"
    refuse("wrong-command-root", "bep-session", build_events, copy)
    copy = deepcopy(rows)
    commands.singleton(copy, "finished")["overallSuccess"] = False
    refuse("unsuccessful-build", "bep-session", build_events, copy)
    copy = deepcopy(rows)
    copy.insert(-1, copy[-2])
    refuse("duplicate-exec-request", "bep-reachability", build_events, copy)
    refuse("missing-exec-request", "bep-uncovered", build_events, rows[:-2] + rows[-1:])

    def post(items):
        commands.postbuild(items, [next(iter(v["id"])) for v in items], focus, root, 1, c.scripts[1], uid)

    copy = deepcopy(rows)
    copy[-2], copy[-5] = copy[-5], copy[-2]
    refuse("premature-exec", "post-build-order", post, copy)
    copy = deepcopy(rows)
    commands.singleton(copy, "configured")["targetKind"] = "test rule"
    refuse("foreign-target-kind", "configured-rule", post, copy)
    copy = deepcopy(rows)
    commands.singleton(copy, "completed")["success"] = False
    refuse("failed-target", "completed-output", post, copy)
    for field in ("digest", "length", "uri"):
        copy = deepcopy(rows)
        commands.singleton(copy, "namedSetOfFiles")["files"][0][field] += "0"
        refuse("different-output-" + field, "launcher-bytes", post, copy)
    copy = deepcopy(rows)
    commands.singleton(copy, "optionsParsed")["explicitCmdLine"].append("--jobs=8")
    refuse("changed-job-count", "command-profile", post, copy)
    copy = deepcopy(rows)
    target = one((x for x in copy if x["id"] == {"structuredCommandLine": {"commandLineLabel": "canonical"}}),
                 "test-canonical")
    target["structuredCommandLine"]["sections"][-1]["chunkList"]["chunk"] = ["//app:hello.dev"]
    refuse("wrong-canonical-residual", "command-profile", post, copy)
    for field, value in (("shouldExec", False), ("workingDirectory", commands.b64(c.root)),
                         ("environmentVariable", []), ("environmentVariableToClear", []),
                         ("argv", commands.singleton(rows, "execRequest")["argv"] + [commands.b64("--only")])):
        copy = deepcopy(rows)
        commands.singleton(copy, "execRequest")[field] = value
        refuse("exec-" + field, "post-build-exec-request", post, copy)
    log = raw(folder / "launch.log").decode()
    stdout = raw(folder / "stdout")
    refuse("injected-stderr", "launch-stderr", commands.progress_log, rows, 1, uid, progress, log + "\n", stdout)
    refuse("injected-progress", "launch-stderr", commands.progress_log, rows, 1, uid, progress + "\n", log, stdout)
    refuse("production-stdout", "trial-stdout", commands.progress_log, rows, 1, uid, progress, log, stdout + b"PROVED\n")
    copy = deepcopy(rows)
    commands.singleton(copy, "buildMetrics")["actionSummary"]["runnerCount"][0]["count"] += 1
    refuse("extra-executed-action", "runner-counts", commands.progress_log, copy, 1, uid, progress, log, stdout)
    return dict(format="proven.diagnostic-tests.v1", enrollmentSha256=c.pin, reportCanonicalSha256=identity(report),
                originalObserverExit=6, decisionsIssued=0, approval=False, ciCredit=False,
                positive="CONSISTENT_WITH_NATIVE_TRIAL", negativeCount=len(cases), negatives=cases)

