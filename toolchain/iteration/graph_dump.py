"""Observe a local after-build dump. No replay or acceptance authority.

Each build still has a full targeted query. Presence of an additional file
does not establish coverage, equivalence, or eligibility for product use.
"""

import os
from pathlib import Path

import hostcost as h
from probes import digest, edit, parse, require, sha

SAMPLES = tuple((name, True, False) for name in ("plain1", "dump1", "dump2", "plain2"))
ENABLED = {"cold", "dump1", "dump2", "dump2-baseline", "broken", "repair"}
DISABLED = {"plain1", "plain2", "dump1-baseline", "plain2-baseline"}
FORMAT = "experimental_aquery_dump_after_build_format"
OUTPUT = "experimental_aquery_dump_after_build_output_file"


def flags(folder):
    require(folder.parent == Path("/result") and folder.name in ENABLED | DISABLED,
            "unregistered build")
    require(not os.path.lexists(folder), "reused graph output directory")
    if folder.name in DISABLED:
        return []
    return ["--" + FORMAT + "=proto", "--" + OUTPUT + "=" + str(folder / "analysis.pb")]


def inspect(folder, key, command, failed):
    enabled = folder.name in ENABLED
    require(folder.name in ENABLED | DISABLED and (folder.name == "broken") is failed,
            "unknown dump disposition")
    rows = [parse(line) for line in (folder / "events.jsonl").read_bytes().splitlines()]
    [start] = [row["started"] for row in rows if "started" in row]
    [finish] = [row["finished"] for row in rows if "finished" in row]
    [canonical] = [
        row["structuredCommandLine"]
        for row in rows if row.get("structuredCommandLine", {}).get("commandLineLabel") == "canonical"
    ]
    sections = h.unique((s["sectionLabel"], s) for s in canonical["sections"])
    opts = {}
    for arg in sections["command options"]["optionList"]["option"]:
        opts.setdefault(arg["optionName"], []).append(arg.get("optionValue", ""))
    path = folder / "analysis.pb"
    expected = {FORMAT: ["proto"], OUTPUT: [str(path)]} if enabled else {}
    require(
        start["uuid"] == key and start["command"] == "build"
        and start["buildToolVersion"] == "9.3.1"
        and start["workspaceDirectory"] == command["cwd"] == start["workingDirectory"]
        and sections["residual"]["chunkList"]["chunk"] == ["//app:hello"]
        and {k: v for k, v in opts.items() if "aquery_dump" in k} == expected
        and set(opts["define"]) == {"checked=off"}
        and opts["lockfile_mode"] == ["error"]
        and opts["repository_disable_download"] == ["1"]
        and opts["sandbox_default_allow_network"] == ["false"]
        and opts["incompatible_strict_action_env"] == ["1"]
        and opts["spawn_strategy"] == ["sandboxed"] and opts["disk_cache"] == ["/work/cache"]
        and not {"remote_cache", "remote_executor", "output_groups"}.intersection(opts)
        and opts["invocation_id"] == [key] and opts["build_event_json_file"] == [str(folder / "events.jsonl")]
        and opts["execution_log_json_file"] == [str(folder / "spawns.json")]
        and bool(finish.get("overallSuccess", False)) is not failed
        and finish["exitCode"].get("code", 0) == command["exit"] == int(failed),
        "changed dump options or outcome",
    )
    present = os.path.lexists(path)
    if present:
        require(enabled and path.resolve(strict=True) == path and path.is_file()
                and path.stat().st_nlink == 1 and 0 < path.stat().st_size <= 64 << 20,
                "unexpected or indirect graph")
    return {"requested": enabled, "bytes": path.stat().st_size if present else 0,
            "sha256": sha(path) if present else None, "releaseCredit": False,
            "pid": int(start["serverPid"]), "uuid": key}


def reject_then_repair(p, origin):
    import chain

    app = p.MODULE / "app"
    before = p.files(app)
    proof = "proofs/Lib.antt"
    original = (p.APP / proof).read_text()
    control = parse((p.INPUT / "edit.json").read_bytes())
    edit(p.APP, control["broken"])
    saved = h.now()
    p.generate("broken-input")
    source = p.files(app)
    chain.check_hole(before, source)
    require(digest(p.files(p.MODULE / "runtime")) == h.RUNTIME_SOURCES, "changed runtime")
    chain.rebase_index("broken")
    query = h.invoke(p, "broken-graph", "aquery", False, True, False)
    graph = p.RESULT / "broken-graph/program.json"
    actions, _ = h.plan(graph.read_bytes())
    failed = h.invoke(p, "broken", "build", False, True, False)
    require(query["pid"] == failed["pid"] == origin["server"]["pid"] and p.files(app) == source,
            "changed server or failed view")
    chain.refusal(p.RESULT / "broken", actions, source, origin["runtime"])
    p.record(p.RESULT / "broken/window.json", {
        "savedNs": saved, "completedNs": h.now(), "sources": source,
        "graphSha256": sha(graph), "query": query, "dump": failed, "releaseCredit": False,
    })
    edit(p.APP, {proof: {"before": sha(p.APP / proof), "text": original}})
    saved = h.now()
    p.generate("repair-input")
    h.measure(p, "repair", "repair-input", saved, h.EDITED, True, False, origin)
    for name in sorted(ENABLED | DISABLED):
        item = parse((p.RESULT / name / "dump.json").read_bytes())
        require(bool(item["bytes"]) == (name in ENABLED), "missing requested local dump " + name)
