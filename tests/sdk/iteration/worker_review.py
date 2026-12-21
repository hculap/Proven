"""Independently join queued, running and terminal observations to the same worker."""

from pathlib import Path
from types import SimpleNamespace

import proofs
from authorizations import REPO, once, step, transcript
from cache_log import launcher, private_path, terminal
from incremental import attempt, runtime_origins, unit_cache
from limits import outcome
from policies import Installed
from private_jobs import publication, request_roster, terminal_roster
from probes import require, sha
from subjects import APP, SDK, direct, identity, local, read, sub, token


def diagnostic_key(subject, generated):
    project = identity(
        [str(APP), subject.name, "general-v1", subject.bundle, subject.revision]
    )
    app = sub(generated, "app/")
    return identity(
        [
            "proven.incremental.v1",
            project,
            [str(SDK), subject.lock],
            subject.cli,
            subject.publication,
            sub(subject.bundle, "runtime/"),
            app["BUILD.bazel"],
            sorted(app),
        ]
    )


def development(run, subject, state, generated, seen):
    source = {"app": sub(generated, "app/"), "runtime": sub(subject.bundle, "runtime/")}
    inputs = identity(state["inputs"])
    request = read(direct(run, "check/request.json"))
    root = Path(request["root"])
    once(seen, str(root))
    require(
        root.parent.parent == private_path(subject, False)
        and token(root.parent.name)
        and root.name == "module"
        and request
        == {
            "runId": run.name,
            "revision": subject.revision,
            "project": subject.name,
            "profile": "general-v1",
            "name": subject.publication,
            "before": inputs,
            "generated": identity(generated),
            "source": identity(source),
            "root": str(root),
            "link": str(APP / "out" / run.name / "check/link"),
            "compiler": subject.compiler,
            "cache": proofs.PIN["cacheSha256"],
        }
        and read(direct(run, "check/link/inputs.json")) == source
        and read(direct(run, "check/after.json"))
        == {"runId": run.name, "inputs": inputs, "source": identity(source)},
        "different incremental worker source or request",
    )
    rc = (REPO / ".bazelrc").read_bytes() + (
        "common --repo_env=CC=/sdk/bin/cc\ncommon --repository_cache=/sdk/lib/repos\n"
        f"common --repo_contents_cache={root.parent}/home/repos\ncommon --repository_disable_download\n"
    ).encode()
    require(
        direct(run, "check/.bazelrc").read_bytes() == rc
        and all(
            sha(direct(run, "check/" + p)) == sha(REPO / p)
            for p in (".bazelversion", "MODULE.bazel.lock")
        )
        and direct(run, "check/MODULE.bazel").read_bytes()
        == (REPO / "MODULE.bazel")
        .read_bytes()
        .replace(b"upstream/rattle", b"/sdk/lib/upstream/rattle"),
        "different development build rules",
    )


def trials(measured, subject, app, links, seen):
    """Diagnostic evidence cannot serve as a published proof."""
    previous = {}
    root = private_path(subject, False) / "development"
    last_key = None
    label = subject.publication
    for key, job in measured["jobs"].items():
        run = local(app, "out/" + key)
        state = read(direct(run, "state.json"))
        generated = state["generated"]
        development(run, subject, state, generated, seen)
        receipt = read(
            direct(run, "check/incremental.json"), job["final"]["incremental"]["sha256"]
        )
        cache = diagnostic_key(subject, generated)
        cold = job["view"] == "baseline"
        bad = job["view"] == "broken"
        require(
            receipt["format"] == "proven.incremental.v1"
            and receipt["runId"] == key
            and receipt["sourceSha256"] == subject.source_id(job["view"])
            and receipt["cliSha256"] == subject.cli
            and receipt["sdkSha256"] == subject.lock
            and receipt["compilerSha256"] == subject.compiler
            and receipt["complete"] is False
            and receipt["strict"] is False
            and receipt["cacheKey"] == cache
            and (cold or cache == last_key)
            and receipt["mode"] == ("COLD" if cold else "WARM")
            and receipt["missReason"] == ("EMPTY" if cold else None)
            and receipt["originRunId"]
            == (None if cold else previous[label + ".dev"][0]),
            "foreign, stale or verdict-bearing diagnostic",
        )
        trial = read(direct(run, "background/trial.json"))
        units = receipt["units"]
        attempts = trial["attempts"] + trial.get("validationAttempts", [])
        labels = ["//app:" + label + ".dev"] + (
            [] if bad else ["//app:" + label + ".tests.dev"]
        )
        require(
            trial == read(direct(run, "check/link/development.json"))
            and trial["only"] is None
            and trial["status"] == ("OPEN" if bad else "PASSED")
            and bool(trial["diagnostics"]) == bad
            and len(attempts) == len(labels)
            and [r["target"] for r in units] == labels,
            "partial or different worker trial",
        )
        links[key]["diagnostic"] = {
            "receipt": sha(direct(run, "check/incremental.json")),
            "targets": [],
        }
        detail = links[key]["diagnostic"]
        if cold:
            detail["origins"] = runtime_origins(
                run,
                units,
                SimpleNamespace(
                    plan={"cacheContents": subject.upstream},
                    bundle=subject.bundle,
                    compiler=subject.compiler,
                ),
            )
        for index, (item, unit) in enumerate(zip(attempts, units, strict=True)):
            name = unit["target"].removeprefix("//app:")
            origin, old = previous.get(name, (None, None))
            require(
                cold == (old is None) and unit["originRunId"] == origin,
                "wrong target provenance",
            )
            launcher(unit, generated, old, subject.compiler)
            unit_cache(unit, generated, old)
            if cold:
                require(
                    not unit["observedModules"] and not unit["rebuiltModules"],
                    "invented cold hit",
                )
            observed = attempt(
                run,
                index,
                item,
                unit,
                receipt["mode"],
                False,
                bad,
                (
                    job["final"]["startedAtMs"] / 1000,
                    (job["final"]["finishedAtMs"] + 1) / 1000,
                ),
                seen,
                root / cache / "data",
            )
            detail["targets"].append(observed)
            previous[name] = (key, unit)
        last_key = cache
    links[key]["diagnostic"]["seal"] = terminal(
        app.parents[1], root / last_key, last_key, previous
    )


def records(measured, app, raw, subject, links, seen):
    """All status calls consume a display challenge. Launch and proof consume separate gates."""
    root = local(
        app.parents[1], private_path(subject, False).relative_to("/work").as_posix()
    )
    jobs = measured["jobs"]
    calls = [r for link in links.values() for r in link["gates"]]
    if jobs:
        path = local(root, "background")
        owner = identity([str(APP), subject.name, "general-v1"])
        terminal_roster(path, jobs, owner)
        latest = {}
        for key, item in jobs.items():
            view = item["view"]
            snapshot = subject.source_id(view)
            expected = outcome("background", view)
            record = read(direct(path, key + ".json"))
            require(
                record["owner"] == owner
                and record["authority"] == subject.lock
                and record["challenge"] is None
                and record["result"] == expected
                and record["phase"] == "DONE"
                and record["latestAtSubmission"] == latest.get(snapshot)
                and record["jobId"] == key
                and record["workerStart"] > 0
                and (record["verdict"] is not None) == (expected == "PROVED")
                and all(
                    record[k] == v
                    for k, v in item["final"].items()
                    if k not in ("format", "activePublication")
                ),
                "unrelated or unfinished worker",
            )
            if expected == "PROVED":
                latest[snapshot] = key
            links[key]["closedJobSha256"] = sha(direct(path, key + ".json"))
        policies = {}
        for frame in measured["frames"]:
            name = frame["file"].split("/")[0]
            doc = read(direct(raw, frame["file"]), frame["sha256"])
            publication(doc)
            key = token(doc["runId"])
            view = jobs[key]["view"]
            request = doc["data"]["request"]
            require(
                doc["snapshot"] == subject.source_id(view), "different job snapshot"
            )
            if name == view:
                gate = links[key]["gates"][0]
                require(gate["request"] == int(request), "wrong submitted challenge")
            else:
                once(seen, token(doc["invocationId"]))
                if view not in policies:
                    policies[view] = Installed(subject, view)
                policy = policies[view]
                command = 'Background { action: Status("' + key + '") }'
                expected = step(
                    policy,
                    policy.scope(key),
                    "prove",
                    command,
                    "read",
                    doc["invocationId"],
                )
                gate = transcript(
                    local(root, "checker/requests/" + request), policy, expected, seen
                )
                links[key].setdefault("privateCalls", []).append(
                    {**gate, "frame": frame["file"]}
                )
                calls.append(gate)
            require(
                frame["launchUtcNs"] // 1000
                <= gate["timeMicros"]
                <= frame["receivedUtcNs"] // 1000,
                "checker outside background status interval",
            )
        trials(measured, subject, app, links, seen)
    return request_roster(local(root, "checker/requests"), calls)
