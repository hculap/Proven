"""Compact authenticated engineering results. Does not confer release authority."""

import hashlib
import json
import sys
from pathlib import Path


def load(file):
    return json.loads(file.read_bytes())


def sha(file):
    with file.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def require(value):
    if not value:
        raise ValueError("unrelated or incomplete engineering observation")


def record(root):
    run = load(root / "run.json")
    jobs = load(root / "jobs.json")["jobs"]
    artifacts = load(root / "artifacts.json")["artifacts"]
    reviewed = {
        50874850794: (
            "22865b93cfcd8581a2d5f2508bd8713dd71df8f7",
            "12b6335d7331775f4ab22aeffd2e98461e801b5b",
        ),
        50883023610: (
            "5c36cd4c3173b9b4a309d54845d3c56b904eabbf",
            "a5bf7fa756cccee7e827ef1ac05725ed32321117",
        ),
    }
    controller, source = reviewed[run["id"]]
    require(
        run["run_attempt"] == 1
        and run["conclusion"] == "failure"
        and run["head_sha"] == controller
        and len(jobs) == len(artifacts) == 2
    )
    result = {
        "controller": run["head_sha"],
        "run": run["id"],
        "signed": False,
        "releaseCredit": False,
        "suites": {},
    }
    for suite in ("endpoint", "domain"):
        name = "rehearsal-" + suite
        [job] = [row for row in jobs if row["name"] == "observe (" + suite + ")"]
        [artifact] = [row for row in artifacts if row["name"] == name + "-1"]
        base = root / name
        top = base / "iteration"
        evidence = top / "evidence"
        observed = evidence / "result"
        lock = evidence / "sdk.lock.json"
        project = load(evidence / "controls/plan.json")
        raw = load(observed / "session.json")
        guest = load(evidence / "guest/process.json")
        require(
            job["conclusion"] == "failure"
            and artifact["digest"] == "sha256:" + sha(root / (name + ".zip"))
            and project["residentWatcher"] is True
            and project["session"] == f"gh-{run['id']}-1"
            and project["sdkLockSha256"] == sha(lock)
            and project["revision"] == source
            and project["cliSha256"] == load(evidence / "manifest.json")["cliSha256"]
            and load(evidence / "before.json") == load(evidence / "after.json")
        )
        entry = {
            "job": job["id"],
            "artifact": artifact["id"],
            "zip": artifact["digest"],
            "tarZstSha256": sha(root / (name + ".tar.zst")),
            "checksumsSha256": sha(base / "iteration.sha256"),
            "source": project["revision"],
            "cliSha256": project["cliSha256"],
            "sdkLockSha256": sha(lock),
            "manifestSha256": sha(evidence / "manifest.json"),
            "planSha256": sha(evidence / "controls/plan.json"),
            "eventsSha256": sha(observed / "events.jsonl"),
            "sessionSha256": sha(observed / "session.json"),
            "status": raw["status"],
            "guestExit": guest["exit"],
        }
        samples = {
            path.name.split(".")[0]: load(path)["window"]
            for path in observed.glob("*.window.json")
        }
        if suite == "domain" or run["id"] == 50883023610:
            reader = evidence / "audit/stdout"
            require(
                sha(reader) == sha(base / "run-audit-1/audit.json")
                and raw["status"] == "OVER_BUDGET"
                and guest["exit"] == 5
            )
            entry["auditSha256"] = sha(reader)
            entry["applianceSha256"] = sha(evidence / "appliance.json")
            data = load(reader)["suites"][suite]
            entry["windows"] = data["windows"]
            require(len(entry["windows"]) == len(samples) == 4)
            for window in entry["windows"]:
                expected = samples[window["view"]]
                require(all(window[k] == v for k, v in expected.items()))
            if run["id"] == 50883023610:
                report = observed / "watch/generation-3.output"
                row = load(report)
                require(
                    [w["view"] for w in entry["windows"]] == ["baseline", "edited", "broken", "repair"]
                    and [w["result"] for w in entry["windows"]]
                    == ["STARTING", "RELOADED", "RELOAD_FAILED", "RELOADED"]
                    and row["result"] == "RELOAD_FAILED"
                    and row["exit"] == 4 and row["elf"] is None
                    and row["diagnostics"][0]["code"] == "OPEN_GOAL"
                    and row["runId"] == entry["windows"][2]["runId"]
                )
                entry["refusal"] = {
                    "diagnostic": "OPEN_GOAL",
                    "outputSha256": sha(report),
                    "exit": row["exit"],
                    "runId": row["runId"],
                }
        else:
            report = observed / "watch/generation-3.output"
            row = load(report)
            require(
                set(samples) == {"baseline", "edited"}
                and raw["status"] == "FAILED"
                and guest["exit"] == row["exit"] == 6
                and row["result"] == "RELOAD_FAILED"
                and row["elf"] is None
                and row["diagnostics"][0]["code"] == "BUILD_FAILURE"
                and not (evidence / "audit/stdout").exists()
            )
            entry["windows"] = [samples[k] for k in ("baseline", "edited")]
            link = top / "state/guest/my-api/out" / row["runId"] / "build/link"
            entry["incomplete"] = {
                "runId": row["runId"],
                "result": row["result"],
                "exit": row["exit"],
                "diagnostic": row["diagnostics"][0]["code"],
                "outputSha256": sha(report),
                "link": {
                    k: sha(link / k)
                    for k in (
                        "program/launch.log",
                        "program/events.jsonl",
                        "program/spawns.json",
                        "program.json",
                        "inputs.json",
                    )
                },
            }
        for row in entry["windows"]:
            require(
                row["elapsedNs"] == row["stopNs"] - row["startNs"] > 0
                and row["warm"] == row["missed"] == (row["view"] != "baseline")
                and (not row["warm"] or row["elapsedNs"] >= row["ceilingExclusiveNs"])
            )
        result["suites"][suite] = entry
    return result


if __name__ == "__main__":
    print(json.dumps(record(Path(sys.argv[1])), indent=2, sort_keys=True))
