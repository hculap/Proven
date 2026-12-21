"""Check installed diagnostic evidence for one independently issued T13 snapshot.

A filtered predecessor can supply a private launcher, never full-check credit.
The strict execution and publication checks are separate. No cache-hit counts
or module invalidation claims are inferred from these launcher records.
"""

import re
from pathlib import Path

from toolchain.trials.judge.records import (
    checksum,
    digest,
    direct,
    encode,
    read,
    require,
    sha,
    sub,
)

FORMAT = "proven.incremental.v1"
TARGETS = ("inventory.dev", "inventory.tests.dev")
RUN = re.compile(r"p-[0-9a-f]{32}")
UUID = re.compile(r"[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}")


def pin(value):
    return digest(encode(value))


def filtered(argv):
    """Recognize only a predecessor. The accepted full command grammar is unchanged."""
    args = [v for v in argv if v != "--json"]
    if len(args) == 3 and args[:2] == ["check", "--only"]:
        return args[2]
    return None


def history(grant, sdk, source, strict, manifest):
    # The original archive reader already hashed every member including
    # private cache bytes. Only retain the seal and diagnostic metadata.
    key = "state/" + Path(grant["private"]).relative_to("/work").as_posix()
    prefix = key.removesuffix("/grant/private") + "/project/out/"
    indexed = sub(manifest, prefix)
    private = sub(manifest, key + "/development/")
    if not private and not any(k.endswith("/check/incremental.json") for k in indexed):
        return None  # Pre-incremental evidence must pass the original Bazel reader.
    inputs = read(strict / "inputs.json")["files"]
    return History(
        grant,
        sdk,
        source,
        inputs,
        read(strict / "build/request.json")["cache"],
        indexed,
        private,
    )


def action(folder, unit, field, index, summary, home, remote, only, warm, seen):
    """Read the actual native invocation and its exit, independently of the summary."""
    # History.launcher binds the exact target before the invocation is checked.
    name = unit["target"].removeprefix("//app:")
    program = name.partition(".")[0]
    local = f"dev/{index}/"
    path = folder / local
    item = read(path / "attempt.json")
    metrics = read(path / "launch.metrics.json")
    cmd = read(path / "launch.command.json")
    uid = item["invocationId"]
    require(
        UUID.fullmatch(uid)
        and uid not in seen
        and encode(summary[field]) == encode([item])
        and item["only"] == only
        and item["timeout"] is item["truncated"] is metrics["timeout"] is False
        and all(
            type(v) is int and v == 0
            for v in (
                item["reported"],
                item["emitted"],
                item["exitCode"],
                metrics["exitCode"],
            )
        )
        and type(metrics["elapsedSeconds"]) in (int, float)
        and metrics["elapsedSeconds"] > 0
        and not item["diagnostics"]
        and item["logRef"] == local + "launch.log"
        and item["stdoutRef"] == local + "stdout"
        and unit["commands"] == ["check/link/" + local + "launch.command.json"]
        and direct(path / "launch.exit").read_bytes() == b"0\n"
        and metrics["logSha256"] == sha(path / "launch.log")
        and metrics["stdoutSha256"] == sha(path / "stdout"),
        "missing, reused or unsuccessful inventory development action",
    )
    seen.add(uid)
    suffix = ["--only", only] if only else []
    given = f", given --only {only}" if only else ""
    require(
        direct(path / "stdout").read_bytes()
        == f"{program} passes its trial{given}. Only a build checks the rest, and gives a verdict.\n".encode(),
        "different diagnostic completion",
    )
    files = [
        "attempt.json",
        "launch.command.json",
        "launch.metrics.json",
        "launch.exit",
        "launch.log",
        "stdout",
    ]
    if not warm:
        args = cmd["argv"]
        tail = [unit["target"]] + (["--", *suffix] if only else [])
        require(
            cmd["executable"] == "/sdk/bin/bazel"
            and args[-len(tail) :] == tail
            and args.count("--invocation_id=" + uid) == 1
            and args.count("--only") == int(only is not None)
            and not (path / "antt.json").exists(),
            "different cold inventory launcher",
        )
        files.extend(("events.jsonl", "spawns.json"))
    else:
        root = remote / name
        trace = read(path / "antt.json")
        require(
            cmd
            == {
                "executable": "/bin/bash",
                "argv": ["/bin/bash", str(root / name), *suffix],
                "cwd": str(root / (name + ".runfiles") / "_main"),
                "timeoutSeconds": 5400,
                "stdinSha256": None,
                "environment": {
                    "HOME": str(home),
                    "PATH": "/usr/bin:/bin",
                    "LANG": "C.UTF-8",
                    "LC_ALL": "C.UTF-8",
                    "TZ": "UTC",
                    "ANTT_CACHE_DEBUG": "1",
                    "RATTLE_DEV_STATE": str(root / "state"),
                },
            }
            and not any((path / x).exists() for x in ("spawns.json", "events.jsonl"))
            and type(trace) is list
            and all(
                line.startswith("antt: cache: ") and "\n" not in line for line in trace
            )
            and direct(path / "launch.log").read_bytes()
            == "".join(line + "\n" for line in trace).encode(),
            "foreign, mixed or unobserved warm inventory launcher",
        )
        files.append("antt.json")
    return {local + f: sha(path / f) for f in files}, metrics["elapsedSeconds"]


class History:
    """Track the most recent executed origin of each target in call order."""

    def __init__(self, grant, sdk, source, inputs, cache, indexed, private):
        self.grant, self.sdk, self.source = grant, sdk, source
        self.indexed, self.private = indexed, private
        self.inputs = inputs
        self.generated = sub(inputs, "generated/")
        app = sub(self.generated, "app/")
        bundle = grant["bundleFiles"]
        runtime = sub(bundle, "runtime/")
        project = pin(
            [grant["application"], "inventory", "extension", bundle, grant["revision"]]
        )
        self.key = pin(
            [
                FORMAT,
                project,
                ["/sdk", sdk["sdkLockSha256"]],
                grant["cliSha256"],
                "inventory",
                runtime,
                app["BUILD.bazel"],
                sorted(app),
            ]
        )
        self.workspace = pin({"app": app, "runtime": runtime})
        self.cache = checksum(cache)
        self.last = {}
        self.runs = set()
        self.seen = set()

    def request(self, run):
        request = read(run / "check/request.json")
        root = Path(request["root"])
        source = self.workspace
        subject = pin(self.inputs)
        require(
            root.name == "module"
            and RUN.fullmatch(root.parent.name)
            and str(root.parent.parent) == self.grant["private"]
            and request
            == {
                "root": str(root),
                "link": f"{self.grant['application']}/out/{run.name}/check/link",
                "name": "inventory",
                "project": "inventory",
                "profile": "extension",
                "revision": self.grant["revision"],
                "runId": run.name,
                "source": source,
                "before": subject,
                "generated": pin(self.generated),
                "compiler": self.sdk["compilerSha256"],
                "cache": self.cache,
            }
            and read(run / "check/after.json")
            == {"runId": run.name, "inputs": subject, "source": source},
            "different diagnostic workspace, compiler or observed inputs",
        )
        return root.parent / "home"

    def launcher(self, name, unit, prior):
        scripts = unit["runfiles"]
        app = sub(self.generated, "app/")
        expected = {
            "app/" + k: v for k, v in app.items() if "_main/app/" + k in scripts
        }
        mandatory = {"app/src/main.rt"} | {
            k for k in self.generated if k.startswith("app/") and k.endswith(".antt")
        }
        if name == TARGETS[1]:
            mandatory.add("app/src/witnesses.rt")
        require(
            unit["target"] == "//app:" + name
            and unit["originRunId"] == (prior[0] if prior else None)
            and unit["before"] == (prior[1]["after"] if prior else {})
            and scripts["rattle+/rattle"] == self.sdk["compilerSha256"]
            and scripts["_main/app/" + name] == checksum(unit["launcherSha256"])
            and mandatory <= expected.keys()
            and expected == unit["inputs"]
            and all(scripts["_main/" + k] == v for k, v in expected.items())
            and all(checksum(h) for h in scripts.values())
            and (not prior or scripts == prior[1]["runfiles"]),
            "different check target, cache origin, inputs or launcher bytes",
        )

    def observe(self, run, state, command, only, reply):
        ids = [TARGETS[0]]
        if only is None or "witnesses-".startswith(only):
            ids = list(TARGETS)
        if only and only.startswith("witnesses-"):
            ids = [TARGETS[1]]
        folder = run / "check/link"
        summary = read(folder / "development.json")
        receipt = read(
            run / "check/incremental.json",
            self.indexed[run.name + "/check/incremental.json"],
        )
        units = receipt["units"]
        warm = receipt["mode"] == "WARM"
        require(
            RUN.fullmatch(run.name)
            and run.name not in self.runs
            and state["runId"] == receipt["runId"] == run.name
            and state["project"] == "inventory"
            and state["profile"] == "extension"
            and state["revision"] == self.grant["revision"]
            and state["inputs"] == state["after"] == self.inputs
            and state["generated"] == self.generated
            and state["sourceId"] == receipt["sourceSha256"] == self.source
            and state["proof"] is None
            and state["verifiedTests"] is state["verifiedMutations"] is False
            and not state["diagnostics"]
            and receipt["format"] == FORMAT
            and receipt["cacheKey"] == self.key
            and receipt["sdkSha256"] == self.sdk["sdkLockSha256"]
            and receipt["cliSha256"] == self.sdk["cliSha256"] == self.grant["cliSha256"]
            and receipt["compilerSha256"] == self.sdk["compilerSha256"]
            and receipt["complete"] is receipt["strict"] is False
            and summary["status"] == "PASSED"
            and summary["phase"] == "trial"
            and summary["only"] == only
            and summary["diagnostics"] == []
            and type(summary["recovered"]) is int
            and summary["recovered"] == 0
            and (len(ids) == 2 or not summary.get("validationAttempts"))
            and [u["target"] for u in units] == ["//app:" + name for name in ids],
            "incomplete, unrelated or verdict-bearing diagnostic",
        )
        if reply is not None:
            require(
                reply["result"] == "CHECKED"
                and reply["freshness"] == "CURRENT"
                and reply["complete"] is False
                and all(
                    reply[k] is None for k in ("proof", "elf", "sha256", "decision")
                )
                and encode(reply["data"]["development"]) == encode(summary),
                "different public diagnostic or false verdict",
            )
        if warm:
            require(
                self.last.keys() >= set(ids)
                and receipt["missReason"] is None
                and receipt["originRunId"] == self.last[ids[0]][0],
                "missing or obsolete diagnostic origin",
            )
        else:
            miss = receipt["missReason"]
            require(
                receipt["mode"] == "COLD"
                and receipt["originRunId"] is None
                and (
                    (miss == "EMPTY" and not self.last)
                    or (
                        miss == "MISSING_UNIT"
                        and self.last
                        and set(ids) - self.last.keys()
                    )
                    or miss == "INTERRUPTED"
                ),
                "unrecognized diagnostic cache mode",
            )
        # A partial or rejected observation must never become an origin.
        last = dict(self.last) if warm else {}
        seen = set(self.seen)
        home = self.request(run)
        data = Path(self.grant["private"]) / "development" / self.key / "data"
        pins = {"development.json": sha(folder / "development.json")}
        elapsed = 0
        for i, (name, unit) in enumerate(zip(ids, units, strict=True)):
            self.launcher(name, unit, last.get(name))
            files, seconds = action(
                folder,
                unit,
                ("attempts", "validationAttempts")[i],
                i,
                summary,
                home,
                data,
                only,
                warm,
                seen,
            )
            elapsed += seconds
            pins.update(files)
            last[name] = (run.name, unit)
        require(
            type(command["elapsedMs"]) is int
            and elapsed * 1000 < command["elapsedMs"] + 1,
            "impossible native check duration",
        )
        self.last = last
        self.seen = seen
        self.runs.add(run.name)
        return pins, {
            "mode": receipt["mode"],
            "cacheKey": self.key,
            "origins": {u["target"]: u["originRunId"] for u in units},
            "files": {
                p: sha(run / p)
                for p in (
                    "check/request.json",
                    "check/after.json",
                    "check/incremental.json",
                )
            },
        }

    def finish(self, slot):
        if not self.last:
            return
        files = sub(self.private, self.key + "/data/")
        seal = read(
            slot / "grant/private/development" / self.key / "seal.json",
            self.private[self.key + "/seal.json"],
        )
        require(
            seal
            == {
                "key": self.key,
                "files": files,
                "origins": {name: v[0] for name, v in self.last.items()},
            },
            "different terminal launcher state",
        )
        for name, (_, unit) in self.last.items():
            current = sub(files, name + "/")
            require(
                current[name] == unit["launcherSha256"]
                and sub(current, name + ".runfiles/") == unit["runfiles"]
                and sub(current, "state/theorem.cache/") == unit["after"],
                "different final launcher, runfiles or native cache",
            )
