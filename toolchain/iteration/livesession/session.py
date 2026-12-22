"""Time full Hello proofs in one long-lived Bazel server. An engineering measurement only.

The signed CLI first proves two sources in the ordinary way. That gives the
generated programs and a baseline from the same machine. The probe then runs
the same Bazel commands without --batch in one private workspace. Before each
build it takes away all earlier outputs of the application, or of the
application and the runtime, and restores the action index of the SDK. Every
action that has to run is therefore a fresh one. Nothing here is audited or
published, and no result counts as a verdict.
"""

import json
import os
import shutil
import signal
import subprocess
import sys
import time
from datetime import datetime
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "sdkread"))

from probe import passes, roster

TARGETS = ("@rattle//library/std", "@rattle//bazel:checked_linux_logic")


def replies(raw):
    decoder, rows, at = json.JSONDecoder(), [], 0
    while at < len(raw):
        if raw[at].isspace():
            at += 1
            continue
        row, at = decoder.raw_decode(raw, at)
        rows.append(row)
    return rows


def place(source, target):
    """Replace a directory by a private copy with writable files and folders."""
    if target.exists():
        shutil.rmtree(target)
    shutil.copytree(source, target)
    subprocess.run(["chmod", "-R", "u+w", str(target)], check=True)


class Probe:
    def __init__(self, sdk, work, output, sample):
        self.sdk, self.work, self.output = sdk, work, output
        self.sample = json.loads(sample.read_text())
        self.root = work / "session"
        self.module = self.root / "module"
        self.cache = self.root / "upstream-cache"
        self.trees = {}
        cas = str(sdk / "lib/upstream-cache/cas") + "/"
        self.used = [row for row in roster(sdk) if not row[1].startswith(cas)]
        self.result = {
            "format": "proven.live-session-probe.v1",
            "releaseCredit": False,
            "cpus": os.cpu_count(),
            "usedBytes": sum(size for size, _ in self.used),
            "cold": [],
            "steps": [],
        }

    def save(self):
        (self.output / "session.json").write_text(json.dumps(self.result, indent=1))

    def cold(self, view):
        """The ordinary signed path, which starts from nothing each time."""
        app = self.work / "my-api"
        command = [str(self.sdk / "bin/proven")]
        env = {"HOME": str(self.work / "home"), "PATH": "/usr/bin:/bin", "TZ": "UTC"}
        env |= {"LANG": "C.UTF-8", "LC_ALL": "C.UTF-8"}
        if not app.exists():
            subprocess.run(
                [*command, "new", "my-api"], cwd=self.work, env=env, check=True
            )
        if view == "restored":
            for name, row in self.sample["edit"].items():
                (app / name).write_text(row["text"])
        begin = time.monotonic()
        done = subprocess.run(
            [*command, "build", "--strict", "--json"],
            cwd=app,
            env=env,
            capture_output=True,
            check=False,
        )
        elapsed = time.monotonic() - begin
        reply = json.loads(done.stdout)
        print(f"cold {view:10} {elapsed:7.1f} s  exit {done.returncode}", flush=True)
        assert done.returncode == 0 and reply["proof"] == "PROVED", reply
        run = app / "out" / reply["runId"]
        self.trees[view] = run / "generated/app"
        self.settings = run / "build"
        metrics = {
            path.name.removesuffix(".metrics.json"): json.loads(path.read_text())
            for path in run.glob("build/link/**/*.metrics.json")
        }
        self.result["cold"].append(
            {"view": view, "seconds": elapsed, "metrics": metrics}
        )
        self.save()

    def prepare(self):
        self.module.mkdir(parents=True)
        (self.root / "home").mkdir()
        place(self.sdk / "share/runtime", self.module / "runtime")
        for name in ("MODULE.bazel", "MODULE.bazel.lock", ".bazelversion"):
            shutil.copyfile(self.settings / name, self.module / name)
        lines = (self.settings / ".bazelrc").read_text().splitlines()
        repos = "common --repo_contents_cache="
        lines = [
            f"{repos}{self.root}/home/repos" if line.startswith(repos) else line
            for line in lines
        ]
        (self.module / ".bazelrc").write_text("\n".join(lines) + "\n")
        broken = self.work / "broken"
        place(self.trees["restored"], broken)
        file = "proofs/Lib.antt"
        # The generator appends its own lemmas to the reviewed proofs.
        reviewed = (self.work / "my-api" / file).read_text()
        generated = (broken / file).read_text()
        assert generated.startswith(reviewed)
        text = self.sample["broken"][file]["text"]
        (broken / file).write_text(text + generated.removeprefix(reviewed))
        self.trees["broken"] = broken
        begin = time.monotonic()
        place(self.sdk / "lib/upstream-cache", self.cache)
        self.result["copySeconds"] = time.monotonic() - begin

    def bazel(self, name, mode, targets, stop=None):
        folder = self.output / name
        folder.mkdir()
        argv = ["bazel", "--nosystem_rc", "--nohome_rc", "--max_idle_secs=900", mode]
        if mode != "shutdown":
            argv += ["--define", "checked=off", "--lockfile_mode=error", "--jobs=4"]
            argv.append(f"--disk_cache={self.cache}")
        if mode == "aquery":
            argv += ["--include_commandline", "--include_param_files"]
            argv += ["--output=jsonproto", *targets]
        elif mode == "build":
            argv.append(f"--execution_log_json_file={folder}/spawns.json")
            argv.append(f"--build_event_json_file={folder}/events.jsonl")
            argv += targets
        env = {"HOME": str(self.root / "home"), "PATH": f"{self.sdk}/bin:/usr/bin:/bin"}
        env |= {"LANG": "C.UTF-8", "LC_ALL": "C.UTF-8", "TZ": "UTC"}
        begin, utc = time.monotonic(), time.time()
        with (folder / "log").open("wb") as log, (folder / "stdout").open("wb") as out:
            child = subprocess.Popen(
                argv,
                executable=self.sdk / "bin/bazel",
                cwd=self.module,
                env=env,
                stdin=subprocess.DEVNULL,
                stdout=out,
                stderr=log,
                process_group=0,
            )
            stopping = None
            try:
                child.wait(stop)
            except subprocess.TimeoutExpired:
                asked = time.monotonic()
                os.killpg(child.pid, signal.SIGINT)
                child.wait(60)
                stopping = time.monotonic() - asked
        row = {"seconds": time.monotonic() - begin, "exit": child.returncode}
        if stopping is not None:
            row["stopSeconds"] = stopping
        if mode == "build":
            row |= self.actions(folder, utc)
        else:
            row["bytes"] = (folder / "stdout").stat().st_size
        (folder / "stdout").unlink()
        return row

    def actions(self, folder, utc):
        rows = []
        log = folder / "spawns.json"
        for spawn in replies(log.read_text()) if log.exists() else []:
            metrics = spawn.get("metrics", {})
            start = metrics.get("startTime")
            if start:
                start = round(datetime.fromisoformat(start).timestamp() - utc, 3)
            rows.append(
                {
                    "action": f"{spawn['mnemonic']} {spawn['targetLabel']}",
                    "runner": spawn.get("runner"),
                    "cacheHit": spawn.get("cacheHit"),
                    "exit": spawn.get("exitCode", 0),
                    "start": start,
                    "time": metrics.get("totalTime"),
                }
            )
        log.unlink(missing_ok=True)
        summary = None
        events = folder / "events.jsonl"
        for line in events.read_text().splitlines() if events.exists() else []:
            event = json.loads(line)
            if "buildMetrics" in event:
                summary = event["buildMetrics"].get("actionSummary")
        hits = sum(row["cacheHit"] is True for row in rows)
        if len(rows) > 20:
            rows = []
        return {"hits": hits, "actions": rows, "summary": summary}

    def read(self):
        """One pass over the SDK without the blobs of the library cache."""
        return passes(self.used, 4)

    def memory(self):
        text = Path("/proc/meminfo").read_text().splitlines()[:5]
        kept = {line.split(":")[0]: int(line.split()[1]) // 1024 for line in text}
        for proc in Path("/proc").glob("[0-9]*"):
            try:
                if (proc / "comm").read_text().strip() != "java":
                    continue
                for line in (proc / "status").read_text().splitlines():
                    if line.startswith("VmRSS"):
                        kept["serverMiB"] = int(line.split()[1]) // 1024
            except OSError:
                continue
        return kept

    def step(self, label, view, fresh, stop=None):
        """One proof as a session would run it, apart from the audits."""
        number = len(self.result["steps"])
        begin = time.monotonic()
        row = {"label": label, "view": view, "readBefore": self.read()}
        mark = time.monotonic()
        for package in fresh:
            built = (self.module / "bazel-bin").resolve() / package
            if built.exists():
                trash = self.root / f"trash-{number}-{package}"
                os.rename(built, trash)
                subprocess.run(["chmod", "-R", "u+w", str(trash)], check=True)
        place(self.trees[view], self.module / "app")
        place(self.sdk / "lib/upstream-cache/ac", self.cache / "ac")
        row["replaceSeconds"] = time.monotonic() - mark
        row["aquery"] = self.bazel(
            f"{number:02}-aquery", "aquery", ["deps(//app:hello)"]
        )
        row["build"] = self.bazel(f"{number:02}-build", "build", ["//app:hello"], stop)
        row["readAfter"] = self.read()
        row["seconds"] = time.monotonic() - begin
        row["memoryMiB"] = self.memory()
        self.result["steps"].append(row)
        self.save()
        build = row["build"]
        print(
            f"{label:34} {row['seconds']:6.1f} s = read {row['readBefore']:.1f}"
            f" + aquery {row['aquery']['seconds']:.1f} + build {build['seconds']:.1f}"
            f" + read {row['readAfter']:.1f}; exit {build['exit']},"
            f" {len(build['actions'])} actions, {build['hits']} hits",
            flush=True,
        )
        for action in build["actions"]:
            print(
                f"    {action['start']:7.2f} {action['time']:>9} {action['action']}",
                flush=True,
            )

    def main(self):
        self.cold("starter")
        self.cold("restored")
        self.prepare()
        begin = time.monotonic()
        place(self.trees["starter"], self.module / "app")
        row = {"copy": self.result["copySeconds"]}
        row["aquery"] = self.bazel("open-aquery", "aquery", ["deps(//app:hello)"])
        row["library"] = self.bazel("open-library", "build", list(TARGETS))
        row["build"] = self.bazel("open-build", "build", ["//app:hello"])
        row["seconds"] = time.monotonic() - begin
        row["memoryMiB"] = self.memory()
        self.result["open"] = row
        self.save()
        print(
            "open",
            {
                k: v["seconds"]
                for k, v in row.items()
                if isinstance(v, dict) and "seconds" in v
            },
            flush=True,
        )
        both, app = ("app", "runtime"), ("app",)
        self.step("all actions", "restored", both)
        self.step("all actions", "starter", both)
        self.step("runtime kept", "restored", app)
        self.step("runtime kept, broken proof", "broken", app)
        self.step("runtime kept, repaired", "restored", app)
        self.step("runtime kept, interrupted", "starter", app, stop=4)
        self.step("runtime kept, after the stop", "restored", app)
        shutil.rmtree(self.cache / "cas")
        self.step("runtime kept, no library blobs", "starter", app)
        self.step("all actions, no library blobs", "restored", both)
        self.result["shutdown"] = self.bazel("close", "shutdown", [])
        self.save()


def main():
    Probe(*(Path(name).resolve() for name in sys.argv[1:])).main()


if __name__ == "__main__":
    main()
