"""Rehearse the public SDK workflow or run its exported ELF in another clean guest."""

import argparse
import hashlib
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import time
from pathlib import Path

if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import probes as p
else:
    from . import probes as p


def source_map(root, names):
    return {name: p.sha(p.local(root, name)) for name in names}


def dev_target(root, template, live):
    if "$" in template:
        rel = Path(live["path"]).relative_to(root)
        directory = "" if rel.parent == Path(".") else rel.parent.as_posix() + "/"
        template = template.replace("$live", rel.as_posix()).replace("$dir/", directory)
    return p.local(root, template)


def validate_plan(plan):
    release = plan["release"]
    for field in ("cliSha256", "compilerSha256", "archiveSha256"):
        p.require(re.fullmatch("[a-f0-9]{64}", release[field]), f"bad release {field}")
    p.require(release["revision"] and release["version"], "missing release identity")
    for field in ("buildText", "buildElf", "buildSha256", "proveElf", "runId", "goal"):
        p.require(plan["fields"][field], f"missing {field} selector")
    p.require("elf" in re.compile(plan["fields"]["buildText"]).groupindex, "no elf group in build pattern")
    for field in (
        "devElf",
        "receipt",
        "edit",
        "editedMessage",
        "broken",
        "goal",
        "publications",
        "oas",
        "collisionToken",
    ):
        p.require(plan[field], f"missing {field}")
    p.require(
        plan["refusalTokens"]["receipt"] and plan["refusalTokens"]["devElf"], "missing refusal expectations"
    )


def publications(root, names):
    result = {}
    for rel in names:
        folder = p.local(root, rel)
        for file in folder.rglob("*") if folder.is_dir() else [folder]:
            p.require(not file.is_symlink(), "unsafe distribution link")
            if file.is_file():
                with file.open("rb") as stream:
                    if stream.read(4) == b"\x7fELF":
                        result[file.relative_to(root).as_posix()] = p.sha(file)
    return result


def checked_file(root, text, doc, fields):
    if doc is None:
        match = re.search(fields["buildText"], text)
        p.require(match is not None, "no build path printed")
        value = match["elf"]
    else:
        value = p.pointer(doc, fields["buildElf"])
    rel = Path(value).relative_to(root) if Path(value).is_absolute() else Path(value)
    file = p.local(root, rel.as_posix())
    checksum = p.native(file)
    reported = text if doc is None else p.pointer(doc, fields["buildSha256"])
    p.require(
        re.search(rf"(?<![a-f0-9]){checksum}(?![a-f0-9])", reported.lower()), "published ELF digest mismatch"
    )
    return file, checksum


def json_output(argv, data, live):
    if "--json" not in argv:
        return None
    if live:
        return [p.parse(line) for line in data.removesuffix("\n").split("\n")]
    return p.parse(data)


def stop(proc, graceful):
    try:
        if graceful:
            os.killpg(proc.pid, signal.SIGINT)
            proc.wait(timeout=10)
        else:
            os.killpg(proc.pid, signal.SIGKILL)
            proc.wait(timeout=10)
    except ProcessLookupError:
        proc.wait(timeout=10)
    except subprocess.TimeoutExpired:
        os.killpg(proc.pid, signal.SIGKILL)
        proc.wait(timeout=10)
        raise


class Rehearsal:
    def __init__(self, binary, work, evidence, result, timeout):
        self.binary, self.output, self.result, self.timeout = binary, evidence, result, timeout
        self.work, self.app, self.sources = work, work / "my-api", []
        work.mkdir(mode=0o700)
        for name in ("home", "tmp", "cache"):
            (work / name).mkdir()
        # The operator's guest exposes only ordinary shell utilities here.
        path = f"{binary.parent}:/usr/bin:/bin" if result["mode"] == "exercise" else str(work / "empty")
        self.env = {
            "HOME": str(work / "home"),
            "TMPDIR": str(work / "tmp"),
            "XDG_CACHE_HOME": str(work / "cache"),
            "LANG": "C.UTF-8",
            "LC_ALL": "C.UTF-8",
            "TZ": "UTC",
            "PATH": path,
        }
        result.update(host=p.host(), environment=self.env, initial=p.tree(work), steps=[])

    def serve(self, proc, folder, event, message):
        standalone = self.result["mode"] == "standalone"
        listener = p.await_listener(proc, folder / "stdout", time.monotonic() + self.timeout, standalone)
        event["live"] = listener
        if standalone:
            p.require(listener["sha256"] == self.result["binarySha256"], "unexpected standalone process")
        content, _ = p.exchange(folder, listener["port"], "hello")
        p.require(content == {"message": message}, "unexpected starter response")
        event["firstResponseNs"] = time.monotonic_ns()
        doc, raw = p.exchange(folder, listener["port"], "openapi.json")
        p.validate_oas(doc)
        (folder / "openapi.json").write_bytes(raw)
        event["oasSha256"] = p.sha(folder / "openapi.json")
        event["wire"] = {f.name: p.sha(f) for f in folder.iterdir() if f.suffix in (".request", ".response")}
        live = Path("/proc") / str(listener["pid"])
        p.require(
            p.sha(live / "exe") == listener["sha256"] and p.tracer(live) == 0,
            "process identity changed during requests",
        )
        p.require(proc.poll() is None, "unexpected server stop")
        stop(proc, True)
        p.require(listener["port"] not in p.listeners().values(), "listener still open after shutdown")

    def run(self, name, args, expected=(0,), *, root=False, run_id=None, message=None):
        folder = self.output / name
        folder.mkdir()
        executable = p.native(self.binary)
        p.require(executable == self.result["binarySha256"], "changed installed binary")
        cwd = self.work if root else self.app
        argv = [str(self.binary), *args]
        env = self.env.copy()
        if run_id is not None:
            env["PROVEN_RUN_ID"] = run_id
        inputs = source_map(self.app, self.sources)
        event = {
            "name": name,
            "argv": argv,
            "cwd": str(cwd),
            "envRunId": run_id,
            "expected": list(expected),
            "inputs": inputs,
            "inputsSha256": p.digest(inputs),
        }
        self.result["steps"].append(event)
        event["startNs"] = time.monotonic_ns()
        with (folder / "stdout").open("xb") as out, (folder / "stderr").open("xb") as err:
            proc = subprocess.Popen(
                argv,
                cwd=cwd,
                env=env,
                stdin=subprocess.DEVNULL,
                stdout=out,
                stderr=err,
                start_new_session=True,
            )
            event["pid"] = proc.pid
            try:
                if message is not None:
                    self.serve(proc, folder, event, message)
                else:
                    proc.wait(timeout=self.timeout)
            finally:
                if proc.poll() is None:
                    event["forcedShutdown"] = True
                    stop(proc, False)
                event.update(
                    finishNs=time.monotonic_ns(),
                    status=proc.returncode,
                    stdoutSha256=p.sha(folder / "stdout"),
                    stderrSha256=p.sha(folder / "stderr"),
                )
        p.require(event["status"] in expected, f"{name} returned {event['status']}")
        event["afterInputsSha256"] = p.digest(source_map(self.app, self.sources))
        p.require(event["afterInputsSha256"] == event["inputsSha256"], f"source changed during {name}")
        stdout = (folder / "stdout").read_text()
        # A session can show a preview before it refuses or serves.
        payload = json_output(argv, stdout, args[:1] == ["dev"] and "--help" not in args)
        if "--help" in argv:
            p.require(re.search(rf"\b{args[0]}\b", stdout), "help omitted command")
        if event["status"] and message is None:
            p.require(stdout.strip() or (folder / "stderr").read_bytes().strip(), "missing diagnostic")
        return event, stdout, payload

    def build(self, label, plan, export=False):
        event, text, doc = self.run(label, ["build"] if export else ["build", "--json"])
        file, checksum = checked_file(self.app, text, doc, plan["fields"])
        event.update(elf=str(file), elfSha256=checksum)
        p.require(
            file.relative_to(self.app).as_posix() in publications(self.app, plan["publications"]),
            "published ELF outside watched locations",
        )
        if export:
            shutil.copyfile(file, self.output / "application")
            (self.output / "application").chmod(0o700)
            p.require(p.native(self.output / "application") == checksum, "changed exported ELF")
        return checksum

    def commands(self, plan, oas):
        self.run("check", ["check", "--json"])
        event, _, doc = self.run("prove", ["prove", "--strict", "--json"])
        run_id = p.pointer(doc, plan["fields"]["runId"])
        p.require(isinstance(run_id, str) and run_id.strip(), "missing proof run ID")
        value = Path(p.pointer(doc, plan["fields"]["proveElf"]))
        rel = value.relative_to(self.app) if value.is_absolute() else value
        file = p.local(self.app, rel.as_posix())
        event.update(runId=run_id, elf=str(file), elfSha256=p.native(file))
        self.run("test", ["test", "--run-id", run_id, "--json"])
        self.run("mutate", ["mutate", "--json"], run_id=run_id)
        self.run("openapi", ["openapi", "--json"])
        generated = p.local(self.app, plan["oas"])
        p.require(p.sha(generated) == oas, "generated OAS differs from live OAS")
        self.run("report", ["report", "--strict", "--json"], run_id=run_id)
        for verb in p.COMMANDS:
            for view in ([], ["--json"]):
                suffix = "-json" if view else ""
                self.run("help-" + verb + suffix, [verb, "--help", *view])
            invalid = [] if verb == "new" else ["--only"] if verb == "check" else ["--only", "hello"]
            self.run(
                "usage-" + verb,
                [verb, "--json", *invalid],
                (2,),
                run_id=run_id if verb in ("mutate", "test", "report") else None,
            )

    def collisions(self, plan):
        self.run("new-json", ["new", "second-api", "--json"], root=True)
        other = self.work / "second-api"
        p.require(p.tree(other), "second starter is empty")
        with (other / "preserve").open("xb") as stream:
            stream.write(b"existing directory")
        file = self.work / "occupied"
        with file.open("xb") as stream:
            stream.write(b"existing file")
        before = p.tree(other), p.sha(file), file.stat().st_mode
        for path in (other, file):
            _, text, _ = self.run("collision-" + path.name, ["new", path.name, "--json"], (2, 3), root=True)
            p.require(plan["collisionToken"] and plan["collisionToken"] in text, "missing collision cause")
            p.require(before == (p.tree(other), p.sha(file), file.stat().st_mode), "collision damaged work")

    def exercise(self, plan):
        self.run("new", ["new", "my-api"], root=True)
        starter = p.tree(self.app)
        self.sources = [name for name, (_, checksum) in starter.items() if checksum]
        p.require(self.sources, "empty starter")
        self.result["starter"] = starter
        shutil.copytree(self.app, self.output / "starter")
        p.require(p.tree(self.output / "starter") == starter, "starter copy differs")
        first, _, _ = self.run("dev", ["dev"], (0, -2, 130), message=p.HELLO)
        original = {}
        for key in ("receipt", "devElf"):
            path = dev_target(self.app, plan[key], first["live"])
            original[key] = path.read_bytes()
        p.require(
            hashlib.sha256(original["devElf"]).hexdigest() == first["live"]["sha256"],
            "wrong initial ELF path",
        )
        self.build("build", plan, True)
        self.build("repeat", plan)
        self.commands(plan, first["oasSha256"])
        self.collisions(plan)

        p.require(plan["edit"].keys() <= set(self.sources), "edit outside starter")
        p.edit(self.app, plan["edit"])
        second, _, _ = self.run("edited", ["dev", "--json"], (0, -2, 130), message=plan["editedMessage"])
        p.require(second["inputsSha256"] != first["inputsSha256"], "edit had no effect")
        p.require(
            second["live"]["sha256"] == p.sha(dev_target(self.app, plan["devElf"], second["live"])),
            "wrong edited ELF path",
        )
        for key in ("receipt", "devElf"):
            path = dev_target(self.app, plan[key], second["live"])
            current = path.read_bytes()
            p.require(current != original[key], f"{key} unchanged after edit")
            p.replace(path, original[key])
            try:
                event, text, _ = self.run("stale-" + key, ["dev", "--json"], (3,))
                event["substitution"] = {
                    "path": path.relative_to(self.app).as_posix(),
                    "before": hashlib.sha256(current).hexdigest(),
                    "after": hashlib.sha256(original[key]).hexdigest(),
                }
                reason = plan["refusalTokens"][key]
                p.require(reason and reason in text, "wrong stale-artifact diagnostic")
            finally:
                p.replace(dev_target(self.app, plan[key], second["live"]), current)
        self.build("repaired", plan)
        before = publications(self.app, plan["publications"])
        p.require(plan["broken"].keys() <= set(self.sources), "proof edit outside starter")
        p.edit(self.app, plan["broken"])
        event, _, failure = self.run("broken", ["build", "--json"], (4,))
        goal = p.pointer(failure, plan["fields"]["goal"])
        p.require(goal and goal == plan["goal"], "incorrectly attributed proof refusal")
        after = publications(self.app, plan["publications"])
        event.update(before=before, after=after, goal=goal)
        p.require(after.items() <= before.items(), "new or replaced ELF after rejected proof")
        steps = {step["name"]: step for step in self.result["steps"]}
        self.result["timingsNs"] = {
            "newThroughFirstResponse": first["firstResponseNs"] - steps["new"]["startNs"],
            "editedDevThroughResponse": second["firstResponseNs"] - second["startNs"],
            **{
                name: steps[name]["finishNs"] - steps[name]["startNs"]
                for name in ("build", "repeat", "prove", "repaired")
            },
        }


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--work", required=True, type=Path)
    parser.add_argument("--out", required=True, type=Path)
    parser.add_argument("--session", required=True)
    parser.add_argument("--timeout", type=int, default=3600)
    modes = parser.add_subparsers(dest="mode", required=True)
    exercise = modes.add_parser("exercise")
    exercise.add_argument("--cli", type=Path, required=True)
    exercise.add_argument("--plan", type=Path, required=True)
    standalone = modes.add_parser("standalone")
    standalone.add_argument("--elf", type=Path, required=True)
    standalone.add_argument("--sha256", required=True)
    standalone.add_argument("--source-session", required=True)
    args = parser.parse_args()
    output, work = args.out.resolve(), args.work.resolve()
    output.mkdir(mode=0o700)
    result = {"mode": args.mode, "session": args.session, "startedUtcNs": time.time_ns()}
    code = 6
    try:
        p.require(
            not output.is_relative_to(work) and not work.is_relative_to(output), "overlapping directories"
        )
        if args.mode == "exercise":
            binary = args.cli.resolve(strict=True)
            plan = p.parse(args.plan.read_text())
            validate_plan(plan)
            result.update(planSha256=p.sha(args.plan), release=plan["release"])
            expected = plan["release"]["cliSha256"]
        else:
            binary = args.elf.resolve(strict=True)
            result["sourceSession"] = args.source_session
            expected = args.sha256
        for file in (binary, work, output, Path(__file__).resolve()):
            p.require(
                not any((folder / ".git").exists() for folder in file.parents), "source checkout present"
            )
        result["binarySha256"] = p.native(binary)
        p.require(result["binarySha256"] == expected, "wrong binary digest")
        driver = Rehearsal(binary, work, output, result, args.timeout)
        if args.mode == "exercise":
            driver.exercise(plan)
        else:
            driver.run("standalone", [], (0, -2, 130), root=True, message=p.HELLO)
        code = 0
    except (
        OSError,
        ValueError,
        TypeError,
        KeyError,
        IndexError,
        AttributeError,
        re.error,
        subprocess.TimeoutExpired,
    ) as exc:
        result["error"] = str(exc)
        if isinstance(exc, ValueError):
            code = 5
    finally:
        result.update(exit=code, finishedUtcNs=time.time_ns())
        (output / "session.json").write_text(json.dumps(result, sort_keys=True, indent=2) + "\n")
    print(json.dumps({"capture": str(output), "exit": code, "error": result.get("error")}))
    return code


if __name__ == "__main__":
    sys.exit(main())
