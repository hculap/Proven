"""Inside the offline operator guest. No repository imports or shared agent state."""

import os
import signal
import subprocess
import sys
import time
import traceback
from pathlib import Path

HERE = Path(__file__).absolute().parent
sys.path.insert(0, str(HERE))
import probes
from common import direct, put, read, require, save, sha, tree

SDK = Path("/sdk")
BINARY = SDK / "bin/proven"
OPERATOR = SDK / "bin/proven-prepare"
CONTROLS = Path("/operator/controls")
ISSUED = Path("/work/operator/issued")
GUEST = Path("/work/guest")
OUT = Path("/result")
APPS = {"starter": GUEST / "hello", "draft": GUEST / "studio"}
ENV = {
    "HOME": str(GUEST / "home"),
    "TMPDIR": str(GUEST / "tmp"),
    "XDG_CACHE_HOME": str(GUEST / "cache"),
    "PATH": "/sdk/bin:/usr/bin:/bin",
    "LANG": "C.UTF-8",
    "LC_ALL": "C.UTF-8",
    "TZ": "UTC",
}


def readonly(path):
    return bool(os.statvfs(path).f_flag & os.ST_RDONLY)


def execute(name, command, cwd, *, env=ENV, limit=600):
    log = OUT / name
    log.mkdir(mode=0o700)
    argv = list(map(str, command))
    save(
        log / "command.json",
        {
            "argv": argv,
            "cwd": str(cwd),
            "timeoutSeconds": limit,
            "authoritySha256": env.get("PROVEN_AUTHORITY_SHA256"),
            "commandSha256": sha(Path(argv[0])),
        },
    )
    start = time.monotonic_ns()
    timeout = False
    with (
        (log / "stdout").open("xb") as stdout,
        (log / "stderr").open("xb") as stderr,
        subprocess.Popen(
            argv,
            env=env,
            cwd=cwd,
            stdin=subprocess.DEVNULL,
            stdout=stdout,
            stderr=stderr,
            start_new_session=True,
        ) as job,
    ):
        try:
            job.wait(timeout=limit)
        except subprocess.TimeoutExpired:
            timeout = True
        finally:
            if job.poll() is None:
                os.killpg(job.pid, signal.SIGKILL)
                job.wait()
    status = {
        "startNs": start,
        "endNs": time.monotonic_ns(),
        "clock": "CLOCK_MONOTONIC",
        "pid": job.pid,
        "timeout": timeout,
        "exit": job.returncode,
        "stdout": sha(log / "stdout"),
        "stderr": sha(log / "stderr"),
    }
    save(log / "process.json", status)
    print(name, status["exit"], flush=True)
    require(
        not timeout and status["exit"] == 0, f"{name} failed, see its stdout, stderr and process record"
    )
    return log


def cli(profile, app, label, *argv, grant=None):
    cmd = [BINARY, *argv, "--json"]
    env = ENV.copy()
    if grant:
        env.update(PROVEN_AUTHORITY=grant["authority"], PROVEN_AUTHORITY_SHA256=grant["authoritySha256"])
    log = execute(profile + "-" + label, cmd, app, env=env, limit=3700)
    doc = read(log / "stdout")
    require(
        doc["command"] == argv[0]
        and doc["schemaVersion"] == 1
        and doc["exit"] == 0
        and doc["invocationId"]
        and not doc["diagnostics"],
        "unexpected CLI response",
    )
    if grant:
        require(
            doc["snapshot"] == grant["sourceId"] and doc["projectId"] == grant["project"],
            "different project or reviewed source",
        )
    return doc


def create(plan):
    source = plan["starter"]
    require(
        tree(SDK / "share/examples/hello") == tree(SDK / "share/templates/hello") == source,
        "different installed starter",
    )
    samples = {}
    for profile, app in APPS.items():
        doc = cli(profile, GUEST, "create", "new", app.name)
        require(
            doc["result"] == "CREATED"
            and doc["data"]["projectPath"] == str(app)
            and doc["projectId"] == "hello"
            and tree(app) == source,
            "starter creation failed",
        )
        if profile == "draft":
            edits = read(CONTROLS / "fixture.json", plan["sdk"]["fixtureSha256"])["edit"]
            probes.edit(app, edits)
            require(
                tree(app) == plan["edited"] == tree(SDK / "share/examples/hello-edited"),
                "unreviewed development snapshot",
            )
        samples[profile] = tree(app)
        (app / "out").mkdir(mode=0o700)
    return samples


def issued(profile):
    return ISSUED / profile


def validate_source(plan, profile, app):
    expected = plan["starter" if profile == "starter" else "edited"]
    require(
        readonly(app) and not readonly(app / "out") and tree(app, skip=("out",)) == expected,
        "wrong profile source or writable mount",
    )


def issue(plan):
    proofs = {}
    for profile, app in APPS.items():
        validate_source(plan, profile, app)
        location = CONTROLS / profile
        sdk = plan["sdk"]
        evidence = OUT / profile
        args = [
            sys.executable,
            "-IBS",
            HERE / "observe.py",
            "--sdk",
            SDK,
            "--operator",
            OPERATOR,
            "--operator-sha256",
            sdk["operatorSha256"],
            "--strace-sha256",
            sdk["straceSha256"],
            "--scope",
            location / "scope",
            "--review",
            location / "review",
            "--review-sha256",
            plan["reviews"][profile]["reviewSha256"],
            "--app",
            app,
            "--out",
            issued(profile),
            "--evidence",
            evidence,
        ]
        execute("observer-" + profile, args, GUEST, limit=3600)
        record = read(evidence / "summary.json")
        require(
            record["decision"] == "OBSERVED"
            and record["developmentOnly"] is (profile == "draft")
            and record["proof"] == "NOT_ASSESSED",
            "missing operator observations",
        )
        validate_source(plan, profile, app)
        proofs[profile] = {
            "authoritySha256": record["authoritySha256"],
            "sourceId": record["sourceId"],
            "summarySha256": sha(evidence / "summary.json"),
        }
    return proofs


def smoke(elf, checksum, schema):
    folder = OUT / "live"
    folder.mkdir(mode=0o700)
    require(probes.native(elf) == checksum, "published ELF changed")
    command = [str(elf)]
    save(
        folder / "command.json",
        {"argv": command, "cwd": str(folder), "environment": {}, "sha256": checksum},
    )
    probes.listeners(fresh=True)
    start = time.monotonic_ns()
    stdout = folder / "stdout"
    with (
        stdout.open("xb") as out,
        (folder / "stderr").open("xb") as err,
        subprocess.Popen(
            command,
            cwd=folder,
            env={},
            stdin=subprocess.DEVNULL,
            stdout=out,
            stderr=err,
            start_new_session=True,
        ) as process,
    ):
        try:
            live = probes.await_listener(process, stdout, time.monotonic() + 15, standalone=True)
            require(
                live["path"] == str(elf)
                and live["sha256"] == checksum
                and live["tracerPid"] == 0
                and live["port"] == 8080,
                "wrong bound program",
            )
            save(folder / "listener.json", live)
            data, _ = probes.exchange(folder, live["port"], "hello")
            require(data == {"message": probes.HELLO}, "unexpected greeting")
            oas, raw = probes.exchange(folder, live["port"], "openapi.json")
            probes.validate_oas(oas)
            require(
                raw == direct(schema).read_bytes()
                and process.poll() is None
                and probes.native(Path("/proc") / str(process.pid) / "exe") == checksum,
                "schema or live image changed",
            )
        finally:
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()
            save(
                folder / "process.json",
                {
                    "pid": process.pid,
                    "exit": process.returncode,
                    "startNs": start,
                    "endNs": time.monotonic_ns(),
                    "clock": "CLOCK_MONOTONIC",
                },
            )
    require(process.returncode in (0, -signal.SIGTERM) and sha(elf) == checksum, "unexpected termination")
    probes.listeners(fresh=True)
    return live


def checked(doc, app):
    dev = doc["data"]["development"]
    require(
        doc["result"] == "CHECKED"
        and doc["proof"] is None
        and doc["complete"] is False
        and doc["sha256"] is None
        and doc["elf"] is None
        and dev["status"] == "PASSED"
        and dev["only"] is None
        and dev["attempts"]
        and not dev["diagnostics"],
        "missing or overclaimed development check",
    )
    run = probes.local(app / "out", doc["runId"])
    state = read(run / "state.json", doc["data"]["runRecord"]["sha256"])
    require(
        state["runId"] == doc["runId"]
        and state["sourceId"] == doc["snapshot"]
        and state["proof"] is None
        and not state["diagnostics"]
        and not (run / "bin").exists(),
        "development run carries a proof decision or publication",
    )
    for attempt in dev["attempts"]:
        log = probes.local(run / "check/link", attempt["logRef"])
        require(
            attempt["exitCode"] == 0
            and not attempt["timeout"]
            and "INFO: Running command line: bazel-bin/app/hello.dev"
            in direct(log).read_text().splitlines(),
            "missing successful non-proof execution",
        )
    return run


def commands(plan):
    summary = {}
    for profile in ("draft", "starter"):
        app = APPS[profile]
        validate_source(plan, profile, app)
        location = issued(profile)
        pin = plan["authorities"][profile]
        require(readonly(location) and not readonly(location / "private"), "improper grant mounts")
        control = location / "authority.json"
        authority = read(control, pin["authoritySha256"])
        rule = read(location / "bundle" / authority["rules"], authority["bundleFiles"][authority["rules"]])
        grant = {
            "authority": str(control),
            "authoritySha256": pin["authoritySha256"],
            "sourceId": pin["sourceId"],
            "project": rule["project"],
        }
        draft = profile == "draft"
        require(
            authority["developmentOnly"] is draft
            and authority["application"] == str(app)
            and authority["reviewed"] == tree(app, skip=("out",)),
            "different project grant",
        )
        verify = cli(profile, app, "check", "check", grant=grant)
        check = checked(verify, app)
        expected = "references/hello-edited.json" if draft else "references/hello.json"
        document = SDK / "share" / expected
        probes.validate_oas(read(document))
        export = cli(profile, app, "openapi", "openapi", grant=grant)
        require(
            export["result"] == "GENERATED"
            and export["data"]["checked"] is False
            and export["proof"] is None
            and export["elf"] is None
            and sha(document)
            == sha(app / "out/openapi.json")
            == sha(check / "openapi.json")
            == sha(probes.local(app, export["data"]["file"]))
            == sha(location / "bundle" / rule["reference"]),
            "wrong schema or verdict on development command",
        )
        result = {
            "sourceId": grant["sourceId"],
            "check": check.name,
            "openapi": export["runId"],
            "schemaSha256": sha(document),
            "developmentOnly": draft,
        }
        if draft:
            require(not (location / "private/latest").exists(), "draft publication")
        else:
            probe = cli(profile, app, "prove", "prove", "--strict", grant=grant)
            directory = probes.local(app / "out", probe["runId"])
            proof = read(directory / "bin/publication.json")
            elf = probes.local(app, probe["elf"])
            require(
                probe["result"] == probe["proof"] == proof["status"] == "PROVED"
                and elf == directory / "bin/hello"
                and probe["sha256"] == proof["identity"] == sha(elf)
                and read(directory / "state.json")["proof"] == proof,
                "unbound proof result",
            )
            prior = sha(directory / "state.json")
            inspect = cli(profile, app, "reuse", "goals", "--run-id", probe["runId"], grant=grant)
            require(
                inspect["result"] == "READ"
                and inspect["runId"] == probe["runId"]
                and inspect["freshness"] == "CURRENT"
                and inspect["sha256"] == probe["sha256"]
                and sha(directory / "state.json") == prior,
                "cannot read existing proof consistently",
            )
            result.update(proved=probe["runId"], elfSha256=probe["sha256"])
        validate_source(plan, profile, app)
        require(sha(control) == pin["authoritySha256"], "changed grant after use")
        summary[profile] = result
    return summary


def live(plan):
    scope = plan["smoke"]
    app = APPS["starter"]
    validate_source(plan, "starter", app)
    elf = probes.local(app / "out", scope["runId"]) / "bin/hello"
    actual = smoke(elf, scope["elfSha256"], SDK / "share/references/hello.json")
    return {"runId": scope["runId"], "observerSha256": scope["observerSha256"], "live": actual}


def main():
    (phase,) = sys.argv[1:]
    os.umask(0o077)
    require(os.geteuid() != 0 and readonly(SDK) and readonly(CONTROLS), "wrong operator context")
    save(OUT / "machine.json", probes.host())
    plan = read(CONTROLS / "plan.json")
    sdk = plan["sdk"]
    require(
        sha(BINARY) == sdk["cliSha256"]
        and sha(OPERATOR) == sdk["operatorSha256"]
        and sha(SDK / "sdk.lock.json") == sdk["sdkLockSha256"]
        and sha(Path("/usr/bin/strace")) == sdk["straceSha256"],
        "unexpected operating image",
    )
    result = {"phase": phase, "session": plan["session"], "planSha256": sha(CONTROLS / "plan.json")}
    result["observed"] = {"create": create, "issue": issue, "commands": commands, "live": live}[phase](plan)
    save(OUT / "result.json", result)


if __name__ == "__main__":
    try:
        main()
    except BaseException:
        put(OUT / "failure.log", traceback.format_exc().encode())
        raise
