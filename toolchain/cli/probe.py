"""Run the actual commands and retain primary evidence in the offline guest."""

import json
import os
import shutil
import signal
import subprocess
import sys
import time
import traceback
from pathlib import Path

REPO = Path(__file__).absolute().parents[2]
sys.path.insert(0, str(REPO))
from toolchain.actions import require, sha
from toolchain.cli.prepare import prepare
from toolchain.invoke import run, write
from toolchain.m0.warm import read

WORK = Path.cwd()
PROJECT = "inventory"
ROOT = WORK / "evidence/cli"


def live(config, environment, elf, digest):
    command = [config["executable"], "dev", "--json"]
    write(ROOT / "dev.command.json", {"argv": command, "cwd": config["application"]})
    with open(ROOT / "dev.stdout", "xb") as out, open(ROOT / "dev.stderr", "xb") as err:
        proc = subprocess.Popen(
            command,
            env=environment,
            cwd=config["application"],
            stdin=subprocess.DEVNULL,
            stdout=out,
            stderr=err,
            start_new_session=True,
        )
        try:
            path = Path(f"/proc/{proc.pid}/exe")
            stop = time.monotonic() + 300
            while proc.poll() is None and time.monotonic() < stop:
                try:
                    if os.readlink(path) == str(elf):
                        break
                except FileNotFoundError:
                    pass
                time.sleep(0.05)
            require(
                proc.poll() is None
                and os.readlink(path) == str(elf)
                and sha(path) == digest,
                "live executable",
            )
            record = read(ROOT / "dev.stdout")
            require(
                record["sha256"] == digest
                and record["exit"] == 0
                and record["port"] == 8080,
                "live CLI identity",
            )
            import socket

            with socket.create_connection(
                ("127.0.0.1", record["port"]), timeout=3
            ) as client:
                raw = b"GET /health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
                client.sendall(raw)
                reply = client.makefile("rb").read(65536)
                (ROOT / "dev.request").write_bytes(raw)
                (ROOT / "dev.response").write_bytes(reply)
                require(
                    reply.startswith(b"HTTP/1.1 200 ")
                    and json.loads(reply.split(b"\r\n\r\n")[1]) == {"ok": True},
                    "dev response",
                )
            require(sha(path) == digest and proc.poll() is None, "live image drift")
        finally:
            if proc.poll() is None:
                os.killpg(proc.pid, signal.SIGINT)
            proc.wait(timeout=15)
            write(ROOT / "dev.exit.json", {"code": proc.returncode, "pid": proc.pid})
    require(proc.returncode in (0, -2, 130), "dev shutdown")


def validate(app, run_id):
    check = run(
        WORK,
        ROOT,
        "validate",
        [
            WORK / "validator/bin/python",
            "-IB",
            REPO / "tests/report/validate.py",
            app / "out" / run_id,
        ],
        seconds=180,
        env={},
    )
    require(check.code == 0, "report projections")


def exercise(config):
    app = Path(config["application"])
    launch = config["executable"]
    env = {
        "PROVEN_AUTHORITY": config["authority"],
        "PROVEN_AUTHORITY_SHA256": config["sha256"],
    }
    results = {}

    def invoke(verb, *extra, env_id=None, tag=None):
        label = tag or verb
        path = ROOT / (label + ".json")
        status = run(
            app,
            ROOT,
            label,
            [launch, verb, *extra, "--json"],
            env=env if not env_id else env | {"PROVEN_RUN_ID": env_id},
            stdout=path,
            seconds=2100,
        )
        record = read(path)
        require(
            record["exit"] == status.code and not status.timed_out, "process status"
        )
        results[label] = {
            "runId": record["runId"],
            "exit": status.code,
            "result": record["result"],
            "sha256": record["sha256"],
        }
        print(label, results[label], flush=True)
        if status.code:
            for d in record.get("diagnostics", []):
                print(d.get("code"), d.get("message", "")[:300], flush=True)
        return record

    for verb in [
        "new",
        "build",
        "dev",
        "check",
        "prove",
        "test",
        "mutate",
        "openapi",
        "report",
    ]:
        require(invoke(verb, "--help", tag=verb + "-help")["exit"] == 0, verb)
    require(invoke("openapi", "--check")["exit"] == 0, "generation")
    record = invoke("prove", "--strict")
    run_id = record["runId"]
    if record["exit"]:
        view = invoke("report", "--strict", env_id=run_id)
        if view["runId"]:
            validate(app, view["runId"])
        raise ValueError("production proof")
    elf = app / record["elf"]
    digest = sha(elf)
    require(
        digest == record["sha256"] and record["proof"] == "PROVED",
        "independent CLI publication",
    )
    try:
        live(config, env, elf, digest)
        require(invoke("test", "--run-id", run_id)["exit"] == 0, "unit and HTTP")
        require(invoke("mutate", env_id=run_id)["exit"] == 0, "mutation classification")
    finally:
        report = invoke("report", "--strict", "--run-id", run_id)
        validate(app, run_id)
    require(report["decision"] == "PASS" and report["exit"] == 0, "strict profile")
    require(invoke("check", "--only", "reserve")["exit"] == 0, "filtered diagnostic")
    require(sha(elf) == digest, "changed after tests")
    write(
        ROOT / "summary.json",
        {
            "status": "PASS",
            "results": results,
            "scope": "standalone",
            "application": run_id,
            "runId": (WORK / "evidence/run-id").read_text().strip(),
            "sha256": digest,
        },
    )


def main():
    if sys.argv[1:] == ["qualify"]:
        summary = read(ROOT / "summary.json")
        require(summary["status"] == "PASS", "expected a successful primary run")
        command = [
            sys.executable, "-IB", REPO / "toolchain/cli/acceptance/run.py",
            PROJECT, summary["application"],
        ]
        result = run(WORK, ROOT, "acceptance", command, seconds=14400, env={})
        if result.timed_out:
            subprocess.run([*command, "--collect-failure"], check=False, env={})
        require(result.code == 0 and not result.timed_out, "T11 or T12 failed")
        return
    if sys.argv[1:] == ["collect"]:
        area = WORK / "cli" / PROJECT
        if area.is_dir():
            area.chmod(0o700)
            for item in ["work", "private", "authority.json", "authority.sha256"]:
                source = area / item
                if source.exists():
                    shutil.move(source, ROOT / item)
        return
    require(len(sys.argv) == 1, "unknown operator action")
    ROOT.mkdir()
    try:
        config = prepare(PROJECT)
        write(ROOT / "operator.json", config)
        exercise(config)
    except Exception:
        (ROOT / "failure.log").write_text(traceback.format_exc())
        raise


if __name__ == "__main__":
    main()
