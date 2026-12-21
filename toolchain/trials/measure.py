"""Run one preassigned Codex client. Model output never supplies synchronization or authority.

The host binds a subscription login only into the isolated model client. A separate
process namespace and a tested filesystem policy deny it to all project commands.
No hidden model or client state is part of the public measurement.
"""

from __future__ import annotations

import argparse
import difflib
import os
import queue
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

ROOT = Path(__file__).absolute().parents[2]
sys.path[:0] = [str(ROOT), str(ROOT / "tests/trials")]
import isolation

from toolchain.trials.channel import (
    PIN,
    TRIAL,
    Refusal,
    canonical,
    decode,
    digest,
    identity,
    public,
    require,
    write_once,
)
from toolchain.trials.client import Client
from toolchain.trials.files import (
    APPLICATION,
    SKILLS,
    create,
    fingerprint,
    snapshot,
    visible,
)

PERMITTED = {
    "agent_message": {"phase", "text"},
    "command_execution": {
        "command",
        "aggregated_output",
        "exit_code",
        "status",
        "duration_ms",
    },
    "file_change": {"changes", "status"},
    "mcp_tool_call": {"server", "tool", "arguments", "result", "error", "status"},
    "todo_list": {"items"},
}
CLIENT_ARGS = [
    "exec",
    "--ephemeral",
    "--json",
    "--no-subagents",
    "--skip-git-repo-check",
]
MAX_EVENT = 16 << 20


def item(event):
    """Keep only public observations. No private thoughts, client state or hidden prompts."""
    if event.get("type") in ("item.started", "item.completed"):
        data = event.get("item", {})
        k = data.get("type")
        if k not in PERMITTED:
            return None
        keep = PERMITTED[k] | {"id", "type"}
        return {
            "type": event["type"],
            "item": {p: v for p, v in data.items() if p in keep},
        }
    if event.get("type") == "turn.completed":
        return {
            "type": "turn.completed",
            "usage": {
                k: v
                for k, v in event["usage"].items()
                if type(v) is int and k.endswith("_tokens")
            },
        }
    if event.get("type") in ("turn.failed", "error"):
        return {"type": event["type"], "sha256": identity(event)}
    return None


def source_diff(before, after):
    return "".join(
        text
        for path in sorted(before.keys() | after.keys())
        if before.get(path) != after.get(path)
        for text in difflib.unified_diff(
            before.get(path, "").splitlines(True),
            after.get(path, "").splitlines(True),
            fromfile=("a/" + path) if path in before else "/dev/null",
            tofile=("b/" + path) if path in after else "/dev/null",
        )
    )


def unacknowledged(folder, project, before, state):
    """Keep local evidence when a worker disappears. Never invent a receipt."""
    write_once(
        folder / "unacknowledged.json",
        canonical({"state": state, "at": time.time_ns()}),
    )
    try:
        # A non-existent directory is allowed on an interrupted new project.
        if project.is_symlink() or project.exists():
            after = snapshot(project)
        else:
            after = {}
        raw = public({"state": state, "files": after})
        patch = source_diff(before, after).encode()
    except (OSError, ValueError) as error:
        write_once(
            folder / "incomplete.json",
            canonical({"state": state, "unreadable": type(error).__name__}),
        )
    else:
        write_once(folder / "incomplete.json", raw)
        write_once(folder / "incomplete.patch", patch)


def capture(pipe, outcome, destination):
    try:
        index = 0
        usage = []
        calls = 0
        messages = 0
        failed = False
        with destination.open("xb") as writer:
            for raw in iter(lambda: pipe.readline(MAX_EVENT + 1), b""):
                require(len(raw) <= MAX_EVENT, "oversized observation")
                if not raw.startswith(b"{"):
                    continue
                data = decode(raw)
                row = item(data)
                if row is None:
                    continue
                fields = row.get("item", {})
                if row["type"] == "turn.completed":
                    usage.append(row["usage"])
                if row["type"] == "turn.failed":
                    failed = True
                if row["type"] == "item.completed":
                    if fields["type"] == "agent_message":
                        messages += 1
                    elif fields["type"] != "todo_list":
                        calls += 1
                index += 1
                record = {"event": row, "observedNs": time.time_ns(), "ordinal": index}
                writer.write(public(record))
                writer.flush()
        outcome.put(
            {
                "events": index,
                "usage": usage,
                "toolCalls": calls,
                "messages": messages,
                "turnFailed": failed,
            }
        )
    except Exception as error:
        outcome.put(error)


def client_metadata(config, binary, link, pack):
    harness = config["client"]
    require(
        harness["format"] == "proven.model-session.v1"
        and config["task"]
        in {"calibration", "T13", "G7", *(f"AI{i:02d}" for i in range(1, 11))}
        and APPLICATION.fullmatch(config["project"])
        and TRIAL.fullmatch(config["trial"])
        and config["arm"] in {"calibration", "A", "B", "C", "G7", "T13"}
        and (config["arm"] == "calibration") == (config["task"] == "calibration")
        and config["start"] in {"supplied", "empty"}
        and config["profile"] in {"starter", "operator", "t13"}
        and not (
            config["task"] == "T13"
            and (config["arm"] != "T13" or config["profile"] != "t13")
        )
        and (config["task"] == "calibration" or config["sdk"]["signed"] is True)
        and re.fullmatch(r"gpt-[a-z0-9.\-]+", harness["model"])
        and harness["reasoning"] in ("low", "medium", "high", "xhigh")
        and harness["binary"] == isolation.sha(binary)
        and harness["host"]
        == isolation.sha(isolation.direct(binary.with_name("codex-code-mode-host")))
        and harness["link"] == isolation.sha(link)
        and harness["pack"] == identity(pack)
        and harness["permissions"]
        == digest(
            isolation.config(
                harness["reasoning"], config["arm"] in ("C", "calibration")
            ).encode()
        )
        and all(
            PIN.fullmatch(harness[k]) for k in ("binary", "link", "pack", "permissions")
        ),
        "unrecognized assignment, permissions, model or public inputs",
    )
    require(
        (config["start"] == "supplied") == bool(pack["application"])
        and set(pack) == {"instructions", "application", "docs", "prompt"}
        and pack["prompt"].strip()
        and (
            config["arm"] != "A"
            or all(not k.startswith(SKILLS) for k in pack["instructions"])
        ),
        "different starting materials or tool access",
    )
    version = (
        subprocess.check_output([binary, "--version"], env={}, timeout=20)
        .decode()
        .strip()
    )
    require(version == harness["version"], "different client")
    return harness


def stage(scratch, config, binary, link, materials):
    """Purely local setup. No active clock or credential access until preflight passes."""
    harness = client_metadata(config, binary, link, materials)
    arm = config["arm"]
    work, public_root, secret = (scratch / n for n in ("work", "sdk", "private"))
    create(work, materials["instructions"])
    create(public_root, {"docs/" + p: v for p, v in materials["docs"].items()})
    if arm == "T13" and not materials["docs"]:
        # T13 supplies only its task and public training. The isolation
        # probe still checks the read-only mount for /sdk/docs.
        (public_root / "docs").mkdir(mode=0o700)
    secret.mkdir(mode=0o700)
    entry = public_root / "bin/proven"
    entry.parent.mkdir(mode=0o700)
    shutil.copyfile(link, entry)
    entry.chmod(0o500)
    require(isolation.sha(entry) == harness["link"], "changed client tool")
    if materials["application"]:
        create(work / config["project"], visible(materials["application"], arm))
    session = isolation.Session(
        binary,
        work,
        public_root,
        secret,
        harness["reasoning"],
        mcp=arm in ("C", "calibration"),
    )
    observation = session.probe()
    require(
        observation["profileSha256"] == harness["permissions"]
        and observation["hostSha256"] == harness["host"],
        "different isolation policy",
    )
    return session


def check_subscription(session):
    # The operator's existing login is never printed, serialized or passed as an argument.
    auth = Path.home() / ".codex/auth.json"
    proc = subprocess.run(
        session._client(auth) + ["login", "status"],
        env={},
        capture_output=True,
        timeout=20,
    )
    require(
        proc.returncode == 0 and b"ChatGPT" in proc.stdout + proc.stderr,
        "ChatGPT subscription required",
    )
    return auth


def terminate(proc):
    if proc.poll() is None:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
    return proc.wait(timeout=15)


def measured(operator, session, auth, pack):
    """One model process only. Wall time covers all transport, compiler, and model latency."""
    cfg = operator.config
    folder = operator.folder
    started = time.monotonic_ns()
    wall = time.time_ns()
    operator.open()
    ready = time.monotonic_ns()
    command = [*CLIENT_ARGS, "--model", cfg["client"]["model"], "-"]
    before = visible(pack["application"], cfg["arm"])
    write_once(
        folder / "controller.json",
        public(
            {
                "trial": cfg["trial"],
                "controller": cfg["source"],
                "harness": cfg["client"],
                "permissionProbe": session.verified,
                "queueAndInstallNs": ready - started,
                "operatorOpenedNs": wall,
                "login": "ChatGPT",
                "workspace": fingerprint(before),
                "sdk": identity(cfg["sdk"]),
                "command": command,
                "humanInterventions": 0,
            }
        ),
    )
    write_once(folder / "prompt.txt", pack["prompt"].encode())
    write_once(folder / "initial.json", public(before))
    operator.start()
    completed = "infrastructure"
    errors = queue.Queue()
    pending = queue.Queue()
    final = {}
    proc = None
    reader = None
    stopped = threading.Event()
    diagnostic = tempfile.TemporaryFile(dir=session.private)
    try:
        proc = subprocess.Popen(
            session._client(auth) + command,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=diagnostic,
            start_new_session=True,
            env={},
        )
        reader = threading.Thread(
            target=capture,
            args=(proc.stdout, pending, folder / "events.jsonl"),
            daemon=True,
        )
        reader.start()

        def expire():
            if not stopped.wait(max(0, operator.meter.deadline - time.monotonic())):
                errors.put(TimeoutError("active limit"))
                terminate(proc)

        watchdog = threading.Thread(target=expire, daemon=True)
        watchdog.start()
        proc.stdin.write(pack["prompt"].encode())
        proc.stdin.close()

        def guard():
            if not errors.empty():
                raise errors.get()
            if time.monotonic() > operator.meter.deadline:
                raise TimeoutError("active limit")
            if not reader.is_alive() and not pending.empty() and proc.poll() is None:
                issue = pending.get()
                if isinstance(issue, Exception):
                    raise issue
                pending.put(issue)

        while proc.poll() is None:
            guard()
            if not operator.service(session.channel, active=guard):
                time.sleep(0.10)
        stopped.set()
        guard()
        reader.join(timeout=10)
        require(not reader.is_alive(), "missing client EOF")
        final = pending.get_nowait()
        if isinstance(final, Exception):
            raise final
        if (
            proc.returncode == 0
            and final["usage"]
            and final["messages"]
            and not final["turnFailed"]
        ):
            completed = "submitted"
        else:
            completed = "interrupted"
    except (TimeoutError, Refusal) as exc:
        if isinstance(exc, TimeoutError) or operator.meter.stopped:
            completed = "timeout"
        write_once(
            folder / "interruption.json",
            canonical({"kind": type(exc).__name__, "why": str(exc)[:240]}),
        )
        if completed != "timeout":
            raise
    finally:
        stopped.set()
        status = terminate(proc) if proc else None
        if reader:
            reader.join(timeout=10)
        diagnostic.seek(0)
        data = diagnostic.read()
        diagnostic.close()
        warnings = [
            x
            for x in (
                "auth",
                "permission",
                "rate limit",
                "handshake",
                "model",
                "denied",
                "timeout",
                "sandbox",
                "config",
                "401",
                "403",
                "404",
                "429",
                "502",
                "503",
            )
            if x.encode() in data.lower()
        ]
        if not final and not pending.empty():
            final = pending.get_nowait()
        if type(final) is not dict:
            final = {"capture": "incomplete"}
            completed = "infrastructure"
        if operator.meter.stopped or time.monotonic() > operator.meter.deadline:
            completed = "timeout"
        write_once(
            folder / "process.json",
            public(
                {
                    **final,
                    "returncode": status,
                    "state": completed,
                    "stderrDigest": digest(data),
                    "warnings": warnings,
                }
            ),
        )
        if operator.link.sequence % 2 == 0:
            operator.finish(completed)
        else:
            unacknowledged(folder, operator.project, before, completed)
    require((folder / "receipt.json").is_file(), "no worker acknowledgement")
    submission = decode((folder / "submission.json").read_bytes())
    require(
        identity(submission["files"])
        == decode((folder / "end.json").read_bytes())["source"],
        "submission changed",
    )
    write_once(
        folder / "changes.patch", source_diff(before, submission["files"]).encode()
    )
    require(completed == "submitted", "no submitted session")
    print("Recorded submission", cfg["trial"], identity(submission), flush=True)


def run(args):
    record = decode(args.ticket.read_bytes())
    assignment = record["assignment"]
    require(
        identity(assignment) == record["sha256"]
        and assignment["format"] == "proven.trials.v1",
        "different operator ticket",
    )
    config = assignment["trials"][args.trial]
    require(
        config["trial"] == args.trial
        and config["source"] == assignment["source"]
        and config["source"]
        == subprocess.check_output(
            ["git", "rev-parse", "HEAD"], cwd=ROOT, text=True
        ).strip()
        and not subprocess.check_output(
            ["git", "diff", "HEAD", "--", "tests/trials", "toolchain/trials"], cwd=ROOT
        ),
        "different coordinator",
    )
    from toolchain.trials import enrollment

    enrollment.participant(record, config, args.offline)
    material = decode(args.pack.read_bytes())
    require(identity(material) == config["client"]["pack"], "different client inputs")
    folder = args.out.absolute()
    folder.mkdir(mode=0o700, parents=True, exist_ok=False)
    write_once(folder / "config.json", canonical(config))
    with tempfile.TemporaryDirectory(prefix="isolated-", dir=folder) as temp:
        session = stage(
            Path(temp),
            config,
            isolation.direct(args.binary),
            isolation.direct(args.link),
            material,
        )
        write_once(folder / "probe.json", canonical(session.verified))
        if args.offline:
            return
        auth = check_subscription(session)
        operator = Client(config, folder, session.work)
        measured(operator, session, auth, material)


if __name__ == "__main__":
    os.umask(0o077)
    cli = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for name in ("ticket", "pack", "out", "binary", "link"):
        cli.add_argument("--" + name, type=Path, required=True)
    cli.add_argument("--trial", required=True)
    cli.add_argument("--offline", action="store_true")
    run(cli.parse_args())
