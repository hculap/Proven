"""One checked operation in a disposable, offline x86 worker namespace."""

from __future__ import annotations

import hashlib
import os
import re
import select
import signal
import subprocess
import sys
import time
import traceback
from pathlib import Path

REPO = Path(__file__).absolute().parents[2]
sys.path.insert(0, str(REPO))
from toolchain.trials.channel import (
    Refusal,
    canonical,
    decode,
    identity,
    public,
    require,
    write_once,
)
from toolchain.trials.files import create, fingerprint, snapshot, supplement, visible
from toolchain.trials.limits import instruction

SDK = Path("/sdk")
TOOLS = SDK / "bin"
DATA = Path("/work")
HOME = DATA / "guest/home"
OP = DATA / "operator"
OUT = Path("/result")
FIXED = Path("/operator/controls")
ENV = {
    "HOME": str(HOME),
    "PATH": "/sdk/bin:/usr/bin:/bin",
    "LANG": "C.UTF-8",
    "LC_ALL": "C.UTF-8",
    "TZ": "UTC",
    "XDG_CACHE_HOME": "/work/guest/cache",
    "TMPDIR": "/tmp",
}


def sha(path):
    require(
        path.is_file() and path.resolve(strict=True) == path,
        "indirect or missing operator input",
    )
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def emit(name, data):
    write_once(OUT / name, canonical(data))


def read(path):
    return decode(path.read_bytes())


def restricted():
    return (
        os.uname().machine == "x86_64"
        and os.getuid() != 0
        and REPO == Path("/trusted")
        and all(os.statvfs(p).f_flag & os.ST_RDONLY for p in (SDK, FIXED, REPO))
        and [
            line.split(":")[0].strip()
            for line in Path("/proc/net/dev").read_text().splitlines()[2:]
        ]
        == ["lo"]
        and not any(
            k.startswith(("GITHUB", "GH_", "AWS_", "SSH_", "CODEX_"))
            for k in os.environ
        )
    )


def launch(tag, argv, cwd, env, seconds, *, request=None):
    """Only argv fixed by the operator or admitted by the CLI-only grammar."""
    argv = list(map(str, argv))
    emit(
        tag + ".command.json",
        {
            "argv": argv,
            "cwd": str(cwd),
            "timeout": seconds,
            "image": sha(Path(argv[0])),
            "authority": env.get("PROVEN_AUTHORITY_SHA256"),
        },
    )
    start = time.monotonic_ns()
    status = None
    with (
        (OUT / (tag + ".stdout")).open("xb") as stdout,
        (OUT / (tag + ".stderr")).open("xb") as stderr,
    ):
        mcp = request is not None
        proc = subprocess.Popen(
            argv,
            stdin=subprocess.PIPE if mcp else subprocess.DEVNULL,
            stdout=subprocess.PIPE if mcp else stdout,
            stderr=stderr,
            cwd=cwd,
            env=env,
            start_new_session=True,
            bufsize=0,
        )
        try:
            if mcp:
                selected = conversation(proc, request, start / 10**9 + seconds, stdout)
                proc.stdin.close()
                readable, _, _ = select.select(
                    [proc.stdout],
                    [],
                    [],
                    max(0, seconds - (time.monotonic_ns() - start) / 10**9),
                )
                require(
                    readable and proc.stdout.read(1) == b"",
                    "missing EOF or unpaired MCP response",
                )
            status = proc.wait(
                timeout=max(1, seconds - (time.monotonic_ns() - start) / 10**9)
            )
        finally:
            if proc.poll() is None:
                os.killpg(proc.pid, signal.SIGKILL)
                proc.wait(timeout=10)
            emit(
                tag + ".metrics.json",
                {
                    "exit": status,
                    "pid": proc.pid,
                    "elapsedNs": time.monotonic_ns() - start,
                    "timeout": status is None,
                },
            )
    require(status in (0, 2, 3, 4, 5, 6), "unexpected command termination")
    if not mcp:
        selected = (OUT / (tag + ".stdout")).read_text()
    return {
        "code": status,
        "stdout": selected,
        "stderr": (OUT / (tag + ".stderr")).read_text(),
    }


def conversation(proc, request, deadline, log):
    """Forward exact public messages. No local MCP answers or synthetic diagnostics."""
    session = request["handshake"]
    frames = [session[k] for k in ("initialize", "ready") if k in session] + [
        request["mcp"]
    ]
    result = None
    write_once(OUT / "mcp.stdin", ("\n".join(frames) + "\n").encode())
    for line in frames:
        packet = decode(line.encode())
        pending = memoryview(line.encode() + b"\n")
        os.set_blocking(proc.stdin.fileno(), False)
        while pending:
            _, writable, _ = select.select(
                [], [proc.stdin], [], max(0, deadline - time.monotonic())
            )
            require(writable, "MCP request timeout")
            pending = pending[os.write(proc.stdin.fileno(), pending) :]
        if "id" not in packet:
            continue
        while True:
            data = bytearray()
            while not data.endswith(b"\n"):
                readable, _, _ = select.select(
                    [proc.stdout], [], [], max(0, deadline - time.monotonic())
                )
                require(readable, "MCP response timeout")
                chunk = os.read(proc.stdout.fileno(), 65536)
                require(
                    chunk and len(data) + len(chunk) <= 6 * 1024 * 1024,
                    "MCP output bounds",
                )
                data.extend(chunk)
            log.write(data)
            items = data.splitlines(keepends=True)
            selected = [l for l in items if "id" in decode(bytes(l))]
            if selected:
                require(
                    len(selected) == 1
                    and decode(bytes(selected[0]))["id"] == packet["id"],
                    "wrong MCP response",
                )
                result = selected[0].decode()
                break
    require(result is not None, "missing MCP reply")
    return result


def rehome(project, files):
    """Keep earlier operator histories isolated while retaining exact run-id lookup."""
    source = identity(fingerprint(files))
    app = DATA / "guest" / project
    versions = OP / "versions"
    if app.exists():
        previous = identity(fingerprint(snapshot(app, operator_outputs=True)))
        if source != previous:
            saved = versions / previous
            require(not saved.exists(), "conflicting private snapshot")
            app.rename(saved)
    if not app.exists():
        if (versions / source).exists():
            (versions / source).rename(app)
        else:
            create(app, files)
    require(
        snapshot(app, operator_outputs=True) == files,
        "project changed before execution",
    )
    return app, source


def grant(config, source, app):
    output = OP / "issued" / source
    result = launch(
        "issue",
        [
            TOOLS / "proven-prepare",
            "issue",
            "--sdk",
            SDK,
            "--scope",
            FIXED / "scope",
            "--app",
            app,
            "--review",
            FIXED / "review",
            "--review-sha256",
            config["reviewSha256"],
            "--out",
            output,
            "--json",
        ],
        DATA,
        ENV,
        180,
    )
    if result["code"] != 0:
        return result, None
    doc = decode(result["stdout"].encode())
    row = doc["grant"]
    require(
        doc["decision"] == "ISSUED"
        and doc["scopeSha256"] == config["scopeSha256"]
        and row["authoritySha256"] == sha(output / "authority.json")
        and (output / "authority.sha256").read_text() == row["authoritySha256"] + "\n",
        "different operator authority",
    )
    return None, dict(
        ENV,
        PROVEN_AUTHORITY=str(output / "authority.json"),
        PROVEN_AUTHORITY_SHA256=row["authoritySha256"],
    )


def capture_generated(app, key):
    if not key or not re.fullmatch("p-[0-9a-f]{32}", key):
        return {}
    root = app / "out" / key
    if not root.is_dir():
        return {}
    names = ["report.md", "report.json"]
    generated = root / "generated"
    if generated.is_dir():
        names.extend(
            str(p.relative_to(root))
            for p in generated.rglob("*")
            if p.is_file() and p.suffix in (".rt", ".antt", ".json")
        )
    destination = {}
    priorities = (
        "generated/app/specs/Lib.antt",
        "generated/app/specs/G7Declaration.antt",
        "generated/app/src/main.rt",
        "generated/app/proofs/Lib.antt",
        "generated/app/specs/Generality.antt",
        "generated/app/proofs/Invariants.antt",
        "generated/openapi.json",
    )
    for name in [*priorities, *sorted(set(names).difference(priorities))]:
        path = root / name
        if not path.is_file() or path.stat().st_size > 384 * 1024:
            continue
        require(path.resolve(strict=True) == path, "indirect generated material")
        item = path.read_text()
        if len(canonical({**destination, name: item})) > 1600000:
            continue
        destination[name] = item
    return destination


def response(config, packet, files):
    arm, project = config["arm"], config["project"]
    name = instruction(packet, files, config)
    request = packet["request"]
    args = request.get("argv")
    raw = None if args is not None else request
    argv = [TOOLS / "proven", *(args if args is not None else ["mcp"])]
    help_only = args and "--help" in args
    app = DATA / "guest" / project
    env = ENV
    source = None
    starter = snapshot(SDK / "share/templates/hello")
    if name == "new" and not help_only:
        require(not app.exists() and config["start"] == "empty", "creation scope")
    elif name != "discovery" and not help_only:
        if config["profile"] in ("t13", "t13-replay"):
            from toolchain.trials.endpoint import admit

            denied, env, target, files = admit(
                sys.modules[__name__], config, packet, files, name
            )
            if denied is not None:
                return denied
            app, source = target
        else:
            files = supplement(files, arm, starter)
            if config["profile"] == "starter":
                require(files == starter, "unchanged starter only")
            app, source = rehome(project, files)
            if config["profile"] == "operator":
                denied, env = grant(config, source, app)
                if denied is not None:
                    return {
                        "layer": "static-review",
                        "answer": denied,
                        "source": source,
                    }
            else:
                require(config["profile"] == "starter", "expected external grant")
    require(
        name != "dev" or help_only,
        "interactive session cannot hold a listener; use build and the independent execution step",
    )
    folder = app if source else DATA / "guest"
    answer = launch("client", argv, folder, env, config["commandSeconds"], request=raw)
    result = {"layer": "sdk", "answer": answer, "source": source}
    if name == "new" and not help_only and answer["code"] == 0:
        created = snapshot(app)
        require(created == starter, "different starter output")
        result["created"] = visible(created, arm)
    elif source:
        require(
            snapshot(app, operator_outputs=True) == files,
            "application drift during worker call",
        )
        if raw or "--json" in args:
            doc = decode(answer["stdout"].encode())
            if raw:
                doc = doc.get("result", {}).get("structuredContent", {})
            key = doc.get("runId")
            if key:
                result["runId"] = key
                result["view"] = capture_generated(app, key)
    return result


def main():
    os.umask(0o077)
    require(restricted(), "expected private hosted x86 guest")
    os.chdir(DATA)
    config = read(FIXED / "config.json")
    envelope = read(OUT / "message.json")
    require(
        envelope["configSha256"] == sha(FIXED / "config.json"),
        "frozen configuration changed",
    )
    for path, key in [
        ("bin/proven", "cliSha256"),
        ("sdk.lock.json", "sdkLockSha256"),
        ("bin/proven-prepare", "operatorSha256"),
    ]:
        require(sha(SDK / path) == config["sdk"][key], "different installed SDK")
    try:
        result = response(config, envelope["call"], envelope["files"])
    except Refusal as error:
        result = {
            "layer": "operator",
            "answer": {"code": 3, "stdout": "", "stderr": str(error) + "\n"},
        }
    write_once(OUT / "result.json", public(result))


if __name__ == "__main__":
    try:
        main()
    except Exception:
        write_once(OUT / "failure.log", traceback.format_exc().encode())
        raise
