"""One checked operation in a disposable, offline x86 worker namespace."""

from __future__ import annotations

import errno
import hashlib
import os
import re
import select
import signal
import subprocess
import sys
import tempfile
import time
import traceback
from pathlib import Path

REPO = Path(__file__).absolute().parents[2]
sys.path.insert(0, str(REPO))
from toolchain.trials.channel import (
    PIN,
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


def prepare(config, envelope):
    """Issue or deny without launching any submitted application."""
    packet, files = envelope["call"], envelope["files"]
    arm, project = config["arm"], config["project"]
    name = instruction(packet, files, config)
    require(project not in ("home", "cache"), "reserved guest directory")
    help_only = "--help" in packet["request"].get("argv", [])
    mode = "plain"
    app = DATA / "guest" / project
    env = ENV
    source = None
    starter = snapshot(SDK / "share/templates/hello")
    if name == "new" and not help_only:
        require(not app.exists() and config["start"] == "empty", "creation scope")
        mode = "new"
    elif name != "discovery" and not help_only:
        if config["profile"] in ("t13", "t13-replay"):
            from toolchain.trials.endpoint import admit

            denied, env, target, files = admit(
                sys.modules[__name__], config, packet, files, name
            )
            if denied is not None:
                return denied
            app, source = target
            record = read(OP / "issued" / source / "receipt.json")
            mode = "base" if record["readOnlyBase"] else "t13"
        else:
            mode = config["profile"]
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
    if source and mode != "base":
        (app / "out").mkdir(mode=0o700, exist_ok=True)
    handoff = {
        "mode": mode,
        "messageSha256": identity(envelope),
        "source": source,
        "applicationSha256": identity(fingerprint(files)) if source else None,
        "authoritySha256": env.get("PROVEN_AUTHORITY_SHA256"),
    }
    emit("handoff.json", handoff)
    write_once(OUT / "mounts", selection(mode, project, source))


def selection(mode, project, source):
    return f"{mode}\n{project}\n{source or '-'}\n".encode("ascii")


def readonly(path):
    require(
        path.resolve(strict=True) == path and os.statvfs(path).f_flag & os.ST_RDONLY,
        f"expected direct read-only mount for {path}",
    )


def denied(path):
    """Check mount flags independently from permissions. Never truncate a file."""
    readonly(path)
    flags = os.O_WRONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK
    if path.is_dir():
        flags |= os.O_CREAT | os.O_EXCL
        path = path / (".proven-deny-" + os.urandom(16).hex())
    else:
        require(path.is_file(), "missing protected record")
    try:
        fd = os.open(path, flags, 0o600)
    except OSError as error:
        if error.errno in (errno.EROFS, errno.EACCES):
            return errno.errorcode[error.errno]
        raise
    else:
        os.close(fd)
        if flags & os.O_CREAT:
            path.unlink()
        raise RuntimeError(f"write succeeded on protected input {path}")


def writable(path):
    require(
        path.resolve(strict=True) == path
        and path.is_dir()
        and not os.statvfs(path).f_flag & os.ST_RDONLY,
        f"expected direct writable mount for {path}",
    )
    with tempfile.NamedTemporaryFile(dir=path) as stream:
        stream.write(b"probe")
        stream.flush()
        stream.seek(0)
        require(stream.read() == b"probe", "scratch write/read failed")


def isolation(config, envelope):
    """Reconstruct exact paths only from the frozen assignment and sealed handoff."""
    handoff = read(OUT / "handoff.json")
    project = config["project"]
    packet = envelope["call"]
    name = instruction(packet, envelope["files"], config)
    mode = handoff["mode"]
    source = handoff["source"]
    grant = handoff["authoritySha256"]
    has_project = name != "discovery" and "--help" not in packet["request"].get(
        "argv", []
    )
    expected = config["profile"] if has_project else "plain"
    if has_project and name == "new":
        expected = "new"
    if expected in ("t13", "t13-replay"):
        expected = "base" if mode == "base" else "t13"
    active = mode not in ("new", "plain")
    authorized = mode in ("operator", "t13", "base")
    require(
        project not in ("cache", "home")
        and mode == expected
        and handoff["messageSha256"] == identity(envelope)
        and (bool(source and PIN.fullmatch(source)) if active else source is None)
        and (bool(grant and PIN.fullmatch(grant)) if authorized else grant is None)
        and (OUT / "mounts").read_bytes() == selection(mode, project, source),
        "unrelated or changed mount handoff",
    )
    protected = [
        DATA,
        OP,
        FIXED,
        FIXED / "config.json",
        REPO,
        SDK,
        TOOLS / "proven",
        TOOLS / "proven-prepare",
        SDK / "sdk.lock.json",
    ]
    protected += [OUT / k for k in ("message.json", "handoff.json", "mounts")]
    guest = DATA / "guest"
    outputs = [HOME, guest / "cache", Path("/tmp")]
    if mode == "new":
        require(
            {p.name for p in guest.iterdir()} == {"home", "cache"},
            "creation needs an empty guest parent",
        )
        outputs.append(guest)
    else:
        protected.append(guest)
    app = guest / project
    auth = None
    if active:
        if mode in ("t13", "base"):
            issued = OP / "issued" / source
            app = issued / "project"
            protected += [issued, issued / "scope", issued / "receipt.json"]
            require(
                read(issued / "receipt.json")["readOnlyBase"] is (mode == "base"),
                "projection permissions changed",
            )
        protected += [app, app / "api.toml"]
        if mode != "base":
            outputs.append(app / "out")
        files = snapshot(app, operator_outputs=True)
        for key in files:
            readonly(app / key)
        verified = fingerprint(files)
        require(
            handoff["applicationSha256"] == identity(verified)
            and (mode in ("t13", "base") or source == identity(verified)),
            "changed approved source",
        )
    if authorized:
        issued = OP / "issued" / source
        root = issued if mode == "operator" else issued / "grant"
        auth = root / "authority.json"
        marker = root / "authority.sha256"
        plan = read(auth)
        require(
            sha(auth) == grant
            and marker.read_bytes() == (grant + "\n").encode()
            and plan["application"] == str(app)
            and plan["reviewed"] == verified
            and plan["private"] == str(root / "private")
            and plan["bundle"] == str(root / "bundle"),
            "different mounted authority",
        )
        bundle = root / "bundle"
        for key in plan["bundleFiles"]:
            require(
                not Path(key).is_absolute() and ".." not in Path(key).parts,
                "indirect bundle path",
            )
            readonly(bundle / key)
        protected += [root, bundle, auth, marker]
        if mode == "operator":
            protected += [
                FIXED / "scope",
                FIXED / "review",
                bundle / "operator/issuance.json",
            ]
        else:
            protected += [
                OP / "policy",
                OP / "review",
                bundle / "operator/t13-issuance.json",
            ]
        protected += [
            OUT / ("issue." + k)
            for k in ("command.json", "metrics.json", "stdout", "stderr")
        ]
        outputs.append(root / "private")
    evidence = {
        "format": "proven.trial.isolation.v1",
        **handoff,
        "uid": os.geteuid(),
        "sdkLockSha256": config["sdk"]["sdkLockSha256"],
        "application": str(app) if active else None,
        "authority": str(auth) if auth else None,
        "denied": {str(p): denied(p) for p in protected},
        "writable": [str(p) for p in outputs],
    }
    for path in outputs:
        writable(path)
    return evidence


def client(config, envelope, stage):
    source = stage["source"]
    arm = config["arm"]
    app = Path(stage["application"]) if source else DATA / "guest" / config["project"]
    env = ENV
    if stage["authority"]:
        env = dict(
            ENV,
            PROVEN_AUTHORITY=stage["authority"],
            PROVEN_AUTHORITY_SHA256=stage["authoritySha256"],
        )
    request = envelope["call"]["request"]
    args = request.get("argv")
    raw = None if args is not None else request
    argv = [TOOLS / "proven", *(args if args is not None else ["mcp"])]
    folder = app if source else DATA / "guest"
    answer = launch("client", argv, folder, env, config["commandSeconds"], request=raw)
    result = {"layer": "sdk", "answer": answer, "source": source}
    if stage["mode"] == "new" and answer["code"] == 0:
        created = snapshot(app)
        starter = snapshot(SDK / "share/templates/hello")
        require(created == starter, "different starter output")
        result["created"] = visible(created, arm)
    elif source:
        require(
            identity(fingerprint(snapshot(app, operator_outputs=True)))
            == stage["applicationSha256"],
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
    phase = sys.argv[1]
    if phase == "probe":
        emit("isolation.json", isolation(config, envelope))
        return
    require(phase in ("prepare", "client"), "unknown worker phase")
    if phase == "client":
        readonly(OUT / "isolation.json")
        stage = isolation(config, envelope)
        require(stage == read(OUT / "isolation.json"), "different isolation evidence")
    try:
        result = (
            prepare(config, envelope)
            if phase == "prepare"
            else client(config, envelope, stage)
        )
    except Refusal as error:
        result = {
            "layer": "operator",
            "answer": {"code": 3, "stdout": "", "stderr": str(error) + "\n"},
        }
    if result is not None:
        write_once(OUT / "result.json", public(result))


if __name__ == "__main__":
    try:
        main()
    except Exception:
        write_once(OUT / "failure.log", traceback.format_exc().encode())
        raise
