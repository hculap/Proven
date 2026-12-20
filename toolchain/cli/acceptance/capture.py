"""Read-only input checks and process observations for the T11/T12 operator.

Commands come from the frozen inventories, never a captured transcript or
application file. The base CLI runs and listener checks are untraced. A
trace is used only for the negative policy fixtures' launch-count checks.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import signal
import socket
import stat
import subprocess
import time
from pathlib import Path

HERE = Path(__file__).absolute().parent
REPO = HERE.parents[2]
WORK = REPO / "out/build"
BIN = WORK / "rust-build/debug/proven"
STRACE = Path("/usr/bin/strace")
VALIDATOR = WORK / "validator/bin/python"
BASE_ENV = {"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8"}
PILOTS = "3d99b97a63312e99c0b1735e2485fba9cc23d5c8877e132225dbfa17798dc256"
REVIEW = REPO / "docs/reviews/cli-pilots.md"


def require(ok, why):
    if not ok:
        raise ValueError(why)


def direct(path: Path, directory=False):
    mode = path.lstat().st_mode
    require(
        (stat.S_ISDIR(mode) if directory else stat.S_ISREG(mode)) and path.resolve(strict=True) == path,
        f"unsafe local object {path}",
    )
    return path


def key(name: str):
    require(
        isinstance(name, str)
        and name.isprintable()
        and "\\" not in name
        and all(part not in ("", ".", "..") for part in name.split("/")),
        f"invalid local evidence name {name!r}",
    )
    return name


def identifier(name):
    require(isinstance(name, str) and re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}", name), "unsafe ID")
    return name


def compact(item):
    return json.dumps(
        item, ensure_ascii=False, allow_nan=False, sort_keys=True, separators=(",", ":")
    ).encode()


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def sha(path):
    with direct(path).open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def verified_review():
    """Verify the bounded coordinator authorization before importing pilots."""
    data = direct(REVIEW).read_bytes()
    require(
        sha(HERE / "pilots.py") == PILOTS and b"`" + PILOTS.encode() + b"`" in data,
        "missing independent execution review of pilot source",
    )
    return data


def measured_tools(image, plan, paths):
    require(plan["image"].endswith("@sha256:" + sha(image)), "changed operator image manifest")
    remaining = set(paths)
    with direct(image).open("rb") as stream:
        for line in stream:
            row = decode(line)
            path = Path(row[0])
            if path in paths:
                require(
                    path in remaining
                    and row[2:] == ["file", direct(path).stat().st_size, sha(path)]
                    and os.access(path, os.X_OK),
                    "unmeasured or substituted observer binary",
                )
                remaining.remove(path)
    require(not remaining, "operator image lacks observer dependencies")


def decode(text):
    def pairs(items):
        obj = dict(items)
        require(len(items) == len(obj), "duplicate object member")
        return obj

    def invalid(_):
        raise ValueError("nonfinite JSON value")

    return json.loads(text, object_pairs_hook=pairs, parse_constant=invalid)


def read(path):
    return decode(direct(path).read_bytes())


def put(path, data, *, mode=0o600):
    path.parent.mkdir(parents=True, exist_ok=True)
    direct(path.parent, True)
    with path.open("xb") as out:
        os.fchmod(out.fileno(), mode)
        out.write(data)
        out.flush()
        os.fsync(out.fileno())


def save(path, value):
    put(path, compact(value) + b"\n")


def snapshot(root, skip=()):
    result = {}
    pending = [direct(root, True)]
    while pending:
        for path in pending.pop().iterdir():
            if path.parent == root and path.name in skip:
                direct(path, True)
            elif path.is_dir():
                pending.append(direct(path, True))
            else:
                require(path.lstat().st_nlink == 1, f"shared input {path}")
                result[key(path.relative_to(root).as_posix())] = sha(path)
    return dict(sorted(result.items()))


def copy(src, dst):
    direct(src)
    dst.parent.mkdir(parents=True, exist_ok=True)
    direct(dst.parent, True)
    require(not dst.exists() and not dst.is_symlink(), f"existing evidence {dst}")
    shutil.copyfile(src, dst)
    require(sha(src) == sha(dst), f"copy changed {src}")


def issued(root):
    path = root / "authority.json"
    pin = direct(root / "authority.sha256").read_text().strip()
    require(pin == sha(path), "grant no longer matches operator pin")
    plan = read(path)
    require(
        plan["application"] == str(root / "work/project")
        and plan["private"] == str(root / "private")
        and plan["bundle"] == str(root / "bundle")
        and plan["cliSha256"] == sha(BIN)
        and plan["active"] is True
        and plan["prepared"]
        and plan["bundleFiles"] == snapshot(root / "bundle")
        and plan["reviewed"] == snapshot(root / "work/project", skip=("out",)),
        "changed operator scope",
    )
    return plan


def baseline(project, run_id):
    require(
        Path.cwd() == WORK
        and os.geteuid() != 0
        and os.uname().machine == "x86_64"
        and os.statvfs(REPO).f_flag & os.ST_RDONLY
        and [row.split(":")[0].strip() for row in Path("/proc/net/dev").read_text().splitlines()[2:]]
        == ["lo"],
        "requires the isolated x86-64-v3 operator guest",
    )
    direct(STRACE)
    require(os.access(STRACE, os.X_OK), "missing launch observer")
    pinned = {}
    for line in direct(WORK / "evidence/proven.sha256").read_text().splitlines():
        h, sep, k = line.partition("  ")
        require(
            sep and k not in pinned and re.fullmatch("[a-f0-9]{64}", h), "invalid controller input record"
        )
        pinned[key(k)] = h
    paths = [
        *HERE.glob("*.py"),
        REPO / "tests/cli/inventory.py",
        REPO / "tests/cli/transcripts.py",
        REPO / "tests/policy/inventory.py",
        REPO / "tests/policy/check.py",
        REPO / "tests/report/validate.py",
        REPO / "docs/reviews/cli-pilots.md",
        REPO / "schemas/report-v1.json",
    ]
    for path in paths:
        require(
            pinned.get(path.relative_to(REPO).as_posix()) == sha(path), f"unmeasured acceptance input {path}"
        )
    root = WORK / "cli" / identifier(project)
    plan = issued(root)
    name = identifier(run_id)
    live = root / "work/project/out" / name
    anchor = read(root / "private/records" / (name + ".json"))
    state = read(live / "state.json")
    require(
        anchor["files"] == snapshot(live)
        and anchor["runId"] == state["runId"] == name
        and state["revision"] == plan["revision"]
        and state["inputs"] == state["after"]
        and anchor["inputsSha256"] == digest(compact(state["inputs"]))
        and state["verifiedTests"]
        and state["verifiedMutations"]
        and not state["diagnostics"]
        and state["subset"] is None
        and all(
            row["passed"] and row["complete"]
            for group in ("tests", "mutations")
            for row in state[group].values()
        ),
        "missing sealed parent stage",
    )
    proof = state["proof"]
    require(
        proof["identity"] == sha(live / key(proof["executable"]))
        and proof["status"] == "PROVED"
        and proof["inputSha256"] == anchor["inputsSha256"]
        and proof["receipt"] in state["checkerReceipts"]
        and proof["identity"]
        == sha(live / key(proof["directory"]) / "link/products" / (identifier(proof["name"]) + ".verdict")),
        "unrelated parent publication",
    )
    return root, plan, state, anchor


def capture_argv(argv, cwd, env_id, grant, grant_sha):
    require(
        str(argv[0]) == str(BIN) and all(isinstance(s, str) and s for s in argv),
        "unsupported operator command",
    )
    require(
        grant_sha == sha(grant) and sha(BIN) == read(grant)["cliSha256"], "authority or host binary drift"
    )
    env = BASE_ENV | {"PROVEN_AUTHORITY": str(grant), "PROVEN_AUTHORITY_SHA256": grant_sha}
    if env_id is not None:
        env["PROVEN_RUN_ID"] = identifier(env_id)
    return {"argv": list(argv), "cwd": str(direct(Path(cwd), True)), "envRunId": env_id}, env


def observe(trace, processes, *, launcher=BIN):
    """Count successful candidate, build-system or verifier launches.

    The CLI and the separately pinned acceptance checker belong to the
    trusted controller. Negative static flows permit those two only.
    Reject ambiguity in split/resumed trace lines.
    """
    starts = {}
    launches = []
    for line in direct(trace).read_text().splitlines():
        match = re.fullmatch(r"\s*(\d+)\s+(.*)", line)
        require(match, "unexpected launch trace prefix")
        pid, text = match.groups()
        if text.startswith(("--- ", "+++ ")):
            continue
        if text.endswith("<unfinished ...>"):
            require(pid not in starts, "overlapping exec calls")
            starts[pid] = text.removesuffix("<unfinished ...>")
            continue
        if text.startswith("<... exec"):
            require(pid in starts and " resumed>" in text, "unmatched resumed exec")
            text = starts.pop(pid) + text.split(" resumed>", 1)[1]
        entry = re.fullmatch(r'execve(?:at\([^,]*, |\()"([^"\\]*)".*\)\s+=\s+(-?[0-9]+)(?: .*)?', text)
        require(entry, f"unsupported process event for PID {pid}")
        path, status = entry.groups()
        if status == "0":
            launches.append({"pid": int(pid), "path": path})
    require(
        not starts and launches and launches[0]["path"] == str(launcher), "incomplete launcher observation"
    )
    # Include child wrappers and compiler helpers. Record the full list so
    # an independent reviewer can inspect every classified launch.
    checker_launches = [item for item in launches if re.fullmatch(r"/proc/self/fd/\d+", item["path"])]
    require(
        len(checker_launches) == len(processes), "descriptor executions and measured checker sessions differ"
    )
    count = len(launches) - 1 - len(checker_launches)
    return count, launches


def live(process, app, run, expected):
    """Verify the actual child image and a response from its loopback socket."""
    binary = direct(app / "out" / run / "bin" / expected["name"])
    require(sha(binary) == expected["identity"], "foreign server on disk")
    deadline = time.monotonic() + 240
    uri = Path(f"/proc/{process.pid}/exe")
    while time.monotonic() < deadline and process.poll() is None:
        try:
            target = uri.readlink()
        except FileNotFoundError:
            time.sleep(0.05)
            continue
        if target == binary:
            try:
                stream = socket.create_connection(("127.0.0.1", 8080), timeout=1)
            except OSError:
                time.sleep(0.05)
                continue
            with stream:
                stream.settimeout(4)
                port = stream.getpeername()[1]
                stream.sendall(b"GET /health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
                with stream.makefile("rb") as response:
                    raw = response.read(65536)
            header, sep, body = raw.partition(b"\r\n\r\n")
            require(
                sep and header.startswith(b"HTTP/1.1 200 ") and decode(body) == {"ok": True},
                "listener check failed",
            )
            with uri.open("rb") as f:
                identity = hashlib.file_digest(f, "sha256").hexdigest()
            require(
                identity == expected["identity"] and uri.readlink() == binary and process.poll() is None,
                "listener identity changed",
            )
            process.terminate()
            return {
                "pid": process.pid,
                "elf": str(binary.relative_to(app)),
                "sha256": identity,
                "port": port,
                "response": raw.decode(),
            }
        time.sleep(0.05)
    raise ValueError("published listener failed to start")


def invoke(profile, cmd, raw, *, stage=None, trace=False, server=None):
    """Capture original streams on disk before decoding or evaluating them."""
    raw.mkdir(parents=True)
    record, env = capture_argv(
        cmd["argv"], cmd["cwd"], cmd["envRunId"], profile.authority, profile.authority_sha
    )
    save(raw / "request.json", record | {"grantSha256": profile.authority_sha})
    argv = record["argv"]
    if trace:
        require(server is None, "listener cannot be traced")
        requests = profile.private / "checker/requests"
        before = set(requests.glob("*/process.json"))
        argv = [
            str(STRACE),
            "-f",
            "--seccomp-bpf",
            "-qq",
            "-s",
            "512",
            "-e",
            "trace=execve,execveat",
            "-o",
            str(raw / "launch.trace"),
            *argv,
        ]
    start = time.monotonic_ns()
    with (
        (raw / "stdout").open("xb") as out,
        (raw / "stderr").open("xb") as err,
        subprocess.Popen(
            argv,
            cwd=record["cwd"],
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=out,
            stderr=err,
            start_new_session=True,
        ) as proc,
    ):
        try:
            if server is not None:
                result = live(proc, profile.app, *server)
                save(raw / "listener.json", result)
                record["controllerStopped"] = True
            status = proc.wait(timeout=45 if server is not None else profile.plan["timeoutSeconds"] + 180)
        except BaseException:
            if proc.poll() is None:
                os.killpg(proc.pid, signal.SIGKILL)
            raise
    end = time.monotonic_ns()
    record.update(
        status=status,
        startNs=start,
        finishNs=end,
        stdout=(raw / "stdout").read_bytes().decode(),
        stderr=(raw / "stderr").read_bytes().decode(),
    )
    if trace:
        processes = {}
        for path in sorted(set(requests.glob("*/process.json")) - before):
            folder = path.parent
            session = read(folder / "session.json")
            require(session["checker"]["elf"] == sha(profile.bundle / "checker/program"), "unknown checker")
            processes[folder.name] = {"session": session, "process": read(path)}
        count, launches = observe(raw / "launch.trace", processes)
        save(raw / "checker-processes.json", processes)
        save(raw / "launches.json", launches)
        record.update(codeRuns=count, stage=stage, exit=status)
    save(raw / "observed.json", record)
    return record


def external_validator(script, arguments, output):
    """Run only preselected, independent validators with a stripped environment."""
    require(
        script in ("tests/policy/check.py", "tests/cli/transcripts.py", "tests/report/validate.py"),
        "invalid validator",
    )
    exe = VALIDATOR if script == "tests/report/validate.py" else Path("/usr/bin/python3")
    result = subprocess.run(
        [exe, "-IB", str(REPO / script), *arguments],
        stdin=subprocess.DEVNULL,
        env=BASE_ENV,
        capture_output=True,
        check=False,
        timeout=240,
    )
    put(output.with_suffix(".stdout"), result.stdout)
    put(output.with_suffix(".stderr"), result.stderr)
    require(result.returncode == 0, f"independent {script} rejected captures, see {output}")
    return result.stdout
