"""Independent operator primitives. Never import or execute the tested application modules."""

import hashlib
import json
import os
import re
import stat
import subprocess
import time
from pathlib import Path

HERE = Path(__file__).absolute().parent
REPO = HERE.parents[1]
OBSERVE = REPO / "tests/sdk/observer/controller.sh"
PLATFORM = "x86_64-linux-v3"
COMPILER = "lib/upstream/rattle/build/rattle"


def require(ok, detail):
    if not ok:
        raise ValueError(detail)


def digest(value):
    return hashlib.sha256(value).hexdigest()


def canonical(value):
    return digest(json.dumps(value, separators=(",", ":"), sort_keys=True).encode())


def checksum(value):
    require(isinstance(value, str) and re.fullmatch("[0-9a-f]{64}", value), "invalid SHA-256")
    return value


def direct(path, directory=False):
    mode = path.lstat().st_mode
    require(
        (stat.S_ISDIR(mode) if directory else stat.S_ISREG(mode))
        and path.is_absolute()
        and path.resolve(strict=True) == path,
        f"missing or indirect operator input {path}",
    )
    return path


def local(root, name):
    require(
        isinstance(name, str)
        and name
        and name.isprintable()
        and "\\" not in name
        and all(part not in ("", ".", "..") for part in name.split("/")),
        "invalid relative path",
    )
    path = root / name
    require(path.resolve() == path, f"indirect path {name}")
    return path


def token(value):
    require(
        isinstance(value, str) and re.fullmatch("[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}", value),
        "unsafe session identifier",
    )
    return value


def fresh(path):
    direct(path.parent, True)
    require(path.resolve() == path and not path.is_symlink(), "indirect output")
    path.mkdir(mode=0o700)
    return path


def sha(path):
    with direct(path).open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def unique(rows):
    record = dict(rows)
    require(len(rows) == len(record), "duplicate JSON key")
    return record


def invalid(value):
    raise ValueError(f"nonfinite JSON value {value}")


def parse(data):
    return json.loads(data, object_pairs_hook=unique, parse_constant=invalid)


def read(path, expected=None):
    raw = direct(path).read_bytes()
    if expected is not None:
        require(digest(raw) == checksum(expected), f"changed trusted record {path}")
    return parse(raw)


def write(path, data):
    with path.open("x", encoding="utf-8") as file:
        print(json.dumps(data, sort_keys=True, indent=2, allow_nan=False, ensure_ascii=False), file=file)
    return sha(path)


def tree(root):
    """Only direct files are accepted in a project, approval or evidence tree."""
    direct(root, True)
    values = {}
    pending = [root]
    while pending:
        for path in pending.pop().iterdir():
            if path.is_dir():
                pending.append(direct(path, True))
            else:
                require(path.lstat().st_nlink == 1, f"linked file {path}")
                values[path.relative_to(root).as_posix()] = sha(path)
    require(values, f"empty input {root}")
    return values


def hosted():
    require(
        os.geteuid()
        and os.uname().machine == "x86_64"
        and os.uname().sysname == "Linux"
        and os.environ.get("GITHUB_ACTIONS") == "true"
        and os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted"
        and os.environ.get("RUNNER_ARCH") == "X64",
        "dedicated GitHub-hosted Linux x86-64 worker required",
    )
    direct(Path(os.environ["RUNNER_TEMP"]), True)
    source = os.environ["GITHUB_SHA"]
    require(re.fullmatch("[0-9a-f]{40}", source), "unbound controller")
    run, attempt = os.environ["GITHUB_RUN_ID"], os.environ["GITHUB_RUN_ATTEMPT"]
    require(run.isdecimal() and attempt.isdecimal(), "invalid hosted run")
    return {
        "controller": source,
        "runId": f"gh-{run}-{attempt}",
        "job": os.environ["GITHUB_JOB"],
        "image": [os.environ["ImageOS"], os.environ["ImageVersion"]],
        "kernel": list(os.uname()),
        "timeNs": time.time_ns(),
    }


def capture(out, name, args, allow=(0,), *, markers=False):
    """Preserve stdout, stderr, monotonic timing and the peak from GNU time."""
    raw = fresh(out / name)
    env = {"PATH": "/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL": "C.UTF-8", "TZ": "UTC"}
    if markers:
        for key in ("GITHUB_ACTIONS", "RUNNER_ENVIRONMENT", "RUNNER_ARCH", "RUNNER_TEMP"):
            env[key] = os.environ[key]
    argv = [os.fspath(word) for word in args]
    write(
        raw / "invocation.json",
        {
            "argv": argv,
            "cwd": str(REPO),
            "environment": env,
            "clock": "CLOCK_MONOTONIC",
            "startUtcNs": time.time_ns(),
        },
    )
    print(f"{name} starting", flush=True)
    start = time.monotonic_ns()
    with (raw / "stdout").open("xb") as stdout, (raw / "stderr").open("xb") as stderr:
        code = subprocess.run(
            ["/usr/bin/time", "-f", "%M", "-o", raw / "peak-kib", "--", *argv],
            cwd=REPO,
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=stdout,
            stderr=stderr,
            check=False,
        ).returncode
    end = time.monotonic_ns()
    event = {
        "startNs": start,
        "endNs": end,
        "elapsedNs": end - start,
        "exit": code,
        "stdoutSha256": sha(raw / "stdout"),
        "stderrSha256": sha(raw / "stderr"),
        "peakProcessKiB": int((raw / "peak-kib").read_text().splitlines()[-1]),
    }
    write(raw / "process.json", event)
    print(f"{name} exited {code} after {(end - start) / 1e9:.2f} seconds", flush=True)
    if code not in allow:
        with (raw / "stderr").open("rb") as stream:
            stream.seek(max(0, stream.seek(0, 2) - 2048))
            print(stream.read().decode(errors="replace"), flush=True)
        raise RuntimeError(f"{name} exited {code}")
    return event
