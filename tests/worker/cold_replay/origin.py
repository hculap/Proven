"""Materialize only authenticated Git blobs. Never use an archived or local worktree."""

import os
from pathlib import Path
import re
import stat
import subprocess
import sys

HERE = Path(__file__).absolute().parent
sys.path.insert(0, str(HERE))
from bound import ATTEMPT, ATTEMPT_SHA, MIB, RESOURCE, RESOURCE_SHA, WF, WORKFLOW_SHA
from bound import both, fields, hosted, need, pinned, raw, sha

# These earlier manifest digests apply only to historical source controls.
# bound.pinned() requires the new cold revision and source digest before any replay.
HISTORICAL = {
    "05c5270c5df72b31295c159a936e064029ae6ba755b26c6ff9aab9d5f7f5aae3",
    "9bd4d8c50a644ad5f6c79ba487512b0157de5de6585e4b40407016a939a0c8bd",
}
EARLIER = "004e3365e0b4a1a55dbd22d6eaeb985df68956e99feec4466122b8910ba52dc8"
ENGINEERING = "db04b85904fa82b9db485a72706d02041685d8ba9526554693843429ff146b83"

INPUTS = (
    WF, *(f"toolchain/worker/companion/*.{ext}" for ext in ("py", "json", "sh", "txt")),
    "toolchain/iteration/loopback/*.py", "toolchain/iteration/loopback/guest.sh",
    "toolchain/iteration/appliance/*.py", "toolchain/iteration/hostcost.py",
    "toolchain/iteration/probe.py", "toolchain/iteration/seal.sh", "toolchain/actions.py",
    "toolchain/m0/experiment.py", "toolchain/m0/library.py",
    "toolchain/iteration/driver/ticket/operator/*.py",
    "toolchain/guest.sh", "toolchain/swap.sh", "toolchain/pins.env",
    "toolchain/artifacts.py", "toolchain/cycle/rust.sh",
    "toolchain/worker/ticket/*.py", "toolchain/worker/ticket/*.sha256",
)
INVALID = re.compile(r"(^|/)\.env(?:$|\.)|\.pem$|credential|secret|ssh_key|"
                     r"(^|/)__pycache__(/|$)|\.py[co]$", re.I)


def git(*args, data=b""):
    return subprocess.check_output(
        ["/usr/bin/git", "--no-replace-objects", "--git-dir=/git", *args],
        input=data, timeout=100, stderr=subprocess.DEVNULL,
        env={"PATH": "/usr/bin:/bin", "LC_ALL": "C", "GIT_CONFIG_NOSYSTEM": "1",
             "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_ALLOW_PROTOCOL": "",
             "GIT_OPTIONAL_LOCKS": "0", "GIT_NO_LAZY_FETCH": "1"},
    )


def safe(name):
    need(name and not INVALID.search(name) and not set(name.split("/")) & {"", ".", "..", ".git"}
         and all(c.isprintable() for c in name) and "\\" not in name, "unsafe source path")


def manifest(tree):
    return b"".join(tree[k].encode() + b"  " + k.encode() + b"\n" for k in sorted(tree))


def materialize(root, revision, pin):
    need(re.fullmatch("[0-9a-f]{40}", revision)
         and git("rev-parse", "--verify", revision + "^{commit}") == (revision + "\n").encode(),
         "missing source revision")
    entries = git("ls-tree", "-rlz", revision)
    need(entries.endswith(b"\0") and len(entries) < 4 * MIB, "unbounded tree")
    table = {}
    total = 0
    for row in entries[:-1].split(b"\0"):
        meta, name = row.decode("utf-8").split("\t")
        safe(name)
        mode, kind, oid, length = meta.split()
        length = int(length)
        need(mode in ("100644", "100755") and kind == "blob" and name not in table
             and re.fullmatch("[0-9a-f]{40}", oid) and 0 <= length <= 16 * MIB, "invalid tracked blob")
        total += length
        table[name] = oid.encode(), length, int(mode, 8) & 0o555
    need(len(table) <= 8192 and total <= 160 * MIB, "excessive operator tree")
    stream = git("cat-file", "--batch", data=b"".join(row[0] + b"\n" for row in table.values()))
    root.mkdir(mode=0o700)
    cursor = 0
    roster = {}
    for name, (oid, length, mode) in table.items():
        end = stream.index(b"\n", cursor)
        need(stream[cursor:end].split() == [oid, b"blob", str(length).encode()], "wrong tracked object")
        cursor = end + 1
        data = stream[cursor:cursor + length]
        cursor += length
        need(stream[cursor:cursor+1] == b"\n", "truncated Git blob")
        cursor += 1
        target = root / name
        target.parent.mkdir(parents=True, exist_ok=True)
        with target.open("xb") as out:
            out.write(data)
        target.chmod(mode)
        roster[name] = sha(data)
    need(cursor == len(stream) and sha(manifest(roster)) == pin, "different Git tree or source manifest")
    return measured(root, pin)


def measured(root, expected):
    roster = {}
    total = 0
    for path in root.rglob("*"):
        key = path.relative_to(root).as_posix()
        safe(key)
        st = path.lstat()
        if stat.S_ISDIR(st.st_mode):
            continue
        total += st.st_size
        need(stat.S_IMODE(st.st_mode) in (0o444, 0o555) and len(roster) < 8192
             and total <= 160 * MIB, "unexpected fresh controller member")
        roster[key] = sha(raw(path, limit=16 * MIB))
    need(sha(manifest(roster)) == expected
         and raw(root / "toolchain/worker/companion/trial.txt") == b"commission-library-01\n",
         "different controller or unreviewed workflow")
    if expected in HISTORICAL:
        need(roster[WF] == EARLIER and RESOURCE not in roster, "wrong historical workflow")
    else:
        profile(roster)
    return roster


def profile(tracked):
    fields(tracked, {WF: WORKFLOW_SHA, RESOURCE: RESOURCE_SHA, ATTEMPT: ATTEMPT_SHA},
           "different commissioning workflow, resource wrapper or attempt marker")


def copies(root, tracked, evidence, roster):
    need(raw(evidence / "builder/proven.sha256") == manifest(tracked), "different builder sources")
    observed = {k.removeprefix("engineering/"): v for k, v in roster.items() if k.startswith("engineering/")}
    required = {p.relative_to(root).as_posix() for pattern in INPUTS for p in root.glob(pattern)}
    both(observed, {k: tracked[k] for k in required}, "different or missing engineering source")
    if RESOURCE in tracked:
        profile(observed)
        subset = {"engineering/" + k: v for k, v in observed.items()}
        need(len(subset) == 87 and sha(manifest(subset)) == ENGINEERING, "different cold engineering closure")


def frozen(*paths):
    for path in paths:
        need(path.resolve(strict=True) == path and os.statvfs(path).f_flag & os.ST_RDONLY,
             "expected isolated read-only inputs")


def failure(error):
    # Avoid echoing log text, command arguments, private paths or any payload.
    frames = []
    trace = error.__traceback__
    while trace:
        item = Path(trace.tb_frame.f_code.co_filename)
        if item.parent == HERE:
            frames.append(f"{item.name}@{trace.tb_lineno}")
        trace = trace.tb_next
    return type(error).__name__ + " " + " ".join(frames)


if __name__ == "__main__":
    try:
        frozen(HERE, Path("/records"), Path("/pins.json"), Path("/git/objects"))
        campaign = pinned(Path("/pins.json"), sys.argv[1])
        hosted(Path("/records"), campaign)
        tree = materialize(Path("/stage/operator"), campaign["revision"], campaign["sourcesSha256"])
        print("Verified hosted envelope and fresh Git blobs", len(tree))
    except Exception as error:
        sys.exit("REFUSED before controller import " + failure(error))
