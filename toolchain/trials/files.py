"""Bounded snapshots at the untrusted trial boundary. Data never conveys authority."""

from __future__ import annotations

import contextlib
import os
import re
import stat
from pathlib import Path

from toolchain.trials.channel import (
    LIMIT,
    TRIAL,
    canonical,
    decode,
    digest,
    public,
    require,
)

DIRECT = os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK
DIR = DIRECT | os.O_DIRECTORY | os.O_RDONLY
PART = re.compile(r"[A-Za-z0-9_][A-Za-z0-9._-]{0,99}")
APPLICATION = re.compile(r"[a-z][a-z0-9_-]{0,63}")
CALL = re.compile(r"([0-9a-f]{32})\.call")
TEXT = 512 * 1024
MAX_FILES = 400
MAX_INPUT = 3 * 1024 * 1024
SKILLS = ("skills/", ".agents/skills/", ".claude/skills/")
ENTRY = ("AGENTS.md", "CLAUDE.md")


def usable(name):
    parts = name.split("/")
    return len(parts) <= 12 and all(
        PART.fullmatch(x) or x in (".agents", ".claude") for x in parts
    )


def valid(files):
    require(type(files) is dict and len(files) <= MAX_FILES, "source count")
    for p, s in files.items():
        require(
            usable(p)
            and p.split("/")[0] != "out"
            and isinstance(s, str)
            and "\0" not in s
            and len(s.encode()) <= TEXT,
            "unexpected source path, generated output, non-text or size",
        )
    require(len(public(files)) <= MAX_INPUT, "project input limit")
    return files


def fingerprint(files):
    return {path: digest(value.encode()) for path, value in valid(files).items()}


def capture(fd, name, limit, *, data=False):
    handle = os.open(name, DIRECT | os.O_RDONLY, dir_fd=fd)
    with os.fdopen(handle, "rb") as stream:
        m = os.fstat(handle)
        require(
            stat.S_ISREG(m.st_mode)
            and m.st_nlink == 1
            and m.st_uid == os.geteuid()
            and m.st_mode & 0o7111 == 0
            and m.st_size <= limit,
            "non-regular, linked, executable or oversized input",
        )
        raw = stream.read(limit + 1)
        n = os.fstat(handle)
        require(
            len(raw) == m.st_size and n.st_ctime_ns == m.st_ctime_ns, "input changed"
        )
    if data:
        return raw
    return raw.decode("utf-8")


@contextlib.contextmanager
def directory(root, fd=None):
    child = os.open(root, DIR, dir_fd=fd)
    try:
        require(os.fstat(child).st_uid == os.geteuid(), "different account")
        yield child
    finally:
        os.close(child)


def snapshot(root, *, operator_outputs=False):
    """Descend only by descriptors. Reject unknown nodes, including empty links."""
    result = {}
    remaining = MAX_INPUT
    count = 0

    def visit(base, fd):
        nonlocal remaining, count
        with os.scandir(fd) as entries:
            for entry in entries:
                name = base + entry.name
                if operator_outputs and name == "out":
                    require(
                        entry.is_dir(follow_symlinks=False), "indirect operator output"
                    )
                    continue
                count += 1
                require(count <= MAX_FILES and usable(name), "path or count")
                if entry.is_dir(follow_symlinks=False):
                    with directory(entry.name, fd) as child:
                        visit(name + "/", child)
                else:
                    require(
                        entry.is_file(follow_symlinks=False),
                        "non-regular project input",
                    )
                    result[name] = capture(fd, entry.name, min(remaining, TEXT))
                    remaining -= len(result[name].encode())

    with directory(root) as fd:
        visit("", fd)
    return valid(result)


def create(root: Path, files: dict[str, str]):
    """Create a new direct subtree only. Do not follow an agent's directory links."""
    valid(files)
    require(usable(root.name), "unsafe destination")
    with directory(root.parent) as fd:
        os.mkdir(root.name, 0o700, dir_fd=fd)
        with directory(root.name, fd) as top:
            for name, value in sorted(files.items()):
                *parts, leaf = name.split("/")
                with contextlib.ExitStack() as stack:
                    here = top
                    for part in parts:
                        with contextlib.suppress(FileExistsError):
                            os.mkdir(part, 0o700, dir_fd=here)
                        here = stack.enter_context(directory(part, here))
                    output = os.open(
                        leaf,
                        os.O_WRONLY | os.O_CREAT | os.O_EXCL | DIRECT,
                        0o600,
                        dir_fd=here,
                    )
                    with os.fdopen(output, "wb") as stream:
                        stream.write(value.encode())
    require(snapshot(root) == files, "writing the public view changed its contents")


def visible(files, arm):
    require(arm in ("A", "B", "C", "T13", "G7", "calibration"), "unknown study arm")
    return {
        k: v for k, v in valid(files).items() if arm != "A" or not k.startswith(SKILLS)
    }


def supplement(files, arm, starter):
    """Keep installed bytes identical under all arms without exposing hidden skills."""
    valid(files)
    reference = visible(starter, arm)
    require(
        {k: v for k, v in files.items() if k.startswith(SKILLS) or k in ENTRY}
        == {k: v for k, v in reference.items() if k.startswith(SKILLS) or k in ENTRY},
        "different protected training materials",
    )
    return valid({**files, **{k: v for k, v in starter.items() if k not in reference}})


def inbox(channel):
    with directory(channel) as top:
        with os.scandir(top) as entries:
            paths = []
            for i, entry in enumerate(entries):
                require(i < 64, "unexpected command backlog")
                if CALL.fullmatch(entry.name):
                    paths.append(entry.name)
        if not paths:
            return None
        name = min(paths)
        raw = capture(top, name, 1024 * 1024, data=True)
        os.unlink(name, dir_fd=top)
    packet = decode(raw)
    require(
        set(packet) == {"id", "cwd", "request"} and packet["id"] + ".call" == name,
        "changed command envelope",
    )
    return packet


def respond(channel, request_id, answer):
    require(
        TRIAL.fullmatch(request_id)
        and set(answer) == {"code", "stdout", "stderr"}
        and type(answer["code"]) is int
        and answer["code"] in (0, 2, 3, 4, 5, 6)
        and all(isinstance(answer[k], str) for k in ("stdout", "stderr")),
        "invalid operator response",
    )
    data = canonical({"id": request_id, **answer})
    require(len(data) <= LIMIT, "oversized operator response")
    with directory(channel) as fd:
        temp = request_id + ".partial"
        handle = os.open(
            temp, DIRECT | os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600, dir_fd=fd
        )
        with os.fdopen(handle, "wb") as stream:
            stream.write(data)
        os.rename(temp, request_id + ".reply", src_dir_fd=fd, dst_dir_fd=fd)
