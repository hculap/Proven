"""Reviewed trial data between two operators, with no executable checkout.

An isolated bare object store tracks a single, fresh per-trial ref containing
one bounded JSON document per commit. Writers strictly alternate. The service
never evaluates a Git path, argument, URL or executable from the document.
The model sees neither this transport nor its credentials. Only synthetic
public inputs, public product responses and digests can be transmitted.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import time
from pathlib import Path

REMOTE = "https://github.com/hculap/Proven.git"
LIMIT = 8 * 1024 * 1024
TRIAL = re.compile("[0-9a-f]{32}")
OID = re.compile("[0-9a-f]{40}")
PIN = re.compile("[0-9a-f]{64}")
FORBIDDEN = re.compile(
    r"(?i)bearer\s+\S+|-----BEGIN [^-]*PRIVATE KEY|github_pat_|gh[pousr]_[a-z0-9]{30,}"
    r"|sk-[a-z0-9_-]{20,}|authorization:|\.zsh_secrets|/\.ssh/|/\.secrets/|"
    r"/operator/auth\.json|x-access-token:|://[^/\s:]+:[^/\s]+@"
)


class Refusal(ValueError):
    pass


def require(result, why):
    if not result:
        raise Refusal(why)


def canonical(obj):
    return (
        json.dumps(
            obj,
            sort_keys=True,
            ensure_ascii=False,
            allow_nan=False,
            separators=(",", ":"),
        ).encode()
        + b"\n"
    )


def digest(data):
    return hashlib.sha256(data).hexdigest()


def identity(obj):
    return digest(canonical(obj))


def unique(items):
    result = dict(items)
    require(len(items) == len(result), "ambiguous object")
    return result


def decode(raw):
    require(type(raw) is bytes and 0 < len(raw) <= LIMIT, "unbounded record")
    return json.loads(raw.decode("utf-8"), object_pairs_hook=unique)


def write_once(path, data):
    path.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
    with path.open("xb") as file:
        file.write(data)
        file.flush()
        os.fsync(file.fileno())


def public(doc):
    value = canonical(doc)
    require(
        len(value) <= LIMIT and not FORBIDDEN.search(value.decode()),
        "non-public or oversized record",
    )
    return value


class Channel:
    def __init__(
        self,
        base: Path,
        trial: str,
        control: str,
        worker: bool,
        *,
        local: Path | None = None,
    ):
        require(TRIAL.fullmatch(trial) and PIN.fullmatch(control), "unbound session")
        self.base = base.absolute()
        self.repo = self.base / "frames.git"
        self.ref = "refs/heads/trials/data/" + trial
        self.trial = trial
        self.control = control
        self.worker = worker
        self.sequence = 0
        self.tip = None
        if local is not None:
            require(
                local.resolve(strict=True) == local and local.is_dir(),
                "expected a local test repository",
            )
            self.url = str(local)
        else:
            self.url = REMOTE
        base.mkdir(mode=0o700, parents=True, exist_ok=False)
        self.git(
            "init",
            "--bare",
            "--template=",
            "--initial-branch=empty",
            str(self.repo),
            init=True,
        )

    def git(self, *args, raw=b"", init=False, network=False):
        root = [] if init else ["--git-dir", str(self.repo)]
        # Keep credentials in the networking operator only. CLI and projects
        # run under an entirely separate mount, user and process namespace.
        env = {
            "PATH": "/usr/bin:/bin:/usr/local/bin",
            "HOME": str(self.base),
            "GIT_AUTHOR_NAME": "Proven trial operator",
            "GIT_COMMITTER_NAME": "Proven trial operator",
            "GIT_AUTHOR_EMAIL": "noreply@users.noreply.github.com",
            "GIT_COMMITTER_EMAIL": "noreply@users.noreply.github.com",
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": "/dev/null",
            "GIT_TERMINAL_PROMPT": "0",
            "LC_ALL": "C",
        }
        cfg = [
            "-c",
            "core.hooksPath=/dev/null",
            "-c",
            "fetch.fsckObjects=true",
            "-c",
            "protocol.ext.allow=never",
        ]
        if network and self.url == REMOTE:
            cfg += ["-c", "credential.helper=!gh auth git-credential"]
            if self.worker:
                env["GH_TOKEN"] = os.environ["GH_TOKEN"]
            else:
                env["GH_CONFIG_DIR"] = str(Path.home() / ".config/gh")
                if "GH_TOKEN" in os.environ:
                    env["GH_TOKEN"] = os.environ["GH_TOKEN"]
        cmd = ["/usr/bin/git", *root, *cfg, *args]
        call = subprocess.run(
            cmd,
            cwd=self.base,
            env=env,
            input=raw,
            capture_output=True,
            timeout=60,
            check=False,
        )
        if call.returncode:
            # A Git transport error is infrastructure failure. Never relay
            # credential-bearing stderr into a measurement or conversation.
            raise OSError("git " + args[0] + " failed with " + str(call.returncode))
        return call.stdout

    def head(self):
        value = (
            self.git("ls-remote", "--refs", self.url, self.ref, network=True)
            .decode()
            .strip()
        )
        if not value:
            return None
        name, ref = value.split("\t")
        require(OID.fullmatch(name) and ref == self.ref, "wrong session ref")
        return name

    def packet(self, role, content):
        return public(
            {
                "version": 1,
                "control": self.control,
                "trial": self.trial,
                "sequence": self.sequence,
                "previous": self.tip,
                "worker": role,
                "content": content,
            }
        )

    def record(self, tip, data):
        require(OID.fullmatch(tip) and tip != self.tip, "invalid transition")
        write_once(self.base / f"{self.sequence:04d}-{tip}.json", data)
        write_once(
            self.base / f"{self.sequence:04d}.clock",
            canonical(
                {
                    "wallNs": time.time_ns(),
                    "monotonicNs": time.monotonic_ns(),
                    "id": tip,
                    "frame": digest(data),
                }
            ),
        )
        self.tip = tip
        self.sequence += 1

    def send(self, content):
        require(self.sequence % 2 == int(self.worker), "unexpected writer")
        require(type(content) is dict, "object required")
        frame = self.packet(self.worker, content)
        blob = self.git("hash-object", "-w", "--stdin", raw=frame).strip()
        tree = (
            self.git("mktree", raw=b"100644 blob " + blob + b"\tframe.json\n")
            .strip()
            .decode()
        )
        parent = ["-p", self.tip] if self.tip else []
        tip = (
            self.git(
                "commit-tree",
                tree,
                *parent,
                "-m",
                f"test: record isolated trial observation {self.sequence}",
            )
            .decode()
            .strip()
        )
        require(OID.fullmatch(tip), "invalid frame commit")
        for attempt in range(3):
            try:
                self.git(
                    "push", "--porcelain", self.url, tip + ":" + self.ref, network=True
                )
                break
            except (OSError, subprocess.TimeoutExpired):
                current = self.head()
                if current == tip:
                    break
                if current != self.tip or attempt == 2:
                    raise
        self.record(tip, frame)
        return tip

    def poll(self):
        require(self.sequence % 2 != int(self.worker), "unexpected reader")
        head = self.head()
        if head == self.tip:
            return None
        require(head is not None, "lost predecessor")
        self.git(
            "fetch",
            "--no-tags",
            "--no-write-fetch-head",
            self.url,
            self.ref,
            network=True,
        )
        parents = self.git("rev-list", "--parents", "-1", head).decode().split()
        require(
            parents == [head] + ([self.tip] if self.tip else []),
            "out-of-order or substituted observation",
        )
        fields = self.git("ls-tree", "-z", head)
        match = re.fullmatch(rb"100644 blob ([0-9a-f]{40})\tframe\.json\x00", fields)
        require(match, "foreign file or mode")
        oid = match[1].decode()
        require(
            0 < int(self.git("cat-file", "-s", oid)) <= LIMIT, "oversized observation"
        )
        data = self.git("cat-file", "blob", oid)
        message = decode(data)
        require(
            type(message) is dict
            and type(message.get("content")) is dict
            and self.packet(not self.worker, message["content"]) == data,
            "changed channel binding",
        )
        self.record(head, data)
        return message["content"]

    def receive(self, deadline, *, interval=5, active=None):
        failures = 0
        while time.monotonic() < deadline:
            if active is not None:
                active()
            try:
                item = self.poll()
                failures = 0
                if item is not None:
                    return item
            except (OSError, subprocess.TimeoutExpired):
                failures += 1
                if failures >= 4:
                    raise
            time.sleep(min(interval, max(0, deadline - time.monotonic())))
        raise TimeoutError("no response before the trial deadline")
