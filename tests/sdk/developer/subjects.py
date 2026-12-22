"""Independent installed Hello snapshots, authority and control preimages."""

import hashlib
import json
import re
from pathlib import Path

from probes import local, parse, require, sha

SDK = Path("/sdk")
BINARY = SDK / "bin/proven"
GUEST = Path("/work/guest")
APP = GUEST / "my-api"
CONTROLS = Path("/operator/controls")
RAW = Path("/result")
SUITES = ("checks", "dev", "background", "strict")
ENV = {
    "HOME": str(GUEST / "home"),
    "TMPDIR": str(GUEST / "tmp"),
    "XDG_CACHE_HOME": str(GUEST / "cache"),
    "PATH": "/sdk/bin:/usr/bin:/bin",
    "LANG": "C.UTF-8",
    "LC_ALL": "C.UTF-8",
    "TZ": "UTC",
}
VERSION = "2026-07-28"
PREFIX = "io.modelcontextprotocol/"
GOAL = "initial-returns-clause-examples"
PROOF = "proofs/Lib.antt"
STALE = "specs/Witnesses.antt"
# Canonical digest of the original, independently authored toolchain/cli/hello-control.json.
FIXTURE = "fc039d1da6907249e406b8cd2b501dcd36c46ef5f567fe1c1ea4148467da2f0b"
DOCUMENTS = ("projects.json", "reviews/hello-edited.json")


def encode(obj):
    return json.dumps(
        obj, sort_keys=True, ensure_ascii=False, separators=(",", ":"), allow_nan=False
    ).encode()


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def identity(obj):
    return digest(encode(obj))


def checksum(value):
    require(
        isinstance(value, str) and re.fullmatch("[0-9a-f]{64}", value),
        "invalid SHA-256",
    )
    return value


def token(value):
    require(
        isinstance(value, str) and re.fullmatch("p-[0-9a-f]{32}", value),
        "invalid run or invocation",
    )
    return value


def direct(root, key):
    path = local(root, key)
    require(path.is_file() and path.stat().st_nlink == 1, "not a private file " + key)
    return path


def read(path, pin=None):
    require(not path.is_symlink() and path.is_file(), "not a direct JSON file")
    raw = path.read_bytes()
    if pin is not None:
        require(digest(raw) == checksum(pin), "digest changed for " + path.name)
    return parse(raw)


def write(path, obj):
    with path.open("xb") as stream:
        stream.write(encode(obj) + b"\n")


def files(root, skip_out=False):
    """No shortcuts through links, even for an excluded top-level out directory."""
    require(root.is_dir() and not root.is_symlink(), "missing or indirect tree")
    result = {}
    for path in root.iterdir():
        require(not path.is_symlink(), "unexpected symlink")
        name = path.name
        if skip_out and name == "out":
            require(path.is_dir(), "unexpected output location")
        elif path.is_dir():
            result.update(
                {name + "/" + key: value for key, value in files(path).items()}
            )
        else:
            result[name] = sha(direct(root, name))
    return result


def sub(data, prefix):
    return {
        key[len(prefix) :]: value
        for key, value in data.items()
        if key.startswith(prefix)
    }


def changed(before, changes):
    after = before.copy()
    for path, row in changes.items():
        new = digest(row["text"].encode())
        require(new != before[path] == row["before"], "different edit preimage " + path)
        after[path] = new
    return after


class Subjects:
    def __init__(self, controls, pin, lock, documents):
        self.plan = plan = read(direct(controls, "plan.json"), pin)
        manifest = read(lock, plan["sdkLockSha256"])
        self.compiler = checksum(manifest["origin"]["compilerSha256"])
        self.revision = plan["release"]["revision"]
        self.cli = checksum(plan["cliSha256"])
        require(
            re.fullmatch("[0-9a-f]{40}", self.revision)
            and self.revision == manifest["origin"]["sourceRevision"]
            and plan["custom"] is False
            and {p.name for p in controls.iterdir()}
            == {"plan.json", "broken.json", "restored.json"},
            "unexpected release or additional controls",
        )
        entries = {
            k: checksum(v["sha256"])
            for k, v in manifest["entries"].items()
            if v["kind"] == "file"
        }
        self.bundle = bundle = sub(entries, "share/")
        fixture = self.fixture = plan["fixture"]
        require(
            identity(fixture) == FIXTURE
            and fixture["goal"] == GOAL
            and fixture["editedMessage"] == "Hello, Proven!"
            and fixture["broken"].keys() == {PROOF}
            and plan["cacheContents"] == sub(entries, "lib/upstream-cache/")
            and plan["cacheContents"]
            and checksum(plan["cacheSha256"]),
            "unrecognized fixture or upstream cache",
        )
        starter = plan["starter"]
        restored = changed(starter, fixture["edit"])
        broken = changed(restored, fixture["broken"])
        registry, review = [
            read(direct(documents, key), bundle[key]) for key in DOCUMENTS
        ]
        require(
            registry["revision"] == self.revision
            and registry["starter"] == "examples/hello"
            and DOCUMENTS[1] in registry["policies"]
            and review["project"] == "hello"
            and review["profile"] == "general-v1"
            and review["baseline"] == "examples/hello-edited"
            and review["approvedEdits"] == [{PROOF: broken[PROOF]}]
            and PROOF in review["writable"]
            and STALE not in review["writable"]
            and starter
            == sub(bundle, "examples/hello/")
            == sub(bundle, "templates/hello/")
            and restored == sub(bundle, "examples/hello-edited/")
            and restored[STALE] != starter[STALE],
            "different starter, policy or authorized edit",
        )
        self.sources = {
            "starter": starter,
            "restored": restored,
            "broken": broken,
            "stale": {**restored, STALE: starter[STALE]},
        }
        self.grants = {}
        for name in ("restored", "broken"):
            path = direct(controls, name + ".json")
            expected = {
                "schemaVersion": 1,
                "application": str(APP),
                "private": "/work/controller",
                "bundle": "/sdk/share",
                "bundleFiles": bundle,
                "rules": DOCUMENTS[1],
                "reviewed": self.sources[name],
                "revision": self.revision,
                "image": registry["image"],
                "cliSha256": self.cli,
                "mcp": ["check"],
                "timeoutSeconds": 10800,
                "active": True,
                "prepared": None,
            }
            require(encode(read(path)) == encode(expected), "unreviewed grant " + name)
            self.grants[name] = sha(path)
        self.release = {
            "source": plan["release"],
            "cliSha256": self.cli,
            "sdkLockSha256": plan["sdkLockSha256"],
        }

    def source_id(self, name):
        return identity(
            [
                "hello",
                "general-v1",
                self.sources[name],
                self.bundle,
                self.revision,
                self.cli,
            ]
        )

    def environment(self, grant):
        if grant is None:
            return ENV.copy()
        return dict(
            ENV,
            PROVEN_AUTHORITY=str(CONTROLS / (grant + ".json")),
            PROVEN_AUTHORITY_SHA256=self.grants[grant],
        )

    def transition(self, before, after):
        # Return exact writes. All distributed inputs are pinned by FIXTURE and the SDK lock.
        if (before, after) == ("starter", "restored"):
            return {k: v["text"].encode() for k, v in self.fixture["edit"].items()}
        if (before, after) == ("restored", "broken"):
            return {PROOF: self.fixture["broken"][PROOF]["text"].encode()}
        if (before, after) == ("broken", "restored"):
            return {PROOF: None}
        if (before, after) == ("restored", "starter"):
            return dict.fromkeys(self.fixture["edit"])
        require({before, after} == {"stale", "restored"}, "unexpected edit")
        # Undo from the pinned starter bytes in the guest, independently verify both sides.
        return {
            STALE: None
            if after == "stale"
            else self.fixture["edit"][STALE]["text"].encode()
        }
