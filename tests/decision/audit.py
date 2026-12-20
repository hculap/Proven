"""Read-only, offline audit of prepared AG05 CLI and stdio decision captures."""

import argparse
import collections
import hashlib
import json
import os
import re
import stat
import subprocess
import sys
import tarfile
import tomllib
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
ROOT = "/home/runner/work/Proven/Proven/out/build"
EXE = ROOT + "/rust-build/debug/proven"
PREFIX = "evidence/decision/"
PIN = re.compile(r"[0-9a-f]{64}")
RUN = re.compile(r"p-[0-9a-f]{32}")
CHECKER = {  # Original verified decision build gh-50557174663-1.
    "binding": "1170982cdc6e0d8db52655896fd5e1d144de6f658aa8c07fe70d566b0569eb67",
    "compiler": "f33002fbf311d44a0c1d4df229dbcbed5bdb06e401a992fb12f615fdc35747e0",
    "verdictAction": "b09ee8b3a982420f33e34f14d1800fe471075d61d027858b593af581e1c95943",
    "publishAction": "69e167c7e6e3cd49a8ff912f09518c4d47229d636643aadc52beb9af77bc4bdb",
    "elf": "c03208a2e5f3e77d53b816fb546c696f21be060dbebe512fa7d1609ead449a5d",
}
A, D, P, S = STAGES = ("authorize", "display", "prove", "strict")
BAD = {"missing", "swapped"}
READ = {"describe", "contracts", "goals", "explain", "report"}
WRITE = {"check", "prove", "test", "mutate"}
VERSIONS = {"modern": "2026-07-28", "legacy": "2025-11-25"}
PLAN = {
    "cli-inputs": ("new", "openapi", "export", "check"),
    "cli-proof": ("prove", "certify", "build"),
    "cli-dev": ("dev", "use"),
    "cli-actions": ("test", "mutate"),
    "cli-decision": ("report", "strict"),
    **{
        f"{v}-observations": ("describe", "contracts", "goals", "report", "explain")
        for v in VERSIONS
    },
    **{f"{v}-writes": ("check", "prove", "test", "mutate") for v in VERSIONS},
    **{f"{v}-late": ("test", "mutate") for v in ("cli", *VERSIONS)},
}

# Steps correspond to the individual release-sensitive effects. The labels
# enter the command digest. A first authorization cannot cover a later use.
GATES = {
    "new": [(A, "copy-starter")],
    "openapi": [(A, "generate"), (A, "openapi-output")],
    "check": [(A, "generate"), (A, "check")],
    "prove": [(A, "generate"), (A, "build"), (P, "publish-checked-program")],
    "use": [(P, "use-checked-program")],
    "test": [
        (P, "use-checked-program"),
        (A, "test-ready"),
        (A, "tests/unit"),
        (P, "unit-observations"),
    ],
    "mutate": [
        (P, "use-checked-program"),
        (A, "mutations/M-UNCHANGED"),
        (A, "mutations/M-UNCHANGED"),
        (P, "unchanged-control"),
        (A, "mutations/M-SYNTAX"),
        (A, "mutations/M-SYNTAX"),
        (A, "mutations/M-DEADLINE"),
        (A, "mutations/M-DEADLINE"),
    ],
    "strict": [(P, "use-checked-program"), (S, "strict-report")],
    **{name: [(D, "read")] for name in READ},
}
for alias, target in (
    ("export", "openapi"),
    ("certify", "prove"),
    ("build", "prove"),
    ("dev", "prove"),
):
    GATES[alias] = GATES[target]


def losses(op, late=False):
    stages = [stage for stage, _ in GATES[op]]
    if op in ("test", "mutate"):
        if late:
            return [(s, k) for s in (A, P) for k in range(2, stages.count(s) + 1)]
        return [(P, 1), (A, 1)]
    return [(s, stages[:i].count(s) + 1) for i, s in enumerate(stages)]


def check(ok, reason):
    if not ok:
        raise ValueError(reason)


def number(n, minimum=0):
    return type(n) is int and minimum <= n < 1 << 64


def encoded(value, *, sort=True):
    return json.dumps(
        value,
        ensure_ascii=False,
        sort_keys=sort,
        separators=(",", ":"),
        allow_nan=False,
    ).encode()


def same(a, b, reason):
    check(encoded(a) == encoded(b), reason)


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def identity(value, *, sort=True):
    return digest(encoded(value, sort=sort))


def unique(pairs):
    obj = dict(pairs)
    check(len(pairs) == len(obj), "duplicate JSON key")
    return obj


def decode(raw):
    doc = json.loads(raw.decode("utf-8"), object_pairs_hook=unique)
    encoded(doc)
    return doc


def path_ok(name):
    return (
        0 < len(name) <= 1024
        and all(c.isprintable() for c in name)
        and "\\" not in name
        and not set(name.split("/")) & {"", ".", ".."}
    )


def sums(raw):
    result = {}
    for line in raw.decode().splitlines():
        pin, sep, name = line.partition("  ")
        check(
            sep and PIN.fullmatch(pin) and name not in result and path_ok(name),
            "invalid digest manifest",
        )
        result[name] = pin
    check(result, "empty digest manifest")
    return result


# A trusted commit pin is supplied independently. Never read or execute
# candidate files from the checkout, a downloaded tree or the decompressor.
def git(*args):
    return subprocess.check_output(
        ["/usr/bin/git", "--no-replace-objects", "-C", REPO, *args],
        env={
            "PATH": "/usr/bin:/bin",
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": "/dev/null",
            "GIT_NO_LAZY_FETCH": "1",
        },
        stderr=subprocess.DEVNULL,
        timeout=90,
    )


class Source:
    def __init__(self, revision):
        check(re.fullmatch(r"[a-f0-9]{40}", revision), "expected exact revision")
        self.revision = revision
        self.files = {}
        self.modes = {}
        self.objects = {}
        index = git("ls-tree", "-r", "-z", revision)
        for row in index.rstrip(b"\0").split(b"\0"):
            header, name = row.decode().split("\t", 1)
            mode, kind, oid = header.split()
            check(
                kind == "blob" and mode in ("100644", "100755") and path_ok(name),
                "non-file in source inventory",
            )
            self.objects[name] = oid
            self.modes[name] = mode
        # The local object database is reviewed input. Stream even large blobs.
        with subprocess.Popen(
            ["/usr/bin/git", "--no-replace-objects", "-C", REPO, "cat-file", "--batch"],
            env={
                "PATH": "/usr/bin:/bin",
                "GIT_CONFIG_NOSYSTEM": "1",
                "GIT_CONFIG_GLOBAL": "/dev/null",
                "GIT_NO_LAZY_FETCH": "1",
            },
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
        ) as proc:
            try:
                for name, oid in self.objects.items():
                    proc.stdin.write((oid + "\n").encode())
                    proc.stdin.flush()
                    head = proc.stdout.readline(128).decode().split()
                    check(
                        head[:2] == [oid, "blob"] and len(head) == 3,
                        "missing source blob",
                    )
                    result = hashlib.sha256()
                    for block in blocks(proc.stdout, int(head[2])):
                        result.update(block)
                    check(proc.stdout.read(1) == b"\n", "short source blob")
                    self.files[name] = result.hexdigest()
                proc.stdin.close()
                check(proc.wait(timeout=30) == 0, "source verification failed")
            finally:
                if proc.poll() is None:
                    proc.kill()

    def raw(self, key):
        data = git("cat-file", "blob", self.objects[key])
        check(digest(data) == self.files[key], "changed git input")
        return data


def blocks(stream, size):
    while size > 0:
        data = stream.read(min(size, 512 * 1024))
        check(data, "truncated archive or git object")
        size -= len(data)
        yield data


def keep(name):
    if not name.startswith(PREFIX):
        return name in {
            "checksums.txt",
            "evidence/inspect.sha256",
            "evidence/guest-image.jsonl",
            "evidence/proven.sha256",
            "evidence/guest-image.sha256",
            "evidence/runner.txt",
            "evidence/run-id",
            "evidence/bazel.sha256",
        }
    if "/retained/" not in name:
        return True
    if "/retained/checker/" in name or name.endswith("/retained/operator.json"):
        return True
    name = "/" + name.split("/retained/", 1)[1]
    return (
        "/commands/" in name
        or name.endswith(
            (
                "/receipt.json",
                "/state.json",
                "/publication.json",
                "/diagnostics.jsonl",
                "/report.json",
                "/report.md",
                "/development.json",
                "/engine.json",
                "/attempt.json",
                "/launch.command.json",
                "/launch.metrics.json",
                "/launch.exit",
                "/result.json",
                "/error.json",
                "/observations.json",
                "/app/src/main.rt",
                "/observed.json",
                "/world.json",
                "/rejection.json",
                "/binding-audit.json",
                "/ir.json",
                "/program/events.jsonl",
                "/tests/events.jsonl",
            )
        )
        or "/tests/http/" in name
        or "/strict/" in name
        or ("/dev/" in name and name.endswith("/launch.log"))
    )


def spawned(data):
    """Reduce uncompressed program spawns to independent action commitments."""
    compiler = "bazel-out/k8-fastbuild/bin/external/rattle+/rattle"
    output = "bazel-out/k8-fastbuild/bin/app/hello"
    verdict = output + ".verdict"
    decoder = json.JSONDecoder(object_pairs_hook=unique)
    actions = {}
    product = None
    position = 0

    def files(entries):
        mapped = {item["path"]: item["digest"]["hash"] for item in entries}
        check(
            len(entries) == len(mapped)
            and all(
                row["digest"]["hashFunctionName"] == "SHA-256"
                and not row["symlinkTargetPath"]
                for row in entries
            ),
            "invalid or overlapping spawn inputs or outputs",
        )
        return mapped

    raw = data.decode()
    while position < len(raw):
        row, position = decoder.raw_decode(raw, position)
        check(
            len(actions) < 64
            and row["runner"] == "processwrapper-sandbox"
            and row["cacheHit"] is False
            and row["status"] == ""
            and row["exitCode"] == 0,
            "failed, cached or unexpected production action",
        )
        inputs, outputs = files(row["inputs"]), files(row["actualOutputs"])
        target, kind = row["targetLabel"], row["mnemonic"]
        argv = row["commandArgs"]
        if kind == "RattlePublish":
            check(
                target == "//app:hello"
                and product is not None
                and argv == ["/bin/bash", "-c", 'cp "$1" "$2"', "", verdict, output]
                and inputs == {verdict: product}
                and outputs == {output: product},
                "publication did not copy the executed verdict",
            )
        else:
            check(
                argv[0] == compiler and inputs[compiler] == CHECKER["compiler"],
                "unrecognized compiler invocation",
            )
        if kind == "RattleVerdict":
            check(
                target == "//app:hello"
                and product is None
                and argv[1:6]
                == ["verdict", "--crate-name", "hello", "--output", verdict]
                and not any(k.endswith(".verdict.axioms") for k in outputs),
                "unrelated or untrusted verdict",
            )
            product = outputs[verdict]
        listed = row["listedOutputs"]
        check(
            len(target) <= 128
            and len(kind) <= 64
            and len(listed) <= 32
            and all(path_ok(s) for s in listed)
            and (target, kind) not in actions,
            "duplicate or unbounded production action",
        )
        actions[target, kind] = (
            {digest(s.encode()) for s in listed},
            identity(
                {
                    "target": target,
                    "mnemonic": kind,
                    "inputCount": len(inputs),
                    "inputsSha256": identity(inputs),
                    "outputs": outputs,
                    "runner": row["runner"],
                    "exitCode": row["exitCode"],
                    "metrics": row["metrics"],
                }
            ),
        )
    check(
        product and ("//app:hello", "RattlePublish") in actions,
        "absent production publication",
    )
    return actions


class Archive:
    """Bounded GNU tar reader. No paths in the stream become filesystem paths."""

    def __init__(self):
        self.pins = {}
        self.raw = {}
        self.sizes = {}
        self.production = {}
        self.kept = 0

    def bytes(self, key):
        check(key in self.raw, f"missing raw record {key}")
        return self.raw[key]

    def doc(self, key):
        return decode(self.bytes(key))

    def objects(self, prefix):
        return {
            k[len(prefix) :]: d for k, d in self.pins.items() if k.startswith(prefix)
        }

    def file(self, stream, name, size):
        check(name not in self.pins and name not in self.sizes, "duplicate member")
        h = hashlib.sha256()
        production = name.endswith(
            (
                "/build/link/program/spawns.json",
                "/tests/unit/link/program/spawns.json",
                "/mutations/M-UNCHANGED/link/program/spawns.json",
            )
        )
        capture = keep(name) or production
        if capture:
            if not production:
                self.kept += size
            check(
                size <= 16 << 20 and self.kept <= 192 << 20, "oversized audit metadata"
            )
            buf = bytearray()
        for chunk in blocks(stream, size):
            h.update(chunk)
            if capture:
                buf.extend(chunk)
        self.pins[name] = h.hexdigest()
        self.sizes[name] = size
        if production:
            check(len(self.production) < 128, "too many private builds")
            self.production[name] = spawned(buf)
        elif capture:
            self.raw[name] = bytes(buf)

    def scan(self, stream):
        # Parse one header before letting tarfile decode a name. Its general
        # streaming reader also accepts PAX, sparse files and arbitrary size
        # extension headers. The capture workflow uses only GNU long names.
        dirs, longname, total = set(), None, 0
        for _ in range(125000):
            raw = stream.read(512)
            check(len(raw) == 512, "short tar header")
            if raw == bytes(512):
                tail = stream.read(10241)
                check(
                    longname is None
                    and 512 <= len(tail) <= 10240
                    and len(tail) % 512 == 0
                    and not any(tail),
                    "trailing archive data",
                )
                break
            info = tarfile.TarInfo.frombuf(raw, "utf-8", "strict")
            size = info.size
            total += size
            check(0 <= size <= 4 << 30 and total <= 64 << 30, "archive size limit")
            if info.type == tarfile.GNUTYPE_LONGNAME:
                check(longname is None and 1 < size <= 1025, "invalid long-name member")
                data = stream.read(size)
                check(len(data) == size and data[-1:] == b"\0", "incomplete long name")
                longname = data[:-1].decode()
            else:
                name = longname if longname is not None else info.name
                longname = None
                if info.isdir():
                    name = name.removesuffix("/")
                parent = name.rpartition("/")[0]
                check(
                    path_ok(name)
                    and (
                        name in {"checksums.txt", "evidence"}
                        or name.startswith("evidence/")
                    )
                    and (not parent or parent in dirs)
                    and name not in self.pins
                    and name not in dirs,
                    "invalid archive path",
                )
                if info.isdir():
                    check(size == 0 and name != "checksums.txt", "invalid directory")
                    dirs.add(name)
                else:
                    check(
                        info.type == tarfile.REGTYPE and name != "evidence",
                        "symlink, hard link or special archive member",
                    )
                    self.file(stream, name, size)
            padding = (-size) % 512
            check(stream.read(padding) == bytes(padding), "nonzero tar padding")
        else:
            raise ValueError("too many archive members")
        check(
            sums(self.bytes("checksums.txt"))
            == {k: v for k, v in self.pins.items() if k != "checksums.txt"},
            "incomplete or unrelated archive manifest",
        )
        self.dirs = dirs

    def load(self, path, pin):
        path = path.absolute()
        check(
            PIN.fullmatch(pin)
            and path.resolve(strict=True) == path
            and stat.S_ISREG(path.lstat().st_mode),
            "invalid external archive or digest",
        )
        with path.open("rb") as src:
            check(
                os.fstat(src.fileno()).st_size <= 4 << 30
                and hashlib.file_digest(src, "sha256").hexdigest() == pin,
                "archive SHA-256",
            )
            src.seek(0)
            with subprocess.Popen(
                ["/usr/bin/zstd", "-q", "-dc", "-M128MB"],
                stdin=src,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                env={"PATH": "/usr/bin:/bin"},
                bufsize=512 * 1024,
            ) as z:
                try:
                    self.scan(z.stdout)
                    check(z.wait(timeout=30) == 0, "zstd failure")
                finally:
                    if z.poll() is None:
                        z.kill()
            src.seek(0)
            check(
                hashlib.file_digest(src, "sha256").hexdigest() == pin, "archive changed"
            )
        return self


INPUT = "toolchain/cli/inputs/"
FIXED = {
    ".bazelrc",
    ".bazelversion",
    "MODULE.bazel",
    "MODULE.bazel.lock",
    "toolchain/cycle/acceptance.lock.json",
    "runtime/BUILD.bazel",
    "tools/proven/Cargo.toml",
    "tools/proven/Cargo.lock",
    "tests/__init__.py",
}
TREES = (
    "framework/",
    "runtime/src/",
    "runtime/specs/",
    "runtime/proofs/",
    "tests/contract/",
    "tests/general/",
    "tests/wire/",
    "tools/proven/src/",
    INPUT,
)
# Independent inventory of the approved upstream-only cli-cache in both
# calibration jobs. No application's cache or generated output is admitted.
CACHE = "b596588e733a3916888b76cb2660af17681aff36c1ec35f993b8a63cfb42f554"
BAZEL = "7f775b54bbec487efaf0f49ccda1d2ed02cd34f582edfdd6aeeec76e39ef585c"
BAZEL_PATH = f"home/.cache/bazelisk/downloads/sha256/{BAZEL}/bin/bazel"
ROLES = ["response", "quickstart", "mutation"]
MUTANTS = ["M-UNCHANGED", "M-SYNTAX", "M-DEADLINE"]


def keys(obj, text, label):
    check(type(obj) is dict and obj.keys() == set(text.split()), label)


def image_pin(raw, path):
    lines = [
        row for row in raw.splitlines() if row.startswith(b'["' + path.encode() + b'"')
    ]
    check(len(lines) == 1, "image lacks trusted program")
    row = decode(lines[0])
    check(
        row[:3] == [path, "0o755", "file"]
        and number(row[3], 1)
        and PIN.fullmatch(row[4]),
        "non-executable image record",
    )
    return row[4]


class Authority:
    def __init__(self, a, source, group, run_id):
        self.src, self.group = source, group
        self.rev = source.revision
        check(
            sums(a.bytes("evidence/proven.sha256")) == source.files,
            "revision inventory",
        )
        lines = a.bytes("evidence/runner.txt").decode().splitlines()
        check(
            re.fullmatch("gh-[1-9][0-9]*-1", run_id)
            and len(lines) == 5
            and lines[:4] == [self.rev, run_id[3:-2], "1", "ubuntu24"]
            and re.fullmatch(r"[0-9]+\.[0-9]+(?:\.[0-9]+)*", lines[4])
            and a.bytes("evidence/run-id") == (run_id + "\n").encode()
            and a.sizes["evidence/controller-status.log"] == 0,
            "controller identity",
        )
        self.run_id = run_id
        img = "evidence/guest-image.jsonl"
        check(
            sums(a.bytes("evidence/guest-image.sha256")) == {img: a.pins[img]},
            "guest image",
        )
        self.image = "/".join(lines[3:]) + "@sha256:" + a.pins[img]
        self.swap = image_pin(a.bytes(img), "/usr/bin/true")
        check(self.swap != CHECKER["elf"], "wrong swap")
        self.trace = image_pin(a.bytes(img), "/usr/bin/strace")
        self.cli = sums(a.bytes("evidence/inspect.sha256"))["rust-build/debug/proven"]
        check(
            sums(a.bytes("evidence/bazel.sha256")) == {BAZEL_PATH: BAZEL},
            "wrong pinned Bazel",
        )
        for path in ["compiler.lock.json", "library.lock.json", "pins.env"]:
            check(
                a.pins["evidence/" + path] == source.files["toolchain/" + path],
                "unrelated compiler, library or tool pins",
            )
        lib = decode(source.raw("toolchain/library.lock.json"))
        lock = decode(source.raw("toolchain/cycle/acceptance.lock.json"))
        check(
            lib["compilerSha256"] == lock["compilerSha256"] == CHECKER["compiler"]
            and lock["programSha256"] == CHECKER["elf"]
            and lock["bindingSha256"] == CHECKER["binding"],
            "wrong verifier",
        )
        self.cache = lib["cacheSha256"]
        self.library = source.files["toolchain/library.lock.json"]
        self.checker_lock = source.files["toolchain/cycle/acceptance.lock.json"]
        self.late = group.endswith("-late")
        self.transport = group.split("-")[0]
        self.names = PLAN[group]
        cases = {
            op: (losses(op, True) if self.late else [s for s, _ in losses(op)])
            for op in self.names
        }
        same(
            a.doc(PREFIX + "plan.json"),
            {"group": group, "runId": run_id, "runner": lines, "cases": cases},
            "unexpected cohort or loss schedule",
        )
        same(
            a.doc(PREFIX + "outcomes.json"),
            dict.fromkeys(self.names, "OBSERVED"),
            "producer reports a failed or incomplete case",
        )
        check(
            {k.split("/")[0] for k in a.objects(PREFIX)}
            == {"plan.json", "outcomes.json", *self.names},
            "cohort folder set",
        )
        self.challenges, self.runs, self.invocations, self.callers = (
            set(),
            set(),
            set(),
            set(),
        )
        self.worlds = {}

    def add_run(self, run_id):
        check(
            RUN.fullmatch(run_id) and run_id not in self.runs | self.invocations,
            "reused run or invocation",
        )
        self.runs.add(run_id)


def bundle(source, project):
    base = "examples/" + project + "/"
    roots = TREES + (base,)
    selected = {}
    for key, pin in source.files.items():
        if (
            key in FIXED
            or key.startswith(roots)
            or re.fullmatch(r"toolchain/[^/]+\.json", key)
        ):
            name = key.removeprefix(INPUT)
            check(
                name not in selected and not name.startswith("checker/"),
                "bundle collision",
            )
            selected[name] = pin
    selected["checker/binding.json"] = CHECKER["binding"]
    selected["checker/program"] = CHECKER["elf"]
    return dict(sorted(selected.items()))


def ordered(rule):
    # The reviewed Rust Review record is an ordered struct, not a string map.
    order = [
        "project",
        "profile",
        "baseline",
        "parents",
        "added",
        "publication",
        "reference",
        "writable",
        "approvedEdits",
        "required",
        "b15",
        "tests",
        "mutations",
        "claims",
        "operator",
    ]
    complete = {
        "parents": [],
        "added": [],
        "approvedEdits": [],
        "operator": None,
        **rule,
    }
    check(
        complete.keys() == set(order)
        and not complete["b15"]
        and not any(complete[k] for k in ("parents", "added", "approvedEdits")),
        "not a frozen standalone example",
    )
    return {k: complete[k] for k in order}


class Profile:
    def __init__(self, authority, a, area, slot, project):
        host = self.host = authority
        self.project = project
        self.area = area
        self.base = area + "retained/"
        self.project_root = root = ROOT + "/cli/decision-" + slot
        self.app = root + "/work/project"
        self.checker = self.base + "checker/"
        self.out = self.base + "out/"
        self.a = a
        check(
            a.doc(area + "retained.json") == a.objects(self.base),
            "retained snapshot mismatch",
        )
        rules = "reviews/" + project + ".json"
        self.rule = rule = ordered(decode(host.src.raw(INPUT + rules)))
        self.profile = rule["profile"]
        check(
            (project, self.profile) in (("hello", "general-v1"), ("inventory", "base"))
            and rule["project"] == rule["publication"] == project
            and rule["baseline"] == "examples/" + project,
            "wrong application",
        )
        self.files = bundle(host.src, project)
        prefix = rule["baseline"] + "/"
        initial = {
            k[len(prefix) :]: d for k, d in self.files.items() if k.startswith(prefix)
        }
        self.source = initial.copy()
        if project == "inventory":
            body = host.src.raw(prefix + "bodies/reserve.rt")
            line = b"        let left = available - quantity;"
            check(body.count(line) == 1, "wrong open-goal control")
            self.source["bodies/reserve.rt"] = digest(
                body.replace(line, b"        let left = available;")
            )
        actual = a.doc(self.base + "operator.json")
        cache = actual["prepared"]["cacheInputs"]
        check(identity(cache) == CACHE, "unrecognized compiler cache")
        self.mcp = ["check", "prove", "test", "mutate"]
        expected = {
            "application": self.app,
            "bundle": root + "/bundle",
            "bundleFiles": self.files,
            "private": root + "/private",
            "rules": rules,
            "schemaVersion": 1,
            "cliSha256": host.cli,
            "revision": host.rev,
            "mcp": self.mcp,
            "reviewed": self.source,
            "timeoutSeconds": 1800,
            "active": True,
            "image": host.image,
            "prepared": {
                "upstream": ROOT + "/upstream/rattle",
                "cache": ROOT + "/cli-cache",
                "cacheInputs": cache,
                "archiveSha256": host.cache,
                "bazelSha256": BAZEL,
                "bazel": ROOT + "/" + BAZEL_PATH,
                "repositoryCache": ROOT
                + "/home/.cache/bazel/_bazel_runner/cache/repos/v1",
            },
        }
        check(
            a.bytes(self.base + "operator.json") == encoded(expected) + b"\n",
            "operator review or tool inputs",
        )
        self.pin = a.pins[self.base + "operator.json"]
        ordinary = encoded({**expected, "reviewed": initial}) + b"\n"
        same(
            a.doc(area + "subject.json"),
            {
                "executable": EXE,
                "application": self.app,
                "authority": root + "/authority.json",
                "sha256": digest(ordinary),
            },
            "unrelated subject",
        )
        if project == "inventory":
            check(
                a.bytes(area + "diagnostic.json")
                == a.bytes(self.base + "operator.json"),
                "changed controlled diagnostic fixture",
            )
        self.snap = identity(
            [project, self.profile, self.source, self.files, host.rev, host.cli]
        )
        self.static = {
            "toolchain/settings": identity(
                [host.image, host.rev, rule, sorted(self.mcp), 1800], sort=False
            ),
            "toolchain/cache": identity([cache, host.cache]),
            "toolchain/bazel": BAZEL,
            "toolchain/cli": host.cli,
            "toolchain/library.lock.json": host.library,
            "toolchain/acceptance.lock.json": host.checker_lock,
            **{"project/" + k: v for k, v in self.source.items()},
            **{"authority/" + k: v for k, v in self.files.items()},
        }
        self.classes = {
            "service": "execute",
            "evidence": "execute",
            "artifacts": "execute",
            "authority": "read",
        }
        self.classes.update({"source/" + k: "read" for k in initial})
        writable = ["proofs/Lib.antt"]
        if project == "inventory":
            writable = ["bodies/get_inventory.rt", "bodies/reserve.rt", *writable]
        check(rule["writable"] == writable, "different writable domain")
        for k in writable:
            self.classes["source/" + k] = "body" if k.startswith("bodies/") else "proof"
        frozen = {k: v for k, v in initial.items() if k not in writable}
        self.trust = {
            "project": project,
            "profile": self.profile,
            "scheme": "standalone",
            "overlay": "frozen",
            "transport": "native",
            "checker": CHECKER["binding"],
            "permissions": identity([self.classes, sorted(self.mcp)]),
            "roots": identity([host.cli, None, host.library]),
            "policy": identity([rule, self.files], sort=False),
            "specification": identity([frozen, self.files, []]),
        }
        self.claims = decode(host.src.raw(INPUT + rule["claims"]))["properties"]

    def inputs(self, generated):
        extra = (
            {"scope/generated-absent": digest(b"source only")}
            if generated is None
            else {"generated/" + k: v for k, v in generated.items()}
        )
        return self.static | extra

    def world(self, world):
        keys(world, "trust classes protected extra insertions", "world shape")
        same(world["trust"], self.trust, "trust roots or protected dependency drift")
        same(world["classes"], self.classes, "permission map")
        same(world["extra"], self.rule["required"], "standalone test keys")
        same(world["insertions"], [], "unapproved overlay")
        if self.project in self.host.worlds:
            same(
                world,
                self.host.worlds[self.project],
                "protected closure changed between calls",
            )
            return
        same(
            world["protected"], self.obligations(), "altered or omitted protected roles"
        )
        self.host.worlds[self.project] = world

    def obligations(self):
        """Build the reviewed operation graph independently from Git objects."""
        base = self.rule["baseline"] + "/"
        original = self.host.src.raw
        api = tomllib.loads(original(base + "api.toml").decode())
        catalogue = decode(original(base + "policy/catalogue.json"))["properties"]
        binding = decode(
            encoded(decode(original(base + "policy/bindings.json"))["operations"])
        )
        expected = (
            {"hello", "openapi"}
            if self.project == "hello"
            else {"health", "reserve", "get_inventory", "openapi"}
        )
        check(
            catalogue.keys()
            == binding.keys()
            == set(api["route"]) | {"openapi"}
            == expected,
            "unknown route set",
        )
        routes = {}
        for op in sorted(expected):
            route = api["route"].get(op, {"get": api["openapi"], "access": "none"})
            (method,) = set(route) & {"post", "get"}
            routes[op] = {
                "operationId": op,
                "method": method.upper(),
                "template": route[method],
                "access": route["access"],
                "symbol": self.project + "::" + op,
                "claims": sorted(catalogue[op]),
                "binding": binding[op],
            }
        dependency = self.trust["specification"]
        edges = identity([list(routes.values()), dependency], sort=False)
        api_pin = self.source["api.toml"]
        result = []
        for op, route in routes.items():
            arguments = identity(
                [route["template"], route["method"], binding[op], api_pin]
            )
            fixed = {
                "operation": op,
                "arguments": arguments,
                "edges": edges,
                "effects": identity([route["access"], binding[op]]),
            }
            result.append(
                {
                    "key": "declaration/" + op,
                    "role": "structural",
                    "formula": identity(binding[op]),
                    "target": route["symbol"],
                    "source": api_pin,
                    **fixed,
                }
            )
            for name in ("U01", "U02", "U03"):
                result.append(
                    {
                        "key": f"dispatch/{op}/{name}",
                        "role": "proof",
                        "formula": identity([name, route, dependency], sort=False),
                        "target": "proven_dispatch",
                        "source": self.files["framework/specs/Generality.antt"],
                        **fixed,
                    }
                )
        for claim in self.claims:
            op = claim["operationId"]
            route = routes[op]
            key = claim["source"]
            text = original(key if key in self.host.src.files else INPUT + key).decode()
            check(text.count(claim["anchor"]) == 1, "ambiguous reviewed formula")
            start = text.index(claim["anchor"])
            body = text[start:].split("\n\n", 1)[0]
            before, after = text[:start], text[: start + len(body)]
            span = {
                "path": key,
                "line": before.count("\n") + 1,
                "column": len(before.rpartition("\n")[2]) + 1,
                "endLine": after.count("\n") + 1,
                "endColumn": len(after.rpartition("\n")[2]) + 1,
            }
            fields = [
                "operationId",
                "propertyId",
                "symbol",
                "clause",
                "scope",
                "source",
                "anchor",
                "explanation",
                "proof",
                "assumptions",
                "tests",
            ]
            text_id = identity(
                [
                    {k: claim[k] for k in fields},
                    digest(body.rstrip().encode()),
                    dependency,
                ],
                sort=False,
            )
            result.append(
                {
                    "key": f"property/{op}/{claim['propertyId']}",
                    "role": "proof",
                    "operation": op,
                    "formula": text_id,
                    "target": claim["symbol"],
                    "arguments": identity(
                        [route["method"], route["template"], binding[op]]
                    ),
                    "edges": edges,
                    "source": identity([key, self.files[key], span], sort=False),
                    "effects": identity([route["access"], binding[op]]),
                }
            )
        return result


def cli_name(op, transport):
    if op == "report" and transport != "cli":
        return "read-report"
    return {
        "export": "openapi",
        "certify": "prove",
        "strict": "report",
        "use": "dev",
    }.get(op, op)


def action_name(op, transport, run):
    name = cli_name(op, transport)
    ref = f'run_id: "{run}"'
    return {
        "new": 'New { name: "project" }',
        "check": "Check { only: None }",
        "prove": "Prove",
        "build": "Build",
        "dev": "Dev",
        "openapi": "Openapi { check: " + ("true" if op == "export" else "false") + " }",
        "report": "Report { "
        + ref
        + ", strict: "
        + ("true" if op == "strict" else "false")
        + " }",
        "test": "Test { " + ref + ", suite: None }",
        "mutate": "Mutate { " + ref + " }",
        "describe": "Describe",
        "contracts": "Contracts { operation_id: None }",
        "goals": "Goals { " + ref + " }",
        "explain": "Explain { " + ref + ", index: 0 }",
        "read-report": "ReadReport { " + ref + " }",
    }[name]


def expected_roles(profile, stage):
    display = stage == D
    use = "read" if display else "execute"
    targets = [("service", use), ("authority", "read")]
    targets += [("source/" + k, "read") for k in sorted(profile.source)]
    targets += [("evidence", use), ("artifacts", use)]
    if stage == A and profile.project == "inventory":
        targets.append(("source/bodies/reserve.rt", "body"))
    return [{"target": key, "access": mode} for key, mode in targets]


def successful_frame(doc, ids, challenge):
    """Expand v1's positive grammar from the independently checked roles.

    A digest is never treated as a token. Allocate typed IDs once, including
    object zero's denied sentinel in the classes vector.
    """
    g = doc["authority"]
    base, scope = g["baseline"], g["live"]
    phase = STAGES.index(g["stage"]) + 1
    table = {}

    def tok(kind, value):
        check(isinstance(value, str) and value, "invalid typed identity")
        return table.setdefault((kind, value), len(table) + 1)

    def access(key):
        return ("denied", "read", "execute", "body", "proof", "test").index(key)

    def node(row):
        return [
            tok("item", row["key"]),
            1 if row["role"] == "proof" else 2,
            tok("operation", row["operation"]),
            tok("formula", row["formula"]),
            tok("symbol", row["target"]),
            tok("arguments", row["arguments"]),
            tok("dependencies", row["edges"]),
            tok("source", row["source"]),
            tok("effect", row["effects"]),
        ]

    objects = sorted(base["classes"])
    for key in objects:
        tok("object", key)
    head = [1, phase, challenge["nonce"], challenge["request"]]
    trust = [
        tok(k, base["trust"][k])
        for k in [
            "project",
            "profile",
            "policy",
            "specification",
            "permissions",
            "roots",
            "checker",
        ]
    ] + [1, 1, 1]
    nodes = [node(n) for n in base["protected"]]
    world = trust + [len(nodes)] + [token for row in nodes for token in row]
    world += [len(objects) + 1, 0] + [access(base["classes"][n]) for n in objects]
    world += [len(base["extra"]), *base["extra"], 0]
    context = [
        tok("project", scope["project"]),
        tok("profile", scope["profile"]),
        tok("input", scope["inputs"]),
        tok("revision", scope["revision"]),
        tok("run", scope["run"]),
    ]
    effects = [len(g["rights"])]
    for item in g["rights"]:
        effects.extend((tok("object", item["target"]), access(item["access"])))
    words = head + world + trust + context * 2 + [1, 1] + effects
    words += [phase] + context + [head[-1]] + effects + world + [max(0, phase - 2)]
    if phase >= 3:
        proof = doc["trusted"]["proof"]
        seal = proof["seal"]
        seal_ids = [
            tok("verdict", seal["verdict"]),
            tok("publication", seal["publication"]),
        ]
        elf = tok("executable", seal["elf"])
        seal_ids += [elf] * 3
        bound = context + seal_ids
        words += seal_ids
        if phase == 4:
            links = doc["trusted"]["links"]
            transcript = tok("log", links["transcript"])
            traces = [tok("log", row["digest"]) for row in links["traces"]]
            words += bound * 4 + [transcript, len(traces), *traces]
        words += context * 2 + bound * 2 + [1, len(nodes)]
        for row, labels in zip(base["protected"], nodes, strict=True):
            log = tok("log", proof["logs"][row["key"]])
            words += labels + bound + [labels[1], 1, 1, 1, log]
        if phase == 4:
            words += bound + [elf, transcript] + context + [len(traces)]
            for key, log in zip(base["extra"], traces, strict=True):
                words += [key] + bound * 2 + [elf, 1, 1, 1, log]
    same(
        ids,
        [{"token": v, "kind": k[0], "value": k[1]} for k, v in table.items()],
        "non-injective or unrelated typed identities",
    )
    request = (" ".join(map(str, words)) + "\n").encode()
    check(len(request) <= 16 << 20, "oversize checker request")
    return request, (" ".join(map(str, head)) + " 0\n").encode()


def build_tail(doc, stage, scope, profile, step):
    if stage in (A, D):
        for k in ("trusted", "observed"):
            same(doc[k], {"shape": "preflight"}, "preflight received proof credit")
        return
    proof = doc["trusted"]["proof"]
    keys(proof, "seal logs", "artifact proof shape")
    seal = proof["seal"]
    elf = seal["elf"]
    keys(seal, "verdict publication verdictBytes publishedBytes elf", "seal columns")
    check(
        all(PIN.fullmatch(v) for v in seal.values())
        and len(set(seal.values())) == 3
        and seal["verdictBytes"] == seal["publishedBytes"] == elf,
        "verdict and published bytes disagree",
    )
    run_root = profile.out + scope["run"] + "/"
    link = {
        "unit-observations": "tests/unit",
        "unchanged-control": "mutations/M-UNCHANGED",
    }.get(step, "build") + "/link/"
    for name in ("hello", "hello.verdict"):
        check(
            profile.a.pins[run_root + link + "products/" + name] == elf,
            "unbound private build",
        )
    program, actions, binding = engine(
        profile, run_root, link.removesuffix("/link/"), seal
    )
    parent = {"scope": scope, "seal": seal}
    nodes = doc["authority"]["baseline"]["protected"]
    logs = proof["logs"]
    check(
        {n["key"] for n in nodes} == logs.keys()
        and len(set(logs.values())) == len(nodes)
        and all(PIN.fullmatch(v) for v in logs.values()),
        "incomplete proof role logs",
    )
    for node in nodes:
        anchor = "RattleTheorem" if node["role"] == "proof" else "RattleBodies"
        pin = identity(
            [
                node["role"],
                parent,
                node,
                program["sources"],
                program["logs"],
                binding,
                actions[anchor],
                actions["RattleVerdict"],
                actions["RattlePublish"],
            ],
            sort=False,
        )
        check(
            pin == logs[node["key"]], "unrelated production evidence for " + node["key"]
        )
    evidence = [
        {
            "node": n,
            "bound": parent,
            "full": True,
            "executed": True,
            "production": True,
            "status": "proved" if n["role"] == "proof" else "structural",
            "log": logs[n["key"]],
        }
        for n in nodes
    ]
    build = {
        "before": scope,
        "after": scope,
        "verdict": parent,
        "published": parent,
        "transport": "native",
        "obligations": evidence,
    }
    if stage == P:
        trusted, observed = (
            {"shape": "artifact", "proof": proof},
            {"shape": "artifact", "build": build},
        )
    else:
        links = doc["trusted"]["links"]
        traces = links["traces"]
        check(
            [t["key"] for t in traces] == [1001, 1002, 1003]
            and len({t["digest"] for t in traces}) == 3
            and PIN.fullmatch(links["transcript"])
            and all(
                PIN.fullmatch(t["digest"]) and set(t) == {"key", "digest"}
                for t in traces
            ),
            "strict standalone role or log mismatch",
        )
        same(
            links,
            {
                "subjects": {"profile": "standalone"},
                "traces": traces,
                "transcript": links["transcript"],
            },
            "strict role substitution",
        )
        verify_strict_logs(profile, run_root, parent, links)
        roles = [
            {
                "key": t["key"],
                "parent": parent,
                "subject": parent,
                "payload": elf,
                "passed": True,
                "full": True,
                "executed": True,
                "log": t["digest"],
            }
            for t in traces
        ]
        assessment = {
            "checks": roles,
            "tested": elf,
            "finalScope": scope,
            "live": parent,
            "transcript": links["transcript"],
        }
        trusted = {"shape": "suite", "proof": proof, "links": links}
        observed = {"shape": "suite", "build": build, "report": assessment}
    same(doc["trusted"], trusted, "wrong proof input shape")
    same(
        doc["observed"],
        observed,
        "partial, incorrect or unexecuted proof or test roles",
    )


def verify_strict_logs(profile, root, parent, links):
    a = profile.a
    tests = a.doc(root + "state.json")["tests"]
    reviewed = decode(profile.host.src.raw(INPUT + "checks/hello.json"))["cases"]
    check(
        [case["id"] for case in reviewed] == ROLES, "wrong independent test selection"
    )
    for case, trace in zip(reviewed, links["traces"], strict=True):
        probes = [
            {
                "method": p["method"],
                "target": p["target"],
                "content": p.get("content"),
                "status": p["status"],
                "body": p.get("body"),
                "document": p["document"],
            }
            for p in case.get("probes", [])
        ]
        role = {
            "key": case["key"],
            "id": case["id"],
            "kind": case["kind"],
            "probes": probes,
        }
        row = tests[case["id"]]
        logs = {k: a.pins[root + k] for k in sorted(row["evidence"])}
        check(
            trace["digest"]
            == identity(
                ["strict", case["key"], parent, parent, role, row, logs], sort=False
            ),
            "unrelated strict transcript for " + case["id"],
        )
        if case["id"] == "quickstart":
            transcript = [["quickstart", parent["seal"]["elf"], identity(logs)]]
            check(
                links["transcript"] == identity([parent, transcript], sort=False),
                "unrelated live test transcript",
            )


def invocation(profile, folder, info, call, gate, scope, invocation_id):
    op, transport = call
    stage, label = gate
    trace = profile.a.doc(folder + "invocation.json")
    keys(trace, "authority proposal trusted observed", "invocation keys")
    authority = trace["authority"]
    baseline = authority["baseline"]
    profile.world(baseline)
    name = cli_name(op, transport)
    action = {
        "primary": "service",
        "command": identity(
            [
                name,
                action_name(op, transport, scope["run"]),
                stage,
                label,
                profile.app,
                scope["run"],
                profile.pin,
            ]
        ),
        "caller": authority["action"]["caller"],
    }
    check(PIN.fullmatch(action["caller"]), "unidentified caller")
    if invocation_id is not None:
        sender = "local-cli" if transport == "cli" else "local-mcp"
        check(
            action["caller"] == identity([sender, profile.host.cli, invocation_id]),
            "caller has wrong client, CLI or invocation ID",
        )
    rights = expected_roles(profile, stage)
    same(
        authority,
        {
            "baseline": baseline,
            "grant": profile.trust,
            "stage": stage,
            "action": action,
            "live": scope,
            "reviewed": scope,
            "active": True,
            "isolated": True,
            "rights": rights,
        },
        "unrelated reviewed operation " + label,
    )
    same(
        trace["proposal"],
        {
            "scope": scope,
            "action": action,
            "stage": stage,
            "effects": rights,
            "measured": baseline,
        },
        "different effects, input or application",
    )
    build_tail(trace, stage, scope, profile, label)
    source, response = successful_frame(
        trace, profile.a.doc(folder + "identities.json"), info["challenge"]
    )
    check(profile.a.bytes(folder + "stdin") == source, "different private request")
    return action["caller"], response


def check_request(profile, folder, req, stage, lost):
    a = profile.a
    info = a.doc(folder + "session.json")
    ids = info["challenge"]
    keys(ids, "nonce request", "challenge")
    check(
        all(number(v, 1) and v not in profile.host.challenges for v in ids.values())
        and ids["nonce"] != ids["request"]
        and str(ids["request"]) == req,
        "replayed or substituted challenge",
    )
    profile.host.challenges.update(ids.values())
    for n in ids.values():
        same(
            a.doc(profile.checker + "ids/" + str(n)),
            ids,
            "missing challenge reservation",
        )
    check(number(info["operatorUnixMicros"], 1), "missing checker timing")
    same(
        info,
        {
            "version": 1,
            "operatorUnixMicros": info["operatorUnixMicros"],
            "timeoutMicros": 30_000_000,
            "stage": stage,
            "challenge": ids,
            "checker": CHECKER,
        },
        "untrusted checker or session",
    )
    status = a.doc(folder + "process.json")
    duration = status["elapsedMicros"]
    check(number(duration, 1) and duration <= info["timeoutMicros"], "checker deadline")
    same(
        status,
        {
            "sent": a.sizes[folder + "stdin"],
            "exit": 0,
            "signal": None,
            "elapsedMicros": duration,
            "failure": None,
        },
        "checker process failed",
    )
    check(a.bytes(folder + "stderr") == b"", "checker stderr")
    stdout = "lost-stdout" if lost else "stdout"
    files = a.objects(folder)
    check(
        files.keys()
        == {
            "stdin",
            stdout,
            "stderr",
            "final.json",
            "session.json",
            "process.json",
            "invocation.json",
            "identities.json",
        },
        "wrong checker file roster",
    )
    final_pin = files.pop("final.json")
    files["stdout"] = files.pop(stdout)
    cause = None
    if lost:
        cause = {
            "kind": {"cause": "storage"},
            "message": "missing checker trace file",
            "request": ids["request"],
        }
    same(
        a.doc(folder + "final.json"),
        {
            "status": "refused" if lost else "consumed",
            "challenge": ids,
            "failure": cause,
            "files": files,
        },
        "wrong checker disposition",
    )
    receipt = {
        "challenge": ids,
        "checker": CHECKER["binding"],
        "stage": stage,
        "invocation": files["invocation.json"],
        "record": final_pin,
    }
    return info, receipt


def loss_receipt(doc, stage, ordinal, req, prior, retained, files, start, stop):
    directory = "requests/" + req + "/"
    check(
        all(number(doc[k], 1) for k in ("startNs", "lostNs", "stopNs"))
        and start <= doc["startNs"] <= doc["lostNs"] <= doc["stopNs"] <= stop,
        "unrelated loss timing",
    )
    same(
        doc,
        {
            "version": 1,
            "event": "archive-result-loss",
            "stage": stage,
            "ordinal": ordinal,
            "request": req,
            "checkerSha256": CHECKER["elf"],
            "previousCount": len(prior),
            "previousSha256": identity(retained),
            "stdoutSha256": files["lost-stdout"],
            "retained": directory + "lost-stdout",
            "finalSha256": files["final.json"],
            "failure": {
                "kind": {"cause": "storage"},
                "message": "missing checker trace file",
                "request": int(req),
            },
            **{k: doc[k] for k in ("startNs", "lostNs", "stopNs")},
        },
        "missing or unrelated lost-result observation",
    )


def stages_until(op, phase, ordinal):
    if phase in BAD:
        return []
    roles = GATES[op]
    if phase == "positive":
        return roles
    occurrences = [i for i, (stage, _) in enumerate(roles) if phase == stage]
    check(1 <= ordinal <= len(occurrences), "nonexistent gate")
    return roles[: occurrences[ordinal - 1] + 1]


def roster(subject, transport, late):
    """Emit the required independent actions, including prerequisite runs."""
    if subject.startswith("cold-"):
        stage, n = losses("dev")[int(subject[-1])]
        yield "dev", "cli", stage, n, False
        yield "dev", "cli", "positive", 1, False
        return
    preparatory = {
        "use": ["certify"],
        "test": ["certify"],
        "mutate": ["certify", "test"],
        "strict": ["certify", "test", "mutate"],
        "goals": ["check"],
        "explain": ["check"],
        "report": (
            ["certify"]
            if transport == "cli"
            else ["certify", "test", "mutate", "strict"]
        ),
    }
    negative = [] if late else [("missing", 1), ("swapped", 1)]
    if subject != "dev":
        negative.extend(losses(subject, late))
    for index, (fault, n) in enumerate([("positive", 1), *negative, ("positive", 1)]):
        if fault not in BAD:
            for setup in preparatory.get(subject, []):
                yield setup, "cli", "positive", 1, True
        op = "use" if subject == "dev" and index else subject
        yield op, transport, fault, n, False


def frames(raw):
    check(raw.endswith(b"\n") and b"\r" not in raw, "unterminated RPC frame")
    return [decode(f) for f in raw[:-1].split(b"\n")]


def one_line(raw):
    rows = frames(raw)
    check(len(rows) == 1, "extra reply or server event")
    return rows[0]


def cli_reply(profile, path, op, requested, index, phase, start, stop):
    a = profile.a
    argv = {
        "certify": ["prove", "--strict"],
        "strict": ["report", "--strict"],
        "export": ["openapi", "--check"],
        "new": ["new", "project"],
        "use": ["dev"],
    }.get(op, [op])
    cwd = profile.app if op != "new" else profile.app.rsplit("/", 1)[0]
    command = [EXE, *argv, *(["--run-id", requested] if requested else []), "--json"]
    if index % 2:
        command += ["--app", cwd]
    files = {"command.json", "stdout", "stderr", "process.json"}
    if phase in STAGES:
        files.add("sync.trace")
        command = [
            "/usr/bin/strace",
            "-qq",
            "-e",
            "trace=fsync,fdatasync",
            "-e",
            "inject=fsync:delay_exit=5000",
            "-e",
            "inject=fdatasync:delay_exit=5000",
            "-o",
            ROOT + "/" + path + "sync.trace",
            *command,
        ]
        lines = a.bytes(path + "sync.trace").splitlines()
        delayed = re.compile(rb"f(?:data)?sync\([0-9]+\)\s+= 0 \(DELAYED\)")
        check(
            any(delayed.fullmatch(row) for row in lines)
            and all(
                delayed.fullmatch(row) or row.startswith(b"--- SIGCHLD {")
                for row in lines
            ),
            "unrelated or failed timing observer",
        )
    same(
        a.doc(path + "command.json"),
        {"argv": command, "cwd": cwd, "grant": profile.pin},
        "unknown command, app, grant or launch flags",
    )
    reply = one_line(a.bytes(path + "stdout"))
    process = a.doc(path + "process.json")
    pid = process["pid"]
    live = op in ("dev", "use") and phase == "positive"
    check(number(pid, 1), "missing process")
    same(
        process,
        {"pid": pid, "code": -2 if live else reply["exit"]},
        "unexpected process exit",
    )
    if live:
        files.update(("response.raw", "live.json"))
        raw = a.bytes(path + "response.raw")
        check(
            raw
            == (
                b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\n"
                b'Content-Length: 27\r\n\r\n{"message":"Hello, world!"}'
            ),
            "unexpected live response",
        )
        when = a.doc(path + "live.json")["timeNs"]
        check(number(when) and start < when < stop, "stale service observation")
        same(
            a.doc(path + "live.json"),
            {
                "pid": pid,
                "timeNs": when,
                "response": digest(raw),
                "elf": profile.app + "/" + reply["elf"],
                "sha256": reply["sha256"],
            },
            "different running process or ELF",
        )
    log = b""
    if op == "check" and phase == "positive":
        build = profile.out + reply["runId"] + "/check/link/"
        line = (
            f"INFO: Running command line: bazel-bin/app/{profile.project}.dev".encode()
        )
        for attempt in reply["data"]["development"]["attempts"]:
            if line in a.bytes(build + attempt["logRef"]).splitlines():
                log += line + b"\n"
    check(a.bytes(path + "stderr") == log, "unexpected CLI logs")
    return reply, files, False


def rpc(transport, tool, args, data, replies, startup):
    """Independently match discovery, initialization, catalog and exact call."""
    modern = transport == "modern"
    version = VERSIONS[transport]
    client = {"name": "proven-control-observer", "version": "1"}
    prefix = "io.modelcontextprotocol/"

    def request(method, key, params):
        if modern:
            params["_meta"] = {
                prefix + "protocolVersion": version,
                prefix + "clientInfo": client,
                prefix + "clientCapabilities": {},
            }
        value = {"jsonrpc": "2.0", "method": method, "params": params}
        if key is not None:
            value["id"] = key
        return value

    initial = (
        [request("server/discover", 1, {})]
        if modern
        else [
            request(
                "initialize",
                1,
                {"protocolVersion": version, "clientInfo": client, "capabilities": {}},
            ),
            request("notifications/initialized", None, {}),
        ]
    )
    if startup:
        same(
            frames(data) if data else [],
            initial[:1] if data else [],
            "unexpected startup request",
        )
        return one_line(replies)
    same(
        frames(data),
        [
            *initial,
            request("tools/list", 2, {}),
            request("tools/call", 3, {"name": "proven_" + tool, "arguments": args}),
        ],
        "wrong MCP request",
    )
    incoming = frames(replies)
    check(len(incoming) == 3, "missing or extra MCP response")
    answers = []
    for key, frame in enumerate(incoming, 1):
        content = frame["result"]
        same(frame, {"id": key, "jsonrpc": "2.0", "result": content}, "RPC envelope")
        if modern:
            check(
                content["resultType"] == "complete"
                and content["_meta"][prefix + "serverInfo"]["name"] == "proven"
                and content["_meta"]["dev.proven/schemaVersion"] == 1,
                "modern discovery",
            )
        answers.append(content)
    hello, listing, result = answers
    check(
        "tools" in hello["capabilities"]
        and (
            version in hello["supportedVersions"]
            if modern
            else hello["protocolVersion"] == version
            and hello["serverInfo"]["name"] == "proven"
        ),
        "incorrect negotiated protocol",
    )
    names = [entry["name"] for entry in listing["tools"]]
    check(
        sorted(names) == sorted("proven_" + name for name in READ | WRITE),
        "unexpected MCP capability",
    )
    obj = result["structuredContent"]
    (text,) = result["content"]
    check(
        result["isError"] is (obj["exit"] != 0) and text["type"] == "text",
        "MCP error flag",
    )
    same(decode(text["text"].encode()), obj, "conflicting MCP results")
    return obj


def mcp_reply(profile, path, op, requested, transport, phase, start, stop, record):
    a = profile.a
    path += "client/"
    args = (
        {}
        if op == "describe"
        else {"projectId": profile.project, "snapshot": profile.snap}
    )
    if requested:
        args["runId"] = requested
    if op == "explain":
        args["index"] = 0
    before = None
    if op in ("test", "mutate"):
        pub = profile.out + requested + "/bin/"
        before = {
            "publicationSha256": a.pins[pub + "publication.json"],
            "elf": f"out/{requested}/bin/hello",
            "sha256": a.pins[pub + "hello"],
        }
    fault = (
        "TRUSTED_INPUT"
        if phase in BAD
        else ("CHECKER_REJECTED" if phase in STAGES else None)
    )
    same(
        a.doc(path + "command.json"),
        {
            "argv": [EXE, "mcp"],
            "cwd": profile.app,
            "cliSha256": profile.host.cli,
            "authoritySha256": profile.pin,
            "tool": op,
            "version": transport,
            "expected": fault,
            "protocolVersion": VERSIONS[transport],
            "projectId": profile.project,
            "snapshot": profile.snap,
            "requestedRun": requested,
            "previous": before,
            "arguments": args,
            "timeoutSeconds": 1890,
        },
        "wrong MCP command or prior publication",
    )
    observer = a.doc(path + "observer.json")
    streams = {
        key: a.pins[path + key] for key in ("command.json", "stdin", "stdout", "stderr")
    }
    startup = observer["stage"] == "startup"
    observed = [
        "startedNs",
        *([] if startup else ["discoveredNs", "callNs"]),
        "finishedNs",
    ]
    times = [start, *(observer[key] for key in observed), stop]
    check(
        all(number(t, 1) for t in times)
        and times == sorted(times)
        and number(observer["pid"], 1),
        "bad discovery and call sequence",
    )
    same(
        observer,
        {
            "pid": observer["pid"],
            **{k: observer[k] for k in observed},
            "sha256": streams,
            "observed": record["result"],
            "stage": "startup" if startup else "call",
            "processExit": 3 if startup else 0,
            "status": "MATCH",
        },
        "unmatched MCP transport evidence",
    )
    out, err = a.bytes(path + "stdout"), a.bytes(path + "stderr")
    if startup:
        check(phase in BAD and bool(out) != bool(err), "premature MCP interruption")
    else:
        check(not err, "MCP error stream")
    reply = rpc(transport, op, args, a.bytes(path + "stdin"), out or err, startup)
    return reply, {"client/" + k for k in (*streams, "observer.json")}, startup


def validate_reply(
    profile, reply, op, transport, phase, requested, lost, startup, setup
):
    keys(
        reply,
        "schemaVersion command exit elapsedMs result projectId snapshot invocationId "
        "runId freshness complete proof decision elf sha256 address port description "
        "contracts artifacts limitations diagnostics data",
        "reply schema",
    )
    display = transport != "cli" and op in READ
    success = phase == "positive"
    diagnostic = success and setup and profile.project == "inventory"
    code = 4 if diagnostic else (0 if success else (3 if phase in BAD else 6))
    result = {
        "new": "CREATED",
        "check": "CHECKED",
        "openapi": "GENERATED",
        "export": "MATCH",
        "prove": "PROVED",
        "certify": "PROVED",
        "build": "PROVED",
        "dev": "STARTING",
        "use": "STARTING",
        "test": "TESTED",
        "mutate": "MUTATIONS_CHECKED",
        "strict": "REPORTED",
        "report": "REPORTED",
    }
    wanted = "REJECTED" if code else ("READ" if display else result[op])
    check(
        number(reply["schemaVersion"], 1)
        and reply["schemaVersion"] == 1
        and number(reply["elapsedMs"])
        and number(reply["exit"])
        and reply["exit"] == code
        and reply["command"] == ("mcp" if startup else cli_name(op, transport))
        and reply["result"] == wanted
        and type(reply["data"]) is dict,
        "unexpected decision, operation or exit",
    )
    check(
        type(reply["diagnostics"]) is list
        and type(reply["contracts"]) is list
        and type(reply["artifacts"]) is list,
        "response collections",
    )
    if reply["invocationId"] is not None:
        value = reply["invocationId"]
        check(
            RUN.fullmatch(value)
            and value not in profile.host.invocations | profile.host.runs,
            "reused CLI or MCP invocation",
        )
        profile.host.invocations.add(value)
    if success or (phase in STAGES and not display and op != "new"):
        check(
            reply["projectId"] == profile.project
            and reply["snapshot"] == profile.snap
            and reply["invocationId"] is not None,
            "foreign or missing project binding",
        )
    else:
        check(
            reply["projectId"] in (None, profile.project)
            and reply["snapshot"] in (None, profile.snap),
            "foreign rejection",
        )
    issues = reply["diagnostics"]
    run = reply["runId"]
    if requested and run is not None:
        check(run == requested, "different requested run")
    if not success:
        (issue,) = issues
        if phase in BAD:
            check(
                issue["code"] == "TRUSTED_INPUT"
                and issue["phase"] == "policy"
                and issue["message"] == "The protected inputs changed",
                "wrong preflight denial",
            )
        else:
            check(
                issue["code"] == "CHECKER_REJECTED"
                and issue["phase"] == "acceptance"
                and issue["message"] == "missing checker trace file"
                and issue["facts"] == ["request " + lost, "kind Storage"],
                "unrelated loss or other refusal",
            )
        rendered = op in ("strict", "report") and transport == "cli"
        damaged = rendered and phase in BAD
        fresh = (
            "STALE"
            if damaged
            else "UNKNOWN"
            if display or phase in BAD or op == "new"
            else "CURRENT"
        )
        check(
            issue["severity"] == "error"
            and number(issue["exit"])
            and issue["exit"] == code
            and reply["freshness"] == fresh
            and reply["complete"] is (False if rendered else None)
            and reply["decision"] == ("REJECTED" if damaged or op == "strict" else None)
            and not reply["contracts"]
            and reply["description"] is None,
            "acceptance on a denied path",
        )
        if fresh == "UNKNOWN":
            check(not reply["artifacts"], "unbound denial exposed evidence")
        if not (transport == "cli" and op in ("report", "strict")):
            permitted = {"runRecord"} if op == "check" and phase in STAGES else set()
            check(
                reply["data"].keys() <= permitted,
                "denial produced an application answer",
            )
    elif diagnostic or op == "explain":
        check(
            issues
            and "OPEN_GOAL" in {i["code"] for i in issues}
            and all(i["exit"] == 4 for i in issues),
            "wrong diagnostic witness",
        )
        if op == "explain":
            old = profile.a.doc(profile.out + run + "/state.json")["diagnostics"][0]
            same(issues, [old], "changed explanation")
            same(reply["data"]["diagnostic"], old, "different explained diagnostic")
    else:
        check(not issues, "unexpected diagnostic")
    if success:
        check(
            reply["freshness"]
            == ("UNKNOWN" if op in ("new", "describe", "contracts") else "CURRENT"),
            "unexpected stale or partial result",
        )
        if op in ("new", "describe", "contracts"):
            check(run is None, "unrelated run on unversioned observation")
        else:
            check(RUN.fullmatch(run), "unidentified command")
        decision = (
            "PASS"
            if op == "strict" or (op == "report" and display)
            else "WORKING"
            if op == "report"
            else None
        )
        complete = (
            True
            if op in ("strict", "test", "mutate") or (op == "report" and display)
            else False
            if op in ("check", "report")
            else None
        )
        check(
            reply["decision"] == decision and reply["complete"] is complete,
            "wrong completeness or strict outcome",
        )
        if op == "describe":
            check(
                set(reply["description"]["operations"]) == {"hello", "openapi"},
                "wrong described operations",
            )
        if op == "contracts":
            check(
                [c["propertyId"] for c in reply["contracts"]] == ["ExactResponse"],
                "wrong displayed contract",
            )
        if op == "goals":
            same(reply["data"]["goals"], [], "unrelated goals")
        if op in ("openapi", "export"):
            same(
                reply["data"],
                {"checked": op == "export", "file": f"out/{run}/openapi.json"},
                "wrong OpenAPI action",
            )
    live = success and op in ("dev", "use")
    check(
        reply["address"] == ("127.0.0.1:8080" if live else None)
        and reply["port"] == (8080 if live else None),
        "improper server startup",
    )
    returned = (reply["proof"], reply["elf"], reply["sha256"])
    if (
        run
        and phase not in BAD
        and (
            (op in ("build", "dev", "prove", "certify") and success)
            or op in ("use", "test", "mutate", "strict")
            or (op == "report" and (success or not display))
        )
    ):
        elf = profile.a.pins[profile.out + run + "/bin/hello"]
        check(
            returned == ("PROVED", f"out/{run}/bin/hello", elf),
            "unbound published image",
        )
    else:
        check(
            returned == (None, None, None),
            "new publication on refused or diagnostic run",
        )
    return {
        "code": code,
        "result": wanted,
        "runId": run,
        "diagnostic": issues[0]["code"]
        if issues and (not display or not success)
        else None,
    }


def true_logs(a, root, links):
    check(
        links
        and all(path_ok(p) and a.pins[root + p] == pin for p, pin in links.items()),
        "raw command or evidence log differs",
    )


def launch(a, prefix, target, expected=0):
    metrics = a.doc(prefix + "launch.metrics.json")
    argv = a.doc(prefix + "launch.command.json")["argv"]
    check(
        argv[:9]
        == [
            "bazel",
            "--nosystem_rc",
            "--nohome_rc",
            "--batch",
            argv[4],
            "--define",
            "checked=off",
            "--lockfile_mode=error",
            "--jobs=4",
        ]
        and argv[4] in ("build", "run", "test")
        and "--invocation_id=" in " ".join(argv)
        and target in argv
        and a.bytes(prefix + "launch.exit") == f"{expected}\n".encode()
        and metrics["timeout"] is False
        and metrics["exitCode"] == expected
        and metrics["elapsedSeconds"] > 0
        and metrics["logSha256"] == a.pins[prefix + "launch.log"]
        and a.sizes[prefix + "events.jsonl"] > 0
        and (a.sizes[prefix + "spawns.json"] > 0 or argv[4] == "run"),
        "missing complete local Bazel invocation",
    )
    if argv[4] == "run":
        # Bazel run can reuse the launcher. Successful diagnostics emit
        # stdout. The open-goal control emits its witness on stderr.
        marker = "INFO: Running command line: bazel-bin/app/" + target.removeprefix(
            "//app:"
        )
        lines = a.bytes(prefix + "launch.log").splitlines()
        check(
            marker.encode() in lines
            and metrics["stdoutSha256"] == a.pins[prefix + "stdout"]
            and (
                a.sizes[prefix + "stdout"] > 0
                if expected == 0
                else expected == 1
                and target == "//app:inventory.dev"
                and b"error: `reserve` has goals that its tactic doesn't prove" in lines
                and any(
                    row.strip().startswith(b"goal returns-then-id-eq1-clause-balance,")
                    for row in lines
                )
            ),
            "missing launched diagnostic",
        )


def events(a, path, invocation, command):
    rows = [decode(line) for line in a.bytes(path + "events.jsonl").splitlines()]
    (start,) = [event["started"] for event in rows if "started" in event]
    (stop,) = [event["finished"] for event in rows if "finished" in event]
    same(
        invocation,
        {
            "workspace": start["workspaceDirectory"],
            "invocationId": start["uuid"],
            "bazel": start["buildToolVersion"],
            "start": start["startTime"],
            "finish": stop["finishTime"],
            "status": stop["exitCode"]["name"],
        },
        "stale or different Bazel event history",
    )
    check(
        start["command"] == command
        and invocation["status"] == "SUCCESS"
        and stop["overallSuccess"] is True
        and f"--invocation_id={start['uuid']}"
        in a.doc(path + "launch.command.json")["argv"],
        "different invocation or unsuccessful build",
    )
    if command == "test":
        results = [
            (r["id"]["testSummary"]["label"], r["testSummary"])
            for r in rows
            if "testSummary" in r
        ]
        check(
            sorted(label for label, _ in results)
            == ["//app:hello_test", "//runtime:runtime_test"]
            and all(
                item["totalRunCount"] == 1
                and item["overallStatus"] == "PASSED"
                and item["passed"]
                for _, item in results
            ),
            "missing raw native test success",
        )
    else:
        completed = [
            r["completed"]["success"]
            for r in rows
            if "completed" in r
            and r["id"].get("targetCompleted", {}).get("label") == "//app:hello"
        ]
        same(completed, [True], "missing raw completed target")


def engine(profile, root, rel, seal):
    a = profile.a
    link = root + rel + "/link/"
    doc = a.doc(link + "engine.json")
    proof = doc["program"]
    elf = seal["elf"]
    check(
        doc["kind"] == "BUILT"
        and proof["target"] == "//app:hello"
        and proof["compilerSha256"] == CHECKER["compiler"]
        and proof["libraryLockSha256"] == profile.host.library
        and proof["cacheArchiveSha256"] == profile.host.cache
        and proof["archivedSha256"] == elf,
        "unmatched proven program",
    )
    true_logs(a, link, proof["logs"])
    launch(a, link + "program/", "//app:hello")
    events(a, link + "program/", proof["invocation"], "build")
    actual = a.production[link + "program/spawns.json"].copy()
    actions = proof["actions"]
    for row in actions:
        check(
            row["exitCode"] == 0
            and row["runner"] == "processwrapper-sandbox"
            and PIN.fullmatch(row["actionKey"])
            and PIN.fullmatch(row["inputsSha256"])
            and row["inputCount"] > 0
            and row["outputs"],
            "unexecuted production action",
        )
        listed, commitment = actual.pop((row["target"], row["mnemonic"]))
        check(
            digest(row["output"].encode()) in listed
            and identity(
                {k: v for k, v in row.items() if k not in ("actionKey", "output")}
            )
            == commitment,
            "action not bound to raw input, output and process observations",
        )
    check(not actual, "unreported production action")
    for mnemonic, field in (
        ("RattleVerdict", "verdict"),
        ("RattlePublish", "publication"),
    ):
        (row,) = [x for x in actions if x["mnemonic"] == mnemonic]
        check(
            row["target"] == "//app:hello"
            and identity(row, sort=False) == seal[field]
            and row["outputs"][row["output"]] == elf,
            "unrelated verdict or publication action",
        )
    check(
        {"RattleTheorem", "RattleBodies", "RattleTyping", "RattleContracts"}
        <= {row["mnemonic"] for row in actions}
        and {
            "app/proofs/Lib.antt",
            "app/specs/Lib.antt",
            "app/specs/Generality.antt",
            "app/specs/G7Declaration.antt",
        }
        <= proof["sources"].keys(),
        "missing proof dependencies",
    )
    for path, pin in proof["sources"].items():
        if path.startswith("app/"):
            check(a.pins[root + "generated/" + path] == pin, "verified another source")
        else:
            check(profile.files[path] == pin, "changed runtime source")
    if rel == "tests/unit":
        tests = doc["tests"]
        check(
            tests["programInvocation"] == proof["invocation"]["invocationId"]
            and tests["programReceiptSha256"] == identity(proof, sort=False)
            and tests["programElfSha256"] == elf
            and tests["suites"].keys() == {"//app:hello_test", "//runtime:runtime_test"}
            and tests["suites"]["//app:hello_test"]["passed"]
            == ["hello::witnesses::response"],
            "wrong test executable",
        )
        true_logs(a, link, tests["logs"])
        launch(a, link + "tests/", "//app:hello_test")
        events(a, link + "tests/", tests["invocation"], "test")
    binding = a.doc(root + "binding-audit.json")
    check(
        binding["variant"] == "production"
        and binding["target"] == proof["target"]
        and binding["declarationSha256"] == profile.source["api.toml"]
        and binding["files"] == a.objects(root + "generated/")
        and binding["instanceSha256"] == a.pins[root + "instance.json"]
        and binding["appSources"]
        == {p: d for p, d in proof["sources"].items() if p.startswith("app/")},
        "incorrect proof-to-program binding",
    )
    executed = {}
    for key in ["RattleTheorem", "RattleBodies", "RattleVerdict", "RattlePublish"]:
        (executed[key],) = [
            act
            for act in actions
            if act["mnemonic"] == key and act["target"] == "//app:hello"
        ]
    return proof, executed, binding


def report(profile, reply, good, strict, run, damaged):
    a = profile.a
    data = reply["data"]
    if damaged:
        check(
            data["refusalRoot"] == f"out/{reply['invocationId']}/out/{run}",
            "damaged grant did not use an isolated rejection report",
        )
        root = profile.base + data["refusalRoot"] + "/"
    else:
        root = profile.out + run + "/"
    raw = a.doc(root + "report.json")
    same(data["report"], raw, "returned a different report")
    status = "REJECTED" if not good else "PASS" if strict else "WORKING"
    title = f"# Proven guarantee report\n\n**{status}** · "
    check(
        raw["run"]["runId"] == run
        and raw["run"]["status"] == status
        and a.bytes(root + "report.md").startswith(title.encode()),
        "wrong report status or rendering",
    )
    if not good:
        same(raw["diagnostics"], reply["diagnostics"], "different refusal diagnostic")
    return root


def effects(before, a, profile, op, run, phase, executed, ok):
    """Reconstruct visible effects from the retained immutable run once.

    In particular, a completed *private* build is possible when the result
    at the publish gate is lost. No public binary may exist on that run.
    """
    now = {k: v.copy() if isinstance(v, dict) else v for k, v in before.items()}
    if op == "new":
        check(not before["created"], "starter already existed")
        now["created"] = ok
    if not run or phase in BAD:
        return now
    rel = f"out/{run}/"
    root = profile.base + rel

    def add(group, path):
        now[group][rel + path] = a.pins[root + path]

    if "generate" in executed:
        add("generated", "bindings.json")
    if "build" in executed:
        for name in ("hello", "hello.verdict"):
            add("published", "build/link/products/" + name)
    if ok and op == "openapi":
        now["published"]["out/openapi.json"] = a.pins[root + "openapi.json"]
        check(
            now["published"]["out/openapi.json"]
            == a.pins[profile.out + "openapi.json"],
            "unexpected OpenAPI output",
        )
    if ok and op in ("prove", "certify", "build", "dev", "use"):
        add("published", "bin/hello")
        add("published", "bin/publication.json")
        now["activated"]["latest/" + profile.snap + ".json"] = digest(
            encoded(run) + b"\n"
        )
    return now


def validate_development(profile, folder, reply):
    a = profile.a
    link = folder + "check/link/"
    dev = a.doc(link + "development.json")
    same(reply["data"]["development"], dev, "different diagnostic result")
    alternate = dev.get("validationAttempts", [])
    attempts = dev["attempts"] + alternate
    if profile.project == "hello":
        check(
            dev["status"] == "PASSED"
            and not dev["diagnostics"]
            and dev["only"] is None
            and len(alternate) == len(dev["attempts"]) == 1,
            "missing main or native-test diagnostic",
        )
    else:
        check(
            dev["status"] == "OPEN"
            and attempts
            and not alternate
            and attempts[-1]["exitCode"] == 1
            and any(
                v["function"] == "reserve"
                and v["kind"] == "openGoal"
                and any(
                    goal["id"] == "returns-then-id-eq1-clause-balance"
                    for goal in v["goals"]
                )
                for v in dev["diagnostics"]
            )
            and any(v.get("goal") for v in reply["diagnostics"]),
            "explain fixture did not reach the proof goal",
        )
    for pos, entry in enumerate(attempts):
        rel = f"dev/{pos}/"
        same(entry, a.doc(link + rel + "attempt.json"), "different diagnostic attempt")
        check(
            entry["logRef"] == rel + "launch.log"
            and entry["timeout"] is False
            and f"--invocation_id={entry['invocationId']}"
            in a.doc(link + rel + "launch.command.json")["argv"],
            "stale development trace",
        )
        suffix = ".tests.dev" if pos >= len(dev["attempts"]) else ".dev"
        launch(a, link + rel, "//app:" + profile.project + suffix, entry["exitCode"])


def validate_test_rows(profile, root, st):
    a = profile.a
    if not st["verifiedTests"]:
        check(not st["tests"] and not st["mutations"], "unauthorized test results")
        return
    cases = st["tests"]
    check(
        (set(cases) == set(ROLES if st["verifiedMutations"] else ROLES[:2])),
        "strict role mismatch",
    )
    elf = st["proof"]["identity"]
    for row in [*cases.values(), *st["mutations"].values()]:
        check(
            row["runId"] == st["runId"]
            and row["inputSha256"] == identity(st["inputs"])
            and row["passed"] is True
            and row["complete"] is True
            and row["evidence"]
            and len(row["evidence"]) == len(set(row["evidence"]))
            and all(path_ok(k) and root + k in a.pins for k in row["evidence"]),
            "unbound test or mutation role",
        )
    check(
        cases["response"]["detail"]["checkedSha256"] == elf
        and cases["quickstart"]["detail"]["executedSha256"] == elf,
        "unit and HTTP subjects disagree",
    )
    http = root + "tests/http/quickstart/"
    same(
        a.doc(http + "observed.json"),
        cases["quickstart"]["detail"],
        "HTTP transcript mismatch",
    )
    for n, (target, body) in enumerate(
        (
            ("hello", digest(b'{"message":"Hello, world!"}')),
            ("openapi.json", a.pins[root + "openapi.json"]),
        )
    ):
        req = a.bytes(http + str(n) + ".request")
        raw = a.bytes(http + str(n) + ".response")
        head, sep, payload = raw.partition(b"\r\n\r\n")
        check(
            req.startswith(f"GET /{target} HTTP/1.1\r\n".encode())
            and sep
            and head.startswith(b"HTTP/1.1 200 ")
            and digest(payload) == body,
            "wrong wire response or subject",
        )
    for name, row in st["mutations"].items():
        detail = row["detail"]
        expected = {
            "M-UNCHANGED": ("UNCHANGED", "PASSED"),
            "M-SYNTAX": ("SYNTAX", "INVALID"),
            "M-DEADLINE": ("INFRASTRUCTURE", "ERROR"),
        }
        check(
            (detail["kind"], detail["status"]) == expected[name],
            "mutation misclassification",
        )
        if name == "M-UNCHANGED":
            check(detail["controlSha256"] == elf, "changed positive control")
        elif name == "M-SYNTAX":
            prefix = root + "mutations/M-SYNTAX/"
            output = a.doc(prefix + "link/engine.json")
            failure = output["rejection"]
            check(
                output["kind"] == "REJECTED"
                and failure["class"] == "INVALID"
                and failure["invocation"]["status"] == "BUILD_FAILURE"
                and failure["target"] == "//app:hello"
                and failure["compilerSha256"] == CHECKER["compiler"]
                and failure["operationId"] == detail["operationId"] == "hello"
                and failure["propertyId"] == detail["propertyId"] == "ExactResponse"
                and failure["diagnostics"]
                and failure["goal"] is None
                and not a.objects(prefix + "link/products/"),
                "unrelated or accepted syntax mutation",
            )
            true_logs(a, prefix + "link/", failure["logs"])
            launch(a, prefix + "link/program/", "//app:hello", 1)
            check(
                detail["goal"] is None
                and detail["witness"] is None
                and detail["source"]
                == identity(a.objects(root + "mutations/M-SYNTAX/generated/")),
                "syntax failure received semantic credit",
            )
        else:
            trial = root + "mutations/M-DEADLINE/"
            deadline = a.doc(trial + "rejection.json")
            check(
                deadline["timeout"] is True
                and deadline["exitCode"] == 124
                and not a.objects(trial + "link/products/")
                and any(
                    x["code"] == "TIMEOUT" and x["exit"] == 6
                    for x in detail["observation"]
                ),
                "unrelated deadline control",
            )
    if st["verifiedMutations"]:
        check(
            set(st["mutations"]) == set(MUTANTS)
            and cases["mutation"]["detail"]["baseline"] == elf
            and a.pins[root + "mutations/observations.json"]
            == cases["mutation"]["detail"]["mutationsSha256"],
            "missing mutation trial",
        )
        same(
            st["mutations"],
            a.doc(root + "mutations/observations.json"),
            "different mutations",
        )


def step_inputs(profile, op, gates, index, state, root):
    _, label = gates[index]
    if label in ("generate", "read", "copy-starter"):
        return profile.inputs(None)
    generated = state["generated"]
    check(generated, "missing generated inputs")
    if label == "mutations/M-SYNTAX" and index == 5:
        alternate = profile.a.objects(root + label + "/generated/")
        body = "app/src/main.rt"
        original = profile.a.bytes(root + "generated/" + body)
        token = b"    proven_constant_hello()"
        check(
            original.count(token) == 1
            and alternate
            == {
                **generated,
                body: digest(original.replace(token, b"        return ; ]")),
            },
            "unreviewed mutation or changed positive program",
        )
        generated = alternate
    return profile.inputs(generated)


class History:
    """Replay the actual sequence without trusting the producer's outcome labels."""

    def __init__(self, profile):
        self.b = profile
        self.a = profile.a
        self.previous = {}
        self.retained = {}
        self.seen_dirs = set()
        self.effects = {
            "created": False,
            "generated": {},
            "activated": {},
            "published": {},
        }
        self.when = self.stop = 0
        self.latest = None
        self.active = None
        self.artifacts = {}
        self.summaries = []
        self.exceptional = set()

    def establish(self, run):
        self.b.host.add_run(run)
        root = self.b.out + run + "/"
        state = self.a.doc(root + "state.json")
        generated = self.a.objects(root + "generated/")
        check(
            state["schemaVersion"] == 1
            and state["runId"] == run
            and state["project"] == self.b.project
            and state["profile"] == self.b.profile
            and state["revision"] == self.b.host.rev
            and state["sourceId"] == self.b.snap
            and state["subset"] is None
            and state["generated"] == generated
            and self.b.inputs(generated or None) == state["inputs"] == state["after"],
            "changed application, proof or input state",
        )
        self.artifacts[run] = {
            "receipts": [],
            "commands": set(),
            "latest": {},
            "steps": [],
            "state": state,
            "diagnostics": [],
            "failedMutation": None,
            "strict": set(),
            "reports": False,
        }
        check(self.active != run, "missing new run")
        self.active = run

    def request(self, req, op, transport, gate, scope, inv, lost, stored):
        b, a = self.b, self.a
        source = b.checker + "requests/" + req + "/"
        stage, step = gate
        session, receipt = check_request(b, source, req, stage, lost)
        check(
            session["operatorUnixMicros"] > self.when,
            "ambiguous or reversed challenge order",
        )
        self.when = session["operatorUnixMicros"]
        caller, response = invocation(
            b, source, session, (op, transport), gate, scope, inv
        )
        check(
            a.bytes(source + ("lost-stdout" if lost else "stdout")) == response,
            "non-affirmative or malformed checker output",
        )
        if (
            lost
            and stored
            and (step.startswith("mutations/") or step == "unchanged-control")
        ):
            trial = "mutations/M-UNCHANGED" if step == "unchanged-control" else step
            row = self.artifacts[scope["run"]]
            check(row["failedMutation"] is None, "repeated failed mutation")
            row["failedMutation"] = trial + "/error.json"
        if stored and not lost:
            run = scope["run"]
            rel = "acceptance/" + req + "/"
            destination = b.out + run + "/" + rel
            snapshot = a.objects(destination)
            check(
                snapshot.pop("receipt.json") == a.pins[destination + "receipt.json"]
                and snapshot == a.objects(source),
                "changed or incomplete consumed record",
            )
            same(
                a.doc(destination + "receipt.json"), receipt, "unrelated stored receipt"
            )
            history = self.artifacts[run]
            history["receipts"].append(rel + "receipt.json")
            history["steps"].append(step)
            if step == "publish-checked-program":
                check(
                    history["state"]["proof"]["receipt"] == rel + "receipt.json",
                    "publication without authorization",
                )
            if stage == S:
                history["strict"].add(req)
                decision = a.doc(source + "invocation.json")
                same(
                    a.doc(b.out + run + "/strict/" + req + ".json"),
                    {
                        "receipt": rel + "receipt.json",
                        "observations": decision["observed"]["report"],
                        "links": decision["trusted"]["links"],
                    },
                    "missing final decision record",
                )
        self.previous[req] = receipt["record"]
        for n in session["challenge"].values():
            key = "ids/" + str(n)
            self.retained[key] = a.pins[b.checker + key]
        for k, d in a.objects(source).items():
            self.retained["requests/" + req + "/" + k] = d
        return caller

    def bindings(
        self,
        root,
        op,
        transport,
        phase,
        ordinal,
        reply,
        requested,
        before,
        after,
        rec,
        lost,
        start,
        stop,
    ):
        b, a = self.b, self.a
        run = reply["runId"]
        gates = stages_until(op, phase, ordinal)
        store = op != "new" and not (op in READ and transport != "cli")
        if phase in BAD:
            store = False
        elif store:
            if op in ("prove", "build", "certify", "dev", "check", "export", "openapi"):
                self.establish(run)
            elif op == "use":
                check(
                    run == self.latest and self.latest is not None,
                    "different deployed subject",
                )
            else:
                check(
                    run == requested and requested is not None,
                    "unbound prior operation",
                )
        prior = dict(self.previous)
        check(before["previous"] == prior, "wrong incoming controller state")
        now = after["current"]
        check(prior.items() <= now.items(), "previous checker record changed")
        fresh = now.keys() - prior.keys()

        def timestamp(req):
            return a.doc(b.checker + "requests/" + req + "/session.json")[
                "operatorUnixMicros"
            ]

        sequence = sorted(fresh, key=timestamp)
        check(len(sequence) == len(gates), "missing or extra consumed decision")
        if phase in STAGES:
            check(
                sequence[-1] == lost["request"], "wrong loss point or retry after loss"
            )
            files = a.objects(b.checker + "requests/" + lost["request"] + "/")
            loss_receipt(
                lost,
                phase,
                ordinal,
                lost["request"],
                prior,
                self.retained,
                files,
                start,
                stop,
            )
        state = self.artifacts[run]["state"] if store else None
        callers = set()
        consumed = {}
        executed = []
        for i, (req, gate) in enumerate(zip(sequence, gates, strict=True)):
            missing = phase in STAGES and i == len(gates) - 1
            inv = reply["invocationId"]
            base_run = run or requested or inv
            if base_run is None:
                # A refusal before constructing a public reply has no public
                # invocation identifier. Authenticate its retained scope instead.
                original = a.doc(b.checker + "requests/" + req + "/invocation.json")
                base_run = original["authority"]["live"]["run"]
                check(
                    RUN.fullmatch(base_run)
                    and base_run not in b.host.invocations | b.host.runs,
                    "unattributed refusal",
                )
                inv = base_run
                b.host.invocations.add(inv)
            scope = {
                "project": b.project,
                "profile": b.profile,
                "inputs": identity(
                    step_inputs(b, op, gates, i, state, b.out + base_run + "/")
                ),
                "revision": b.host.rev,
                "run": base_run,
            }
            callers.add(
                self.request(req, op, transport, gate, scope, inv, missing, store)
            )
            if not missing:
                consumed[req] = gate[0]
                executed.append(gate[1])
        if gates:
            (caller,) = callers
            check(caller not in b.host.callers, "checker invocation replay")
            b.host.callers.add(caller)
        same(rec["consumed"], consumed, "unrecognized authorization")
        same(now, self.previous, "trace reservation map")
        if phase == "positive" and not store:
            check(
                reply["data"]["request"] == sequence[0],
                "display or creation receipt mismatch",
            )
            if op == "new":
                check(
                    reply["data"]["projectPath"] == b.app, "wrong starter destination"
                )
        if store:
            self.link(run, op, transport, reply)
        return executed, sequence

    def link(self, run, op, transport, reply):
        a = self.a
        root = self.b.out + run + "/"
        record = self.artifacts[run]
        state = record["state"]
        key = "commands/" + reply["invocationId"] + ".json"
        command = a.doc(root + key)
        check(number(command["elapsedMs"]), "missing duration")
        same(
            command,
            {
                "command": cli_name(op, transport),
                "invocation": reply["invocationId"],
                "elapsedMs": command["elapsedMs"],
                "runId": run,
                "source": self.b.snap,
                "inputs": identity(state["inputs"]),
                "exit": reply["exit"],
            },
            "command record and actual reply disagree",
        )
        record["commands"].add(key)
        if reply["exit"]:
            record["diagnostics"] = reply["diagnostics"]
        if op in ("strict", "report"):
            record["reports"] = True
        links = reply["artifacts"]
        attrs = {item["path"]: item["sha256"] for item in links}
        check(
            len(links) == len(attrs) and all(PIN.fullmatch(d) for d in attrs.values()),
            "duplicate or invalid artifact links",
        )
        # A later stage can update state, diagnostics and the report.
        # Restrict that exception to the preceding authenticated history.
        if op == "check":
            link = reply["data"]["runRecord"]
            check(
                link["path"] == "state.json" and "state.json" not in attrs,
                "missing separate development identity",
            )
            attrs["state.json"] = link["sha256"]
        for path, pin in attrs.items():
            check(path_ok(path) and root + path in a.pins, "unretained artifact")
            if path not in ("state.json", "diagnostics.jsonl"):
                check(a.pins[root + path] == pin, "unrelated command evidence")
        check(
            "state.json" in attrs and "diagnostics.jsonl" in attrs,
            "missing run identity",
        )
        record["latest"] = attrs
        if reply["exit"] == 0:
            if op in ("prove", "build", "certify", "dev", "use"):
                self.latest = run
            if op == "test":
                same(
                    reply["data"]["tests"],
                    {k: state["tests"][k] for k in ROLES[:2]},
                    "test rows changed after command",
                )
            if op == "mutate":
                same(
                    reply["data"]["mutations"],
                    state["mutations"],
                    "different mutation rows",
                )
        if op == "check" and reply["exit"] in (0, 4):
            validate_development(self.b, root, reply)

    def observe(self, target, i, op, transport, phase, ordinal, setup):
        b, a = self.b, self.a
        slug = f"{i:03d}-{transport}-{'dev' if op == 'use' else op}-{phase}-{ordinal}"
        self.seen_dirs.add(slug)
        root = b.area + slug + "/"
        before, after = a.doc(root + "before.json"), a.doc(root + "after.json")
        rec = a.doc(root + "record.json")
        keys(before, "startNs artifacts previous", "initial observation")
        keys(after, "endNs artifacts current", "terminal observation")
        start, stop = before["startNs"], after["endNs"]
        check(
            number(start) and number(stop) and self.stop < start < stop,
            "reused interval",
        )
        self.stop = stop
        request = (
            self.active
            if op in ("test", "mutate", "strict", "report", "explain", "goals")
            else None
        )
        check(
            not (
                request is None
                and op in ("test", "mutate", "strict", "report", "explain", "goals")
            ),
            "missing prerequisite",
        )
        files = {"before.json", "after.json", "record.json"}
        lost = None
        if phase in STAGES:
            files.add("lost.json")
            lost = a.doc(root + "lost.json")
        elif phase in BAD:
            files.add("damage.json")
            same(
                a.doc(root + "damage.json"),
                {
                    "file": "checker/program",
                    "mode": 0o500,
                    "kind": phase,
                    "original": CHECKER["elf"],
                    "observed": b.host.swap if phase == "swapped" else None,
                },
                "wrong removal or substitution",
            )
        if transport == "cli":
            reply, extra, startup = cli_reply(
                b, root, op, request, i, phase, start, stop
            )
        else:
            reply, extra, startup = mcp_reply(
                b, root, op, request, transport, phase, start, stop, rec
            )
        check(a.objects(root).keys() == files | extra, "unexpected call files")
        summary = validate_reply(
            b,
            reply,
            op,
            transport,
            phase,
            request,
            lost["request"] if lost is not None else None,
            startup,
            setup,
        )
        same(
            rec,
            {
                "ordinal": ordinal,
                "op": "dev" if op == "use" else op,
                "phase": phase,
                "result": summary,
                "consumed": rec["consumed"],
                "requested": request,
                "startNs": start,
                "stopNs": stop,
                "transport": transport,
            },
            "false producer record",
        )
        if i == 1:
            self.effects["created"] = op != "new"
        if op == "new" and i == 2:
            self.effects["created"] = False  # The first copy was moved aside.
        same(before["artifacts"], self.effects, "earlier accepted output changed")
        executed, requests = self.bindings(
            root,
            op,
            transport,
            phase,
            ordinal,
            reply,
            request,
            before,
            after,
            rec,
            lost,
            start,
            stop,
        )
        ok = phase == "positive"
        run = summary["runId"]
        if op in ("strict", "report") and (transport == "cli" or ok):
            location = report(
                b, reply, ok, op == "strict" or transport != "cli", run, phase in BAD
            )
            if phase in BAD:
                self.exceptional.add(location.removeprefix(b.out).split("/")[0])
        self.effects = effects(self.effects, a, b, op, run, phase, executed, ok)
        same(
            after["artifacts"],
            self.effects,
            "unapproved effect or absent expected publication",
        )
        self.summaries.append(
            {
                "path": root,
                "operation": op,
                "transport": transport,
                "prerequisite": setup,
                "fault": phase,
                "ordinal": ordinal,
                "exit": reply["exit"],
                "result": reply["result"],
                "diagnostic": summary["diagnostic"],
                "observedRun": run,
                "requestedRun": request,
                "invocation": reply["invocationId"],
                "checkerRequests": requests,
                "consumed": len(rec["consumed"]),
                "lost": lost["request"] if lost else None,
                "executed": executed,
                "recordSha256": a.pins[root + "record.json"],
                "startup": startup,
            }
        )

    def final_run(self, run, row):
        a, b = self.a, self.b
        root = b.out + run + "/"
        st = row["state"]
        true_logs(a, root, row["latest"])
        same(st["checkerReceipts"], row["receipts"], "hidden or lost checker receipt")
        same(st["diagnostics"], row["diagnostics"], "changed stored refusal")
        same(
            [decode(x) for x in a.bytes(root + "diagnostics.jsonl").splitlines()],
            row["diagnostics"],
            "different diagnostic log",
        )
        files = a.objects(root)
        check(
            {k for k in files if k.startswith("commands/")} == row["commands"],
            "unexpected command history",
        )
        check(
            {k.split("/")[1] for k in files if k.startswith("acceptance/")}
            == {k.split("/")[1] for k in row["receipts"]},
            "replayed receipt",
        )
        check(
            {k for k in files if k.startswith("strict/")}
            == {f"strict/{req}.json" for req in row["strict"]},
            "unaccepted final record",
        )
        steps = row["steps"]
        generated = "generate" in steps
        check(generated is bool(st["generated"]), "generation on denied authorization")
        if generated:
            check(
                a.objects(root + "source/") == b.source, "different generation source"
            )
            same(
                a.doc(root + "world.json"),
                b.host.worlds[b.project],
                "different generated closure",
            )
            for key in (
                "bindings.json",
                "ir.json",
                "instance.json",
                "sources.json",
                "openapi.json",
            ):
                check(
                    a.pins[root + key] == st["generated"][key],
                    "different generated output",
                )
        else:
            check(
                not any(
                    k.startswith(("source/", "generated/"))
                    or k
                    in ("ir.json", "instance.json", "openapi.json", "bindings.json")
                    for k in files
                ),
                "generation before authorization",
            )
        published = "publish-checked-program" in steps
        check(
            set(a.objects(root + "bin/"))
            == ({"hello", "publication.json"} if published else set())
            and (st["proof"] is not None) == published,
            "exposed unapproved executable",
        )
        if published:
            proof = st["proof"]
            check(number(proof["elapsedMs"], 1), "missing publication timing")
            same(
                proof,
                {
                    "name": "hello",
                    "identity": a.pins[root + "bin/hello"],
                    "directory": "build",
                    "executable": "bin/hello",
                    "status": "PROVED",
                    "inputSha256": identity(st["inputs"]),
                    "elapsedMs": proof["elapsedMs"],
                    "receipt": proof["receipt"],
                },
                "foreign publication",
            )
            same(
                a.doc(root + "bin/publication.json"),
                proof,
                "different published executable",
            )
            check(
                a.pins[root + "build/link/products/hello"] == proof["identity"],
                "exposure differs from checked product",
            )
        for stage in (
            "check",
            "build",
            "tests/unit",
            *(f"mutations/{m}" for m in MUTANTS),
        ):
            count = steps.count(stage)
            if count == 0:
                # A rejected mutation can have an error record, but no build
                # or generated content for the unauthorized step.
                check(
                    set(a.objects(root + stage + "/")) <= {"error.json"},
                    "operation before " + stage + " authorization",
                )
            elif stage.startswith("mutations/") and count == 1:
                check(
                    not a.objects(root + stage + "/link/"), "unauthorized mutant build"
                )
        target = row["failedMutation"]
        check(
            {k for k in files if k.endswith("/error.json")}
            == ({target} if target else set()),
            "wrong or missing per-operation error record",
        )
        if target:
            same(
                a.doc(root + target),
                st["diagnostics"],
                "incorrect failed mutation attribution",
            )
        check(
            ("mutations/observations.json" in files) == st["verifiedMutations"],
            "mutation completion inconsistent with observations",
        )
        tests = "unit-observations" in steps
        check(
            st["verifiedTests"] is tests
            and (tests or not a.objects(root + "tests/http/")),
            "test before acceptance of the checked subject",
        )
        check(
            st["verifiedMutations"] is (steps.count("mutations/M-DEADLINE") == 2),
            "unverified mutation result",
        )
        check(
            set(st["mutations"])
            == {
                k
                for k, accepted in zip(
                    MUTANTS,
                    (
                        "unchanged-control" in steps,
                        steps.count("mutations/M-SYNTAX") == 2,
                        steps.count("mutations/M-DEADLINE") == 2,
                    ),
                    strict=True,
                )
                if accepted
            },
            "unexpected successful mutation rows",
        )
        validate_test_rows(b, root, st)
        for key in ("report.json", "report.md"):
            check((key in files) == row["reports"], "unrelated report")
        if row["strict"]:
            check(
                st["verifiedMutations"] and not row["diagnostics"],
                "premature strict decision",
            )

    def end(self, target):
        b, a = self.b, self.a
        expected = {"retained.json", "subject.json", "retained", *self.seen_dirs}
        if b.project == "inventory":
            expected.add("diagnostic.json")
        if target == "dev":
            expected.update("cold-" + str(i) for i in range(3))
        check(
            {k.split("/")[0] for k in a.objects(b.area)} == expected,
            "different call schedule",
        )
        check(
            a.objects(b.checker)
            == {**self.retained, "format.json": digest(b'"proven.checker.v1"\n')},
            "hidden or omitted private records",
        )
        out = {k.split("/")[0] for k in a.objects(b.out)}
        check(
            out
            == set(self.artifacts)
            | self.exceptional
            | ({"openapi.json"} if target == "openapi" else set()),
            "unexpected output runs",
        )
        for run, row in self.artifacts.items():
            self.final_run(run, row)
        return self.summaries


def audit(a, src, group, run_id):
    host = Authority(a, src, group, run_id)
    observations = []
    coverage = {}
    for case in host.names:
        subjects = [case] + (["cold-0", "cold-1", "cold-2"] if case == "dev" else [])
        for slot in subjects:
            area = PREFIX + case + "/" + ("" if slot == case else slot + "/")
            i = 0
            try:
                profile = Profile(
                    host, a, area, slot, "inventory" if case == "explain" else "hello"
                )
                replay = History(profile)
                for i, step in enumerate(roster(slot, host.transport, host.late), 1):
                    replay.observe(slot, i, *step)
                records = replay.end(slot)
                observations.extend(records)
                coverage[slot] = {
                    "operatorSha256": profile.pin,
                    "snapshot": profile.snap,
                    "controls": [
                        r["fault"] + "/" + str(r["ordinal"])
                        for r in records
                        if not r["prerequisite"]
                    ],
                    "effects": replay.effects,
                    "terminalStateSha256": a.pins[area + "retained.json"],
                }
            except (
                ValueError,
                KeyError,
                TypeError,
                IndexError,
                AttributeError,
            ) as error:
                raise ValueError(
                    f"{slot} call {i}: {type(error).__name__} {str(error)[:140]}"
                ) from error
    counts = collections.Counter()
    for row in observations:
        category = "prerequisite" if row["prerequisite"] else row["fault"]
        counts[category] += 1
        counts["consumed"] += row["consumed"]
    return {
        "sourceFilesSha256": a.pins["evidence/proven.sha256"],
        "manifestSha256": a.pins["checksums.txt"],
        "guest": host.image,
        "cliSha256": host.cli,
        "checker": CHECKER,
        "replacementSha256": host.swap,
        "straceSha256": host.trace,
        "files": len(a.pins),
        "counts": dict(counts),
        "coverage": coverage,
        "calls": observations,
    }


def pinned_document(path, pin):
    path = path.absolute()
    check(
        PIN.fullmatch(pin)
        and path.resolve(strict=True) == path
        and stat.S_ISREG(path.lstat().st_mode),
        "invalid external capture or digest",
    )
    with path.open("rb") as stream:
        raw = stream.read((4 << 20) + 1)
    check(len(raw) <= 4 << 20 and digest(raw) == pin, "capture SHA-256")
    return decode(raw)


def hosted(path, pin, source, group, run_id, archive_sha):
    """Reconcile the externally authenticated acquisition with its API snapshots."""
    doc = pinned_document(path, pin)
    keys(
        doc,
        "archiveSha256 artifact conclusion format group job observationSha256 "
        "runId scope source workflowSha256 zipSha256",
        "incomplete capture",
    )
    workflow = ".github/workflows/decision-controls.yml"
    check(
        doc["format"] == "proven.decision.capture.v1"
        and doc["scope"] == "HOSTED_GROUP_BYTES_ONLY"
        and doc["group"] == group
        and doc["runId"] == run_id
        and doc["source"] == source.revision
        and re.fullmatch("gh-[1-9][0-9]*-1", run_id)
        and doc["conclusion"] in ("success", "failure")
        and doc["archiveSha256"] == archive_sha
        and doc["workflowSha256"] == source.files[workflow]
        and PIN.fullmatch(doc["zipSha256"])
        and number(doc["job"], 1)
        and number(doc["artifact"], 1),
        "wrong or incomplete capture",
    )
    api = pinned_document(path.with_name("observed.json"), doc["observationSha256"])
    keys(api, "run jobs artifacts", "incomplete hosted observation")
    parent = api["run"]
    number_id = int(run_id[3:-2])
    branch = "feat/proven-native"
    project = 1503483368
    check(
        parent["id"] == number_id
        and parent["path"] == workflow
        and parent["event"] == "push"
        and parent["actor"]["login"] == parent["triggering_actor"]["login"] == "hculap"
        and all(
            parent[k]["full_name"] == "hculap/Proven" and parent[k]["id"] == project
            for k in ("repository", "head_repository")
        ),
        "unrelated repository or workflow",
    )

    def select(items, name):
        hits = [entry for entry in items if entry["name"] == name]
        check(len(hits) == 1, "missing or duplicated acquisition record")
        return hits[0]

    for kind in ("jobs", "artifacts"):
        listing = api[kind]
        check(
            len(listing[kind]) == listing["total_count"],
            "incomplete job or artifact listing",
        )
    job = select(api["jobs"]["jobs"], f"decisions ({group})")
    check(
        job["id"] == doc["job"]
        and job["run_id"] == number_id
        and all(
            item["head_sha"] == source.revision
            and item["head_branch"] == branch
            and item["run_attempt"] == 1
            for item in (parent, job)
        )
        and job["workflow_name"] == parent["name"]
        and job["labels"] == ["ubuntu-24.04"]
        and job["status"] == "completed"
        and job["conclusion"] == doc["conclusion"],
        "wrong hosted job",
    )
    steps = job["steps"]
    probe = select(
        steps, "Observe live checker decisions, isolated faults and restoration"
    )
    retain = select(steps, "Keep every observed outcome including errors")
    check(
        probe["number"] < retain["number"]
        and all(
            step["status"] == "completed"
            and step["conclusion"]
            == (doc["conclusion"] if step is probe else "success")
            for step in steps
        ),
        "missing observation or failure outside the probe",
    )
    obj = select(api["artifacts"]["artifacts"], f"decision-{group}-1")
    check(
        obj["id"] == doc["artifact"]
        and obj["digest"] == "sha256:" + doc["zipSha256"]
        and obj["expired"] is False
        and 0 < obj["size_in_bytes"] <= 1 << 30
        and job["started_at"] <= obj["created_at"] <= job["completed_at"],
        "unrelated hosted artifact",
    )
    same(
        obj["workflow_run"],
        {
            "id": number_id,
            "head_branch": branch,
            "head_sha": source.revision,
            "head_repository_id": project,
            "repository_id": project,
        },
        "different artifact revision",
    )
    return {"captureSha256": pin, **doc}


ERRORS = (
    OSError,
    KeyError,
    ValueError,
    TypeError,
    IndexError,
    AttributeError,
    RecursionError,
    tarfile.TarError,
    subprocess.SubprocessError,
)


def product(source):
    """Covered application, trust, host and build inputs independent of the test scheduler."""
    added = {
        "toolchain/pins.env",
        "toolchain/upstream.sha256",
        "toolchain/guest.sh",
        "toolchain/image.py",
        "toolchain/validator.sh",
        "toolchain/cli/prepare.py",
        "toolchain/cli/materials.py",
        "toolchain/cli/share.py",
        "toolchain/cycle/rust.sh",
        "toolchain/cycle/prepare.sh",
        "toolchain/cycle/work.sh",
        "toolchain/cycle/fetch_checker.py",
    }
    trees = TREES + (
        "acceptance/",
        "runtime/",
        "examples/hello/",
        "examples/inventory/",
        "schemas/",
        "tools/proven/",
        ".cargo/",
    )
    selected = {
        path: [source.modes[path], sha]
        for path, sha in source.files.items()
        if path in FIXED | added
        or path.startswith(trees)
        or re.fullmatch(r"toolchain/[^/]+\.json", path)
    }
    # The source tree can use a namespace package. If the optional tests
    # initializer is present, bind its mode and bytes like other bundle inputs.
    check(
        (FIXED | added) - {"tests/__init__.py"} <= selected.keys(),
        "missing product or toolchain input",
    )
    for folder in (
        "tools/proven/src/",
        "acceptance/",
        "framework/",
        "runtime/",
        "examples/hello/",
        "examples/inventory/",
        INPUT,
    ):
        check(any(k.startswith(folder) for k in selected), "incomplete product source")
    return selected


def refusal(err):
    return {"status": "REJECTED", "reason": f"{type(err).__name__} {str(err)[:220]}"}


def evaluate(
    source, group, run_id, archive, archive_pin, capture=None, capture_pin=None
):
    """Verify all bytes again even when a group already has an audit receipt."""
    receipt = {
        "format": "proven.decision.audit.v1",
        "scope": "PREPARED_CONSUMERS_ONLY",
        "archiveSha256": archive_pin,
        "revision": source.revision,
        "runId": run_id,
        "group": group,
        "auditorSha256": digest(Path(__file__).read_bytes()),
        "hosted": None,
    }
    try:
        check(
            (capture is None) == (capture_pin is None), "provide both capture options"
        )
        receipt["productSha256"] = identity(product(source))
        if capture is not None:
            receipt["hosted"] = hosted(
                capture, capture_pin, source, group, run_id, archive_pin
            )
        index = Archive().load(archive, archive_pin)
        receipt["manifestSha256"] = index.pins["checksums.txt"]
        receipt["failureLogs"] = {
            key: pin
            for key, pin in index.objects(PREFIX).items()
            if key.endswith("/failure.log")
        }
        receipt.update(audit(index, source, group, run_id))
        check(
            receipt["hosted"] is None or receipt["hosted"]["conclusion"] == "success",
            "hosted job failed",
        )
        receipt["status"] = "MATCH"
    except ERRORS as err:
        receipt.update(refusal(err))
    return receipt


def consistency(expected, groups):
    """Compute only conflicts. All positive evidence comes from evaluate()."""
    issues = {}
    seen = collections.defaultdict(lambda: collections.defaultdict(set))
    cli = set()
    for group in PLAN:
        entry = groups.get(group)
        if entry is None:
            issues[group] = ["missing group"]
            continue
        if entry["status"] != "MATCH":
            issues[group] = ["failed, unavailable or rejected capture"]
            continue
        hosted_doc = entry["hosted"]
        if not hosted_doc or hosted_doc["conclusion"] != "success":
            issues[group] = ["no authenticated successful job"]
            continue
        if entry["productSha256"] != expected:
            issues[group] = ["different covered source files or modes"]
        cli.add(entry["cliSha256"])
        for key in ("captureSha256", "archiveSha256", "zipSha256", "artifact", "job"):
            seen[key][hosted_doc[key]].add(group)
        for row in entry["calls"]:
            for req in row["checkerRequests"]:
                seen["checker request"][req].add(group)
            for key in ("observedRun", "requestedRun", "invocation"):
                if row[key]:
                    seen["project run or invocation"][row[key]].add(group)
    if len(cli) > 1:
        issues["executable"] = ["different measured CLI executable hashes"]
    for field, records in seen.items():
        for owners in records.values():
            if len(owners) > 1:
                reason = "repeated " + field
                for name in owners:
                    errors = issues.setdefault(name, [])
                    if reason not in errors:
                        errors.append(reason)
    return issues


def combined(doc, path, pin):
    keys(doc, "format revision groups", "wrong matrix input")
    check(
        doc["format"] == "proven.decision.index.v1"
        and isinstance(doc["groups"], dict)
        and doc["groups"].keys() <= PLAN.keys(),
        "unknown index version or group",
    )
    target = Source(doc["revision"])
    required = product(target)
    expected = identity(required)
    groups = {}
    differences = {}
    sources = {target.revision: target}
    for group in PLAN:
        if group not in doc["groups"]:
            groups[group] = {"status": "MISSING", "reason": "no indexed capture"}
            continue
        try:
            row = doc["groups"][group]
            keys(
                row,
                "revision runId capture captureSha256 archiveSha256",
                "incomplete group selection",
            )
            name = row["capture"]
            check(
                path_ok(name) and name.endswith("/capture.json"),
                "unsafe capture path or unexpected acquisition name",
            )
            capture = path.parent / name
            revision = row["revision"]
            if revision not in sources:
                sources[revision] = Source(revision)
            src = sources[revision]
            actual = product(src)
            if actual != required:
                differences[group] = [
                    k
                    for k in sorted(actual.keys() | required.keys())
                    if actual.get(k) != required.get(k)
                ]
            groups[group] = evaluate(
                src,
                group,
                row["runId"],
                capture.with_name("decision.tar.zst"),
                row["archiveSha256"],
                capture,
                row["captureSha256"],
            )
        except ERRORS as err:
            groups[group] = refusal(err)
    problems = consistency(expected, groups)
    return {
        "format": "proven.decision.matrix.v1",
        "scope": "PREPARED_CONSUMERS_ONLY",
        "auditorSha256": digest(Path(__file__).read_bytes()),
        "indexSha256": pin,
        "revision": target.revision,
        "productSha256": expected,
        "productFiles": required,
        "differences": differences,
        "groups": groups,
        "conflicts": problems,
        "status": "REJECTED" if problems else "MATCH",
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--archive", type=Path)
    mode.add_argument("--index", type=Path)
    parser.add_argument("--index-sha256")
    parser.add_argument("--sha256")
    parser.add_argument("--revision")
    parser.add_argument("--run-id")
    parser.add_argument("--group", choices=PLAN)
    parser.add_argument("--capture", type=Path)
    parser.add_argument("--capture-sha256")
    parser.add_argument("--out", type=Path)
    args = parser.parse_args()
    single = (args.sha256, args.revision, args.run_id, args.group)
    if args.index is not None:
        if not args.index_sha256 or any(
            v is not None for v in (*single, args.capture, args.capture_sha256)
        ):
            parser.error(
                "--index requires --index-sha256 and no single-capture options"
            )
    elif args.index_sha256 is not None or not all(single):
        parser.error("--archive requires --sha256 --revision --run-id --group")
    try:
        if args.index is not None:
            receipt = combined(
                pinned_document(args.index, args.index_sha256),
                args.index,
                args.index_sha256,
            )
        else:
            receipt = evaluate(
                Source(args.revision),
                args.group,
                args.run_id,
                args.archive,
                args.sha256,
                args.capture,
                args.capture_sha256,
            )
    except ERRORS as err:
        receipt = {
            "format": "proven.decision.matrix.v1"
            if args.index
            else "proven.decision.audit.v1",
            "scope": "PREPARED_CONSUMERS_ONLY",
            **refusal(err),
        }
    data = encoded(receipt) + b"\n"
    if args.out:
        with args.out.open("xb") as target:
            target.write(data)
    else:
        sys.stdout.buffer.write(data)
    return 0 if receipt["status"] == "MATCH" else 1


if __name__ == "__main__":
    raise SystemExit(main())
