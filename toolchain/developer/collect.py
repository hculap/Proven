"""Reacquire one pilot view or signed developer suite as data. Never qualify it."""

import argparse
import hashlib
import json
import os
import re
import shutil
import stat
import struct
import subprocess
import sys
import tarfile
import zipfile
from datetime import datetime
from pathlib import Path

REPO = Path(__file__).absolute().parents[2]
sys.path.insert(0, str(REPO))

from toolchain.ci.admission import digest, git, inventory, object_id, require
from toolchain.trials.channel import FORBIDDEN

REPOSITORY = "hculap/Proven"
REPO_ID = 1503483368
OWNER_ID = 2321124
PILOT = ("quick", "full")
SUITES = ("checks", "dev", "background", "strict")
ITERATION = ("lat-endpoint", "lat-domain", "lat-prove", "lat-build", "lat-background")
CHECKOUT = "Run actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1"
UPLOAD = "Run actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9"
PILOT_STEPS = (
    "Record the exact engineering revision",
    "Authenticate R8 release records and download public assets",
    "Verify the original installation and derive a provisional inventory",
    "Fetch the pinned Rust compiler and locked host dependencies",
    "Compile the provisional CLI without network access",
    "Exercise the disposable SDK view on isolated loopback",
    "Retain partial runs and check for source drift",
    UPLOAD,
    UPLOAD,
)
SIGNED_STEPS = (
    "Record reviewed source and validate exercise",
    "Authenticate unchanged signed SDK and obtain public assets",
    "Install on a clean worker and exercise the isolated guest",
    "Reconcile independent action and timing evidence",
    "Preserve measured results and failed observations",
    UPLOAD,
)
MIB = 1 << 20
MAX_ZIP = 2 << 30
MAX_TOTAL = 24 << 30
MAX_FILE = 2 << 30
MAX_NAMES = 200_000
MAX_PATH = 3072
MAX_LIST = 64 * MIB
RESERVE = 512 * MIB
CHECKER_FILES = {
    "session.json",
    "invocation.json",
    "identities.json",
    "process.json",
    "stdin",
    "stdout",
    "stderr",
}
STATE = r"(?:controller|guest/cache/proven/[a-f0-9]{64})/"
JOB = r"p-[0-9a-f]{32}"
HEAD = r"head-[0-9a-f]{64}"
LEGACY_BACKGROUND = "8688db9eb57df54eb94fca1abea30c9848c70ebd"
FROZEN = {
    "docs/POC-DEVELOPER-SCOPE.md",
    "docs/developer-inputs.sha256",
    "tests/sdk/warm_latency.py",
    "tests/sdk/probes.py",
    "tests/decision/audit.py",
    ".github/workflows/developer.yml",
    ".github/workflows/release.yml",
    "toolchain/developer/assignment.py",
    "toolchain/developer/request_tests.py",
    "toolchain/developer/seal.sh",
    "toolchain/developer/closed.py",
    "toolchain/developer/hosted_signed.py",
    "toolchain/trials/release_import.py",
    "release/download.sh",
    "release/install.sh",
    "toolchain/cli/hello-control.json",
    "toolchain/compiler.lock.json",
    "toolchain/library.lock.json",
    "toolchain/cycle/acceptance.lock.json",
}
TREES = (
    "tools/proven/",
    "tests/sdk/developer/",
    "toolchain/install-checks/",
    "toolchain/cli/inputs/",
    "examples/hello/",
)


def pin(value):
    require(
        isinstance(value, str) and re.fullmatch("[0-9a-f]{64}", value),
        "invalid SHA-256",
    )
    return value


def unique(pairs):
    obj = dict(pairs)
    require(len(obj) == len(pairs), "duplicate JSON key")
    return obj


def invalid(_):
    raise ValueError("nonfinite JSON value")


def decode(raw):
    require(0 < len(raw) <= 16 * MIB, "unexpected JSON size")
    return json.loads(
        raw.decode("utf-8"), object_pairs_hook=unique, parse_constant=invalid
    )


def canonical(obj):
    return (
        json.dumps(
            obj,
            sort_keys=True,
            ensure_ascii=False,
            separators=(",", ":"),
            allow_nan=False,
        ).encode()
        + b"\n"
    )


def store(path, body):
    with path.open("xb") as stream:
        stream.write(body)
    return digest(body)


def sha(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def layout(lane):
    require(lane in (*PILOT, *SUITES, *ITERATION), "unknown acquisition role")
    if lane in ITERATION:
        suite = lane.removeprefix("lat-")
        return {
            "workflow": ".github/workflows/iteration.yml",
            "branch": "ci/proven-iteration",
            "request": "toolchain/iteration/request.json",
            "job": f"iteration ({suite})",
            "artifact": f"iteration-{suite}-1",
            "stem": "iteration",
        }
    if lane in PILOT:
        suffix = "-quick" if lane == "quick" else ""
        return {
            "workflow": ".github/workflows/developer-pilot.yml",
            "branch": "feat/proven-native",
            "request": "toolchain/developer/pilot.txt",
            "job": "pilot",
            "artifact": "developer-pilot" + suffix + "-1",
            "stem": "pilot" + suffix,
        }
    return {
        "workflow": ".github/workflows/developer.yml",
        "branch": "ci/proven-developer",
        "request": "toolchain/developer/request.json",
        "job": f"developer ({lane})",
        "artifact": f"developer-{lane}-1",
        "stem": "developer",
    }


def validate_request(args, raw):
    require(digest(raw) == pin(args.request_sha256), "different committed selection")
    if args.lane in PILOT:
        match = re.fullmatch(
            rb"(checks|dev|background|strict|all) ([1-9][0-9]{0,8})\n", raw
        )
        require(
            match and args.source is None and args.sdk_sha256 is None,
            "invalid pilot selection",
        )
        return {"suite": match[1].decode(), "number": int(match[2])}
    request = decode(raw)
    sdk = request["sdk"]
    if args.lane in ITERATION:
        from toolchain.iteration import assignment

        selected = assignment.request(object_id(args.source), canonical(sdk), pin(args.sdk_sha256))
        require(
            canonical(selected) == raw
            and selected["workflowSha256"] == pin(args.workflow_sha256)
            and selected["suites"] == [x.removeprefix("lat-") for x in ITERATION],
            "different signed iteration policy",
        )
        return {
            "suite": args.lane.removeprefix("lat-"),
            "sdkSha256": args.sdk_sha256,
            "sdkRevision": sdk["identity"]["revision"],
        }
    require(
        canonical(request) == raw
        and request.keys()
        == {"format", "source", "workflowSha256", "sdkSha256", "sdk", "suites"}
        and request["format"] == "proven.developer.request.v1"
        and request["source"] == object_id(args.source)
        and request["suites"] == list(SUITES)
        and request["workflowSha256"] == pin(args.workflow_sha256)
        and request["sdkSha256"] == pin(args.sdk_sha256) == digest(canonical(sdk))
        and sdk["format"] == "proven.operator.sdk.v1"
        and sdk["signed"] is True
        and sdk["release"]["format"] == "proven.operator.release.v1"
        and object_id(sdk["identity"]["revision"])
        == sdk["release"]["authority"]["policy"]["sourceRevision"],
        "different signed exercise, suite, controller or SDK",
    )
    return {
        "suite": args.lane,
        "sdkSha256": args.sdk_sha256,
        "sdkRevision": sdk["identity"]["revision"],
    }


def compare_signed(files, published):
    protected = {k for k in files.keys() | published.keys() if k.startswith(TREES)}
    require(
        all(any(k.startswith(tree) for k in protected) for tree in TREES)
        and all(
            k in files and files[k] == published.get(k) for k in FROZEN | protected
        ),
        "different signed exercise, installation tools or host sources",
    )


def source(args, root):
    """Resolve immutable local Git objects. Do not materialize or execute the measured checkout."""
    spec = layout(args.lane)
    control = object_id(args.control)
    files = inventory(control)
    for path in (spec["workflow"], spec["request"]):
        require(files[path][0] == "100644", "unexpected executable control input")
    workflow = git("cat-file", "blob", files[spec["workflow"]][1])
    require(digest(workflow) == pin(args.workflow_sha256), "different workflow")
    raw = git("cat-file", "blob", files[spec["request"]][1])
    selection = validate_request(args, raw)
    parents = git("show", "-s", "--format=%P", control).decode().split()
    require(
        len(parents) in (1, 2) and len(set(parents)) == len(parents),
        "ambiguous parent chain",
    )
    if args.lane in PILOT:
        require(
            files[spec["request"]] != inventory(parents[0]).get(spec["request"]),
            "unchanged pilot marker",
        )
    else:
        baseline = inventory(args.source)
        compare_signed(baseline, inventory(selection["sdkRevision"]))
        require(
            parents[-1] == args.source
            and spec["request"] not in baseline
            and files == {**baseline, spec["request"]: files[spec["request"]]},
            "developer control is not the sole request overlay on the reviewed source",
        )
    store(root / "workflow.yml", workflow)
    store(root / Path(spec["request"]).name, raw)
    return {
        "control": control,
        "source": args.source or control,
        "tree": object_id(git("rev-parse", control + "^{tree}").decode().strip()),
        "parents": parents,
        "workflowSha256": args.workflow_sha256,
        "requestSha256": args.request_sha256,
        **selection,
    }, files


def rows(page, key):
    indexed = {row["name"]: row for row in page[key]}
    require(
        type(page["total_count"]) is int
        and page["total_count"] == len(indexed) == len(page[key])
        and len({row["id"] for row in indexed.values()}) == len(indexed)
        and all(type(row["id"]) is int and row["id"] > 0 for row in indexed.values()),
        "incomplete, duplicate or unbound GitHub records",
    )
    return indexed


def instant(value):
    require(value.endswith("Z"), "wrong GitHub timestamp")
    return datetime.fromisoformat(value)


def steps(job, lane):
    content = PILOT_STEPS if lane in PILOT else SIGNED_STEPS
    expected = ("Set up job", CHECKOUT, *content, "Post " + CHECKOUT, "Complete job")
    history = job["steps"]
    require(
        tuple(s["name"] for s in history) == expected, "different ordered job steps"
    )
    previous = 0
    failed = []
    for step in history:
        result = step["conclusion"]
        require(
            type(step["number"]) is int
            and previous < step["number"]
            and step["status"] == "completed"
            and result in ("success", "failure", "skipped")
            and (result != "skipped" or failed),
            "duplicated, reordered or incomplete job step",
        )
        if result != "skipped":
            require(
                instant(job["started_at"])
                <= instant(step["started_at"])
                <= instant(step["completed_at"])
                <= instant(job["completed_at"]),
                "inconsistent step clock",
            )
        previous = step["number"]
        if result == "failure":
            failed.append(step["name"])
    uploader = -4 if lane == "quick" else -3
    require(
        history[uploader]["conclusion"] == "success"
        and all(step["conclusion"] == "success" for step in history[:2])
        and job["conclusion"] == ("failure" if failed else "success"),
        "missing delivery, checkout or genuine step outcome",
    )
    return failed


def verify_host(args, local, meta):
    spec = layout(args.lane)
    run, commit = meta["run"], meta["commit"]
    require(
        run["id"] == args.run
        and run["run_attempt"] == 1
        and run["head_sha"] == run["head_commit"]["id"] == commit["sha"] == args.control
        and commit["tree"]["sha"] == local["tree"]
        and [row["sha"] for row in commit["parents"]] == local["parents"]
        and run["event"] == "push"
        and run["path"] == spec["workflow"]
        and run["head_branch"] == spec["branch"]
        and run["status"] == "completed"
        and run["conclusion"] in ("success", "failure")
        and all(
            run[k]["full_name"] == REPOSITORY
            and run[k]["id"] == REPO_ID
            and run[k]["owner"]["id"] == OWNER_ID
            for k in ("repository", "head_repository")
        )
        and all(
            run[k]["login"] == "hculap" and run[k]["id"] == OWNER_ID
            for k in ("actor", "triggering_actor")
        ),
        "wrong GitHub source, repository, branch, actor, attempt or incomplete run",
    )
    jobs = rows(meta["jobs"], "jobs")
    lanes = PILOT if args.lane in PILOT else ITERATION if args.lane in ITERATION else SUITES
    require(
        jobs.keys() == {layout(lane)["job"] for lane in lanes}, "unexpected job roster"
    )
    for job in jobs.values():
        require(
            job["run_id"] == args.run
            and job["run_attempt"] == 1
            and job["head_sha"] == args.control
            and job["head_branch"] == spec["branch"]
            and job["labels"] == ["ubuntu-24.04"]
            and job["runner_group_name"] == "GitHub Actions"
            and job["status"] == "completed"
            and job["conclusion"] in ("success", "failure", "cancelled"),
            "foreign, reused or incomplete worker",
        )
    job = jobs[spec["job"]]
    require(
        job["id"] == args.job
        and job == meta["job"]
        and (run["conclusion"] == "success")
        == all(j["conclusion"] == "success" for j in jobs.values()),
        "mixed worker or aggregate result",
    )
    failures = steps(job, args.lane)
    artifacts = rows(meta["artifacts"], "artifacts")
    names = {layout(lane)["artifact"] for lane in lanes}
    require(
        artifacts.keys() <= names
        and spec["artifact"] in artifacts
        and (run["conclusion"] != "success" or artifacts.keys() == names),
        "unexpected artifact roster",
    )
    selected = artifacts[spec["artifact"]]
    link = selected["workflow_run"]
    require(
        link["id"] == args.run
        and link["head_sha"] == args.control
        and link["head_branch"] == spec["branch"]
        and link["head_repository_id"] == link["repository_id"] == REPO_ID
        and selected["expired"] is False
        and selected["digest"].startswith("sha256:")
        and pin(selected["digest"][7:])
        and type(selected["size_in_bytes"]) is int
        and 0 < selected["size_in_bytes"] <= MAX_ZIP,
        "invalid archive size, expiry, link or digest",
    )
    return {
        "run": args.run,
        "job": args.job,
        "attempt": 1,
        "lane": args.lane.removeprefix("lat-"),
        "runConclusion": run["conclusion"],
        "jobConclusion": job["conclusion"],
        "failures": failures,
        "artifact": {k: selected[k] for k in ("name", "id", "digest", "size_in_bytes")},
    }


def api(endpoint, path, limit=16 * MIB):
    """Only GET. Never use payload-supplied URLs, commands or local paths."""
    env = {
        k: os.environ[k]
        for k in ("HOME", "GH_TOKEN", "GITHUB_TOKEN", "GH_CONFIG_DIR")
        if k in os.environ
    }
    env.update(
        PATH="/usr/bin:/bin",
        GH_NO_UPDATE_NOTIFIER="1",
        GH_PROMPT_DISABLED="1",
        GH_TELEMETRY="0",
    )
    command = [
        "/usr/bin/gh",
        "api",
        "--hostname",
        "github.com",
        "--method",
        "GET",
        f"repos/{REPOSITORY}/{endpoint}",
    ]
    with (
        path.open("xb") as file,
        subprocess.Popen(
            command,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            env=env,
        ) as proc,
    ):
        try:
            while data := proc.stdout.read(MIB):
                require(
                    file.tell() + len(data) <= limit, "GitHub response exceeds bound"
                )
                file.write(data)
            require(proc.wait(timeout=60) == 0, "GitHub GET failed for " + endpoint)
        finally:
            if proc.poll() is None:
                proc.kill()


def snapshot(args, root):
    root.mkdir(mode=0o700)
    run = f"actions/runs/{args.run}"
    result = {}
    for key, endpoint in {
        "run": run,
        "commit": "git/commits/" + args.control,
        "job": f"actions/jobs/{args.job}",
        "jobs": run + "/attempts/1/jobs?per_page=100",
        "artifacts": run + "/artifacts?per_page=100",
    }.items():
        path = root / (key + ".json")
        api(endpoint, path)
        result[key] = decode(path.read_bytes())
    return result


def free(root, size):
    require(
        shutil.disk_usage(root).free >= size + RESERVE, "insufficient private workspace"
    )


def transfer(stream, target, size):
    free(target.parent, size)
    h = hashlib.sha256()
    with target.open("xb") as out:
        while size:
            block = stream.read(min(size, MIB))
            require(block, "truncated archive member")
            h.update(block)
            out.write(block)
            size -= len(block)
    return h.hexdigest()


def unzip(path, info, target):
    require(
        path.stat().st_size == info["size_in_bytes"] <= MAX_ZIP
        and "sha256:" + sha(path) == info["digest"],
        "changed ZIP",
    )
    # Bound central-directory work before zipfile reads its records. GitHub's
    # single-file artifacts in this protocol need neither ZIP64 nor comments.
    with path.open("rb") as stream:
        stream.seek(-22, os.SEEK_END)
        sig, disk, first, n, total, length, offset, comment = struct.unpack(
            "<4s4H2LH", stream.read(22)
        )
        require(
            sig == b"PK\x05\x06"
            and not disk
            and not first
            and not comment
            and n == total == 1
            and 0 < length < MIB
            and offset + length + 22 == stream.tell(),
            "ambiguous ZIP directory",
        )
    with zipfile.ZipFile(path) as arc:
        [item] = arc.infolist()
        require(
            item.orig_filename == target.name
            and not item.flag_bits & 1
            and not item.is_dir()
            and stat.S_IFMT(item.external_attr >> 16) in (0, stat.S_IFREG)
            and item.header_offset == 0
            and item.compress_type in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED)
            and 0 < item.file_size <= MAX_ZIP,
            "unexpected ZIP path, type or size",
        )
        with arc.open(item) as src:
            recorded = transfer(src, target, item.file_size)
            require(not src.read(1), "unexpected ZIP length")
    return recorded


def permitted(name, lane):
    if lane in PILOT:
        if name == "pilot-scope.txt" or name.startswith("build/evidence/"):
            return True
        if name.startswith("developer-pilot/evidence/"):
            return lane == "full" or not (
                name.startswith("developer-pilot/evidence/controls/")
                or name == "developer-pilot/evidence/sdk.lock.json"
            )
        if lane == "quick":
            return False
        if name.startswith("developer-pilot/original/evidence/"):
            return True
        prefix = r"developer-pilot/state/(?:checks/|dev/|background/|strict/)?"
    elif lane in ITERATION:
        if name.startswith("iteration/evidence/"):
            return True
        prefix = "iteration/state/"
    else:
        if name.startswith("developer/evidence/"):
            return True
        prefix = "developer/state/"
    match = re.match(prefix, name)
    if not match:
        return False
    relative = name[match.end() :]
    if relative.startswith("guest/my-api/") or (
        lane in ITERATION and relative.startswith("guest/previous/")
    ):
        return True
    state = re.match(STATE, relative)
    if not state:
        return False
    relative = relative[state.end() :]
    if relative.startswith("development/"):
        return True
    if re.fullmatch(rf"background/(?:{HEAD}|{JOB})\.json", relative):
        return True
    checker = re.fullmatch(r"checker/requests/([1-9][0-9]{0,19})/([^/]+)", relative)
    return (
        checker
        and int(checker[1]) < 2**64
        and checker[2] in CHECKER_FILES | {"final.json"}
    )


def literal(name):
    require(
        name.isprintable()
        and len(name.encode()) <= MAX_PATH
        and "\\" not in name
        and len(name.split("/")) <= 100
        and all(
            part not in ("", ".", "..") and len(part.encode()) <= 255
            for part in name.split("/")
        ),
        "indirect or excessive member path",
    )
    return name


def take(stream, length):
    raw = stream.read(length)
    require(len(raw) == length, "truncated tar stream")
    return raw


def padding(stream, length):
    require(not take(stream, -length % 512).strip(b"\0"), "non-zero tar padding")


def scan(stream, folder, lane):
    """Read only flat GNU regular records, including bounded long names. No tar extraction API."""
    manifest = layout(lane)["stem"] + ".sha256"
    folder.mkdir(mode=0o700)
    files = {}
    size = 0
    long_name = None
    closed = False
    while True:
        header = take(stream, 512)
        if not header.strip(b"\0"):
            require(
                not take(stream, 512).strip(b"\0") and closed and long_name is None,
                "unfinished archive",
            )
            tail = stream.read(MIB + 1)
            require(
                len(tail) <= MIB and not tail.strip(b"\0") and len(tail) % 512 == 0,
                "unexpected trailing data",
            )
            break
        require(not closed, "additional file after manifest")
        entry = tarfile.TarInfo.frombuf(header, "utf-8", "surrogateescape")
        if entry.type == tarfile.GNUTYPE_LONGNAME:
            require(
                long_name is None
                and entry.name == "././@LongLink"
                and 1 < entry.size <= MAX_PATH + 1,
                "unsupported long path extension",
            )
            data = take(stream, entry.size)
            require(data.endswith(b"\0"), "malformed long path")
            long_name = literal(data[:-1].decode())
            padding(stream, entry.size)
            continue
        require(
            entry.type in (tarfile.REGTYPE, tarfile.AREGTYPE)
            and not entry.linkname
            and not entry.issparse()
            and 0 <= entry.size <= MAX_FILE
            and size + entry.size <= MAX_TOTAL,
            "special member, link, sparse record or excessive archive",
        )
        if long_name is not None:
            require(header[:100] == long_name.encode()[:100], "inconsistent long path")
        name = literal(long_name or entry.name)
        long_name = None
        closed = name == manifest
        require(
            (closed and entry.size <= MAX_LIST)
            or (
                not closed
                and permitted(name, lane)
                and len(files) < MAX_NAMES
                and (not files or name > next(reversed(files)))
            ),
            "unexpected, duplicate or reordered archive entry",
        )
        path = folder / name
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        value = transfer(stream, path, entry.size)
        padding(stream, entry.size)
        if closed:
            with path.open("rb") as listing:
                for key, expected in files.items():
                    require(
                        listing.readline(MAX_PATH + 68)
                        == f"{expected}  {key}\n".encode(),
                        "open or different checksum list",
                    )
                require(
                    files and not listing.read(1),
                    "incomplete or excess checksum records",
                )
        else:
            files[name] = value
        size += entry.size
    return files, {
        "manifestSha256": value,
        "files": len(files),
        "bytesWithManifest": size,
    }


def unpack(path, folder, lane):
    with subprocess.Popen(
        ["/usr/bin/zstd", "-dqc", "-M256MB", "--", path],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        env={},
    ) as proc:
        try:
            data = scan(proc.stdout, folder, lane)
            require(proc.wait(timeout=60) == 0, "invalid compressed archive")
            return data
        finally:
            if proc.poll() is None:
                proc.kill()


def source_bytes(files):
    """Reconstruct git ls-files | sha256sum from immutable blobs, ignoring the worktree."""
    cache = {}
    entries = {}
    for path, (_, oid) in files.items():
        if oid not in cache:
            cache[oid] = digest(git("cat-file", "blob", oid))
        entries[path] = cache[oid]
    return entries, digest(
        b"".join(f"{h}  {path}\n".encode() for path, h in entries.items())
    )


def read(path):
    require(path.stat().st_size <= 16 * MIB, "unexpected identity record size")
    return decode(path.read_bytes())


def public_record(path):
    value = read(path)
    require(
        not FORBIDDEN.search(canonical(value).decode()), "non-public operator record"
    )
    return value


def checker_types(root, ids, names):
    """Constrain the optional private-ledger export. Do not decide any proof here."""
    for name in names:
        path = root / name
        if name in ("stdin", "stdout", "stderr"):
            require(
                path.stat().st_size
                <= {"stdin": 16 * MIB, "stdout": 65, "stderr": 4097}[name],
                "unbounded checker capture",
            )
            raw = path.read_bytes()
            if name == "stderr":
                require(not FORBIDDEN.search(raw.decode()), "non-public checker error")
            else:
                require(
                    not raw.translate(None, b"0123456789 \n"),
                    "unrecognized checker transport",
                )
            continue
        value = public_record(path)
        if name == "identities.json":
            require(
                isinstance(value, list)
                and all(
                    row.keys() == {"token", "kind", "value"}
                    and row["token"] == number
                    and isinstance(row["kind"], str)
                    and isinstance(row["value"], str)
                    for number, row in enumerate(value, 1)
                ),
                "unexpected identity table",
            )
        elif name == "session.json":
            require(
                value.keys()
                == {
                    "version",
                    "stage",
                    "challenge",
                    "operatorUnixMicros",
                    "timeoutMicros",
                    "checker",
                }
                and value["challenge"] == ids
                and value["version"] == 1
                and value["checker"].keys()
                == {"binding", "compiler", "verdictAction", "publishAction", "elf"}
                and all(pin(v) for v in value["checker"].values()),
                "unexpected checker session",
            )
        elif name == "process.json":
            require(
                value.keys() == {"elapsedMicros", "exit", "signal", "failure", "sent"},
                "unexpected process record",
            )
        else:
            require(
                name == "invocation.json"
                and value.keys() == {"authority", "proposal", "trusted", "observed"},
                "unexpected checker input",
            )


def terminal_records(checked, files, legacy=False):
    """Only final synthetic checker traces and closed jobs are evidence.

    The nonce in a completed trace is a retired integer. The separate
    worker launch challenge travels over a pipe and must never be archived.
    """
    groups = {}
    jobs = 0
    seen = set()
    pattern = re.compile(
        r"(?:developer(?:-pilot)?|iteration)/state/(?:checks/|dev/|background/|strict/)?"
        + STATE
        + r"(background|checker/requests)/(.+)"
    )
    for path in files:
        match = pattern.fullmatch(path)
        if not match:
            continue
        if match[1] == "checker/requests":
            folder, key = path.rsplit("/", 1)
            groups.setdefault(folder, {})[key] = files[path]
            continue
        job = public_record(checked / path)
        if match[2].startswith("head-"):
            require(
                legacy and isinstance(job, str) and re.fullmatch(JOB, job),
                "invalid background pointer",
            )
            continue
        require(
            job["jobId"] + ".json" == match[2]
            and job["phase"] == "DONE"
            and job["result"]
            in ("PROVED", "FAILED", "CANCELLED", "STALE", "SUPERSEDED")
            and job["challenge"] is None
            and pin(job["authority"])
            and pin(job["owner"])
            and job.keys()
            == {
                "jobId",
                "owner",
                "authority",
                "snapshot",
                "revision",
                "inputsSha256",
                "submissionSha256",
                "latestAtSubmission",
                "submittedAtMs",
                "startedAtMs",
                "finishedAtMs",
                "workerPid",
                "workerStart",
                "workerInvocationId",
                "challenge",
                "phase",
                "result",
                "supersededBy",
                "incremental",
                "verdict",
                "diagnostics",
            },
            "unclosed or foreign background record",
        )
        jobs += 1
    for folder, pins in groups.items():
        require("final.json" in pins, "incomplete checker record")
        final = public_record(checked / folder / "final.json")
        ids = final["challenge"]
        pins.pop("final.json")
        require(
            final.keys() == {"files", "status", "challenge", "failure"}
            and ids.keys() == {"request", "nonce"}
            and all(type(v) is int and 0 < v < 2**64 for v in ids.values())
            and str(ids["request"]) == folder.rsplit("/", 1)[1]
            and len(set(ids.values()) - seen) == 2
            and final["files"] == pins
            and pins.keys() <= CHECKER_FILES
            and (
                (
                    final["status"] == "consumed"
                    and final["failure"] is None
                    and pins.keys() == CHECKER_FILES
                )
                or (final["status"] == "refused" and isinstance(final["failure"], dict))
            ),
            "open or different checker disposition",
        )
        checker_types(checked / folder, ids, pins)
        seen.update(ids.values())
    return {"closedCheckerRecords": len(groups), "closedBackgroundJobs": jobs}


def bind(args, local, host, tracked, checked, files):
    """Join capture to the job and reviewed files. No product behavior is inferred."""
    pilot = args.lane in PILOT
    stem = layout(args.lane)["stem"]
    inputs = "build/evidence/proven.sha256" if pilot else stem + "/evidence/inputs.sha256"
    expected, inputs_pin = source_bytes(tracked)
    require(files.get(inputs) == inputs_pin, "different checkout or partial input list")
    if pilot:
        root = "developer-pilot/evidence/"
        scope = (checked / "pilot-scope.txt").read_bytes()
        require(
            scope.startswith(b"engineering-only\nsigned=false\nreleaseCredit=false\n"),
            "missing scope",
        )
        runner = (checked / "build/evidence/runner.txt").read_text().splitlines()
        require(
            len(runner) == 5 and runner[:3] == [args.control, str(args.run), "1"],
            "wrong pilot owner",
        )
        prefix = "build/evidence/harness/"
        suite = {
            "tests/sdk/developer/" + name
            for name in (
                "guest.sh",
                "run.py",
                "capture.py",
                "cases.py",
                "jobs.py",
                "subjects.py",
            )
        }
        harness = {
            k[len(prefix) :]: v for k, v in files.items() if k.startswith(prefix)
        }
        intended = {
            k: v
            for k, v in expected.items()
            if k in suite
            or k in {layout(args.lane)["workflow"], "tests/sdk/probes.py"}
            or k.startswith("toolchain/developer/pilot")
        }
        require(
            harness == intended, "missing or altered pilot harness, marker or workflow"
        )
        if root + "pilot.json" in files:
            doc = read(checked / root / "pilot.json")
            require(
                doc["signed"] is doc["releaseCredit"] is False
                and doc["scope"] == "engineering-only"
                and doc["source"] == args.control
                and doc["sourceTree"] == local["tree"]
                and doc["sourcesSha256"] == inputs_pin
                and doc["suite"] == local["suite"]
                and doc["number"] == local["number"]
                and doc["sdkSha256"]
                == expected["docs/evidence/sdk-r8/descriptor.json"]
                == digest(canonical(doc["sdk"]))
                and doc["cargoLockSha256"] == expected["tools/proven/Cargo.lock"]
                and doc["cargoTomlSha256"] == expected["tools/proven/Cargo.toml"],
                "mixed pilot inputs",
            )
        else:
            require(host["jobConclusion"] == "failure", "missing pilot assignment")
    else:
        root = stem + "/evidence/"
        require(
            files.get(root + "request.json") == args.request_sha256
            or (
                host["jobConclusion"] == "failure"
                and root + "request.json" not in files
            ),
            "different signed assignment",
        )
    worker = root + "worker.json"
    if worker in files:
        identity = read(checked / worker)
        require(
            identity["runId"] == f"gh-{args.run}-1"
            and identity["controller"] == args.control
            and identity["job"] == ("pilot" if pilot else stem)
            and (
                identity["image"] == runner[3:]
                if pilot
                else identity["suite"] == args.lane.removeprefix("lat-")
            ),
            "foreign worker, pilot image or suite",
        )
    else:
        require(host["jobConclusion"] == "failure", "missing worker")
    return {"sourcesSha256": inputs_pin, "workerSha256": files.get(worker)}


def acquire(args, root, *, iteration=None):
    require((args.lane in ITERATION) == (iteration is not None), "wrong acquisition observer")
    local, tracked = source(args, root)
    meta = snapshot(args, root / "metadata")
    host = verify_host(args, local, meta)
    info = host["artifact"]
    print(
        "Selected",
        info["name"],
        info["id"],
        info["digest"],
        host["jobConclusion"],
        host["failures"],
        flush=True,
    )
    archive = root / (info["name"] + ".zip")
    free(root, info["size_in_bytes"])
    api(f"actions/artifacts/{info['id']}/zip", archive, info["size_in_bytes"])
    raw = root / "raw"
    raw.mkdir()
    inner = raw / (layout(args.lane)["stem"] + ".tar.zst")
    inner_pin = unzip(archive, info, inner)
    checked = root / "partial"
    files, summary = unpack(inner, checked, args.lane)
    binding = bind(args, local, host, tracked, checked, files)
    retirement = terminal_records(checked, files, args.control == LEGACY_BACKGROUND)
    after = snapshot(args, root / "after")
    require(
        verify_host(args, local, after) == host
        and meta["job"] == after["job"]
        and meta["jobs"] == after["jobs"]
        and meta["run"]["check_suite_id"] == after["run"]["check_suite_id"],
        "job history or selected identity changed during transfer",
    )
    records = {
        str(f.relative_to(root)): sha(f)
        for d in ("metadata", "after")
        for f in (root / d).glob("*.json")
    }
    receipt = {
        "format": "proven.developer.transport.v1",
        "scope": "engineering-only" if args.lane in PILOT else "signed-suite-transport",
        "releaseCredit": False,
        "observerSha256": sha(Path(__file__)),
        **local,
        **host,
        **binding,
        **retirement,
        **summary,
        "archiveSha256": inner_pin,
        "metadataSha256": records,
    }
    if iteration is not None:
        receipt = iteration(args, receipt, checked, files, tracked)
    checked.rename(root / "checked")
    result = store(root / "authenticated.json", canonical(receipt))
    print(
        "Authenticated",
        root,
        "receipt",
        result,
        "manifest",
        summary["manifestSha256"],
        flush=True,
    )
    return 0 if host["jobConclusion"] == "success" else 5


def main(*, iteration=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--run", type=int, required=True)
    parser.add_argument("--job", type=int, required=True)
    options = (*PILOT, *SUITES) if iteration is None else tuple(x.removeprefix("lat-") for x in ITERATION)
    parser.add_argument("--lane", choices=options, required=True)
    parser.add_argument("--control", required=True)
    parser.add_argument("--workflow-sha256", required=True)
    parser.add_argument("--request-sha256", required=True)
    parser.add_argument("--source")
    parser.add_argument("--sdk-sha256")
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    if iteration is not None:
        args.lane = "lat-" + args.lane
    require(args.run > 0 and args.job > 0, "invalid job or run")
    root = args.out
    require(
        root.is_absolute() and root.resolve() == root and not root.is_symlink(),
        "expected direct fresh output",
    )
    root.mkdir(mode=0o700, parents=True)
    try:
        return acquire(args, root, iteration=iteration)
    except (
        OSError,
        ValueError,
        TypeError,
        KeyError,
        IndexError,
        AttributeError,
        RuntimeError,
        tarfile.TarError,
        zipfile.BadZipFile,
        subprocess.SubprocessError,
        struct.error,
        EOFError,
    ) as error:
        record = {
            "run": args.run,
            "job": args.job,
            "lane": args.lane,
            "releaseCredit": False,
            "error": type(error).__name__,
            "detail": str(error)[:1000],
        }
        stamp = store(root / "failure.json", canonical(record))
        print(
            "Acquisition rejected",
            type(error).__name__,
            root,
            "failure",
            stamp,
            file=sys.stderr,
        )
        return 6


if __name__ == "__main__":
    os.umask(0o077)
    sys.exit(main())
