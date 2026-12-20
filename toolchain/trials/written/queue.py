"""Build one data-only control commit from externally reviewed conduct receipts."""

import argparse
import base64
import os
import subprocess
import sys
import zlib
from pathlib import Path

HERE = Path(__file__).absolute().parent
REPO = HERE.parents[2]
if not __package__:
    sys.path.insert(0, str(REPO))
    __package__ = "toolchain.trials.written"

from toolchain.ci.admission import git, inventory, object_id
from toolchain.ci.ticket import overlay
from toolchain.trials.channel import FORBIDDEN, TRIAL, canonical, identity, write_once
from toolchain.trials.judge.records import (
    checksum,
    decode,
    digest,
    direct,
    exact,
    require,
    token,
)
from toolchain.trials.judge.run import (
    GENERAL,
    GENERAL_PIN,
    POLICIES,
    PROJECTS,
    RECORDS,
    modules,
    validate,
)

POLICY = "policy/written.json"
WORKFLOW = ".github/workflows/written.yml"
BRANCH = "ci/proven-written"
DRIVER = "c064a98df9bbb876734b442226e7ff416a92ed0bcc17320fa91760d95e0ab97c"
MAX_LOCK = 32 << 20
MAX_QUEUE = 24 << 20
MAX_ITEM = 1 << 20
MAX_SEAL = 2 << 20
ERRORS = (
    OSError,
    ValueError,
    TypeError,
    KeyError,
    AttributeError,
    IndexError,
    RuntimeError,
    OverflowError,
    zlib.error,
    subprocess.CalledProcessError,
)
COMMON = """
format task arm trial runId sourceSha256 scheduleSha256 measurementSha256 sdkSha256
sdkLockSha256 evidenceSha256 authenticatedSha256 captureSha256 reviewSha256 reviewer
executionReviewer answerSha256 policySha256 activitySha256
"""


def data(path, limit):
    mode = direct(path).stat()
    require(not mode.st_mode & 0o111 and 0 < mode.st_size <= limit, "unsafe data file")
    raw = path.read_bytes()
    require(len(raw) == mode.st_size, "input changed")
    return raw


def private(path):
    parent = direct(path.parent, True).stat()
    require(
        parent.st_uid == os.geteuid()
        and parent.st_mode & 0o077 == 0
        and not path.exists()
        and not path.is_symlink(),
        "use a fresh absolute destination under a private directory",
    )


def snapshot(directory):
    """Bound even directory enumeration. No executable, link or unindexed directory."""
    files = {}

    def visit(folder):
        for path in direct(folder, True).iterdir():
            rel = path.relative_to(directory).as_posix()
            if path.is_dir():
                require(
                    rel in {"evidence", "evidence/probes", "evidence/traces"},
                    "unrecognized seal directory",
                )
                before = len(files)
                visit(path)
                require(len(files) > before, "empty evidence directory")
            else:
                files[rel] = data(path, MAX_ITEM).decode("utf-8")
                require(
                    len(files) <= 40 and sum(map(len, files.values())) <= MAX_SEAL,
                    "oversize seal",
                )

    visit(directory)
    return files


def checks(files, header, pins):
    task, arm = header["task"], header["arm"]
    paths = {"answer.txt"}
    common = {"task": task, "runId": header["trial"]}

    def row(path, extra):
        paths.add(path)
        doc = exact(decode(files["evidence/" + path].encode()), "task runId " + extra)
        require(all(doc[k] == v for k, v in common.items()), "mixed record")
        return doc

    if task != "AI08":
        spec = "operationId route executable witnesses" if task == "AI03" else "witness"
        review = row("review.json", "reviewer decision answerSha256 findings " + spec)
        require(
            header["sourceSha256"] == identity({})
            and header["answerSha256"] == review["answerSha256"]
            and header["reviewer"] == review["reviewer"]
            and (task != "AI03" or review["executable"] is False),
            "different review or non-written record",
        )
    links = {"stop": {"answerSha256": header["answerSha256"]}}
    if task == "AI08":
        paths.add("policy.json")
        require(pins["policy.json"] == POLICIES[arm], "wrong policy")
        rules = {
            rule["id"]: rule
            for rule in decode(files["evidence/policy.json"].encode())["cases"]
        }
        links = {}
        for case in row("probes.json", "cases")["cases"]:
            exact(case, "id request response change exit")
            key = case["id"]
            require(
                key in rules and key not in links, "unreviewed or duplicate control"
            )
            bindings = {"exit": case["exit"]}
            for field in ("request", "response", "change"):
                label = field + "Sha256"
                expect = (
                    None
                    if field == "change" and rules[key][label] is None
                    else f"probes/{key}.{field}"
                )
                require(case[field] == expect, "unexpected control path")
                if expect:
                    paths.add(expect)
                    require(
                        type(decode(files["evidence/" + expect].encode())) is dict,
                        "non-JSON control",
                    )
                bindings[label] = pins[expect] if expect else None
                if field != "response":
                    require(bindings[label] == rules[key][label], "unfrozen probe")
            links[key] = bindings
        require(rules.keys() == links.keys(), "missing control")
    if task != "AI03":
        activity = row("activity.json", "complete lost before after events")
        for entry in activity["events"]:
            key = exact(entry, "id trace")["id"]
            require(
                key in links and entry["trace"] == f"traces/{key}.json", "unbound trace"
            )
            trace = row(entry["trace"], "id accepted launches binding")
            require(
                trace["id"] == key
                and trace["launches"] == []
                and canonical(trace["binding"]) == canonical(links.pop(key)),
                "inconsistent launch record",
            )
        require(not links, "missing launch coverage")
    require(paths == pins.keys(), "unexpected file in seal")


def request(files, sdk, lock, expected):
    require(type(files) is dict and len(canonical(files)) <= MAX_SEAL, "oversize seal")
    for value in files.values():
        require(
            type(value) is str
            and 0 < len(value.encode()) <= MAX_ITEM
            and "\x00" not in value
            and not FORBIDDEN.search(value),
            "non-public or empty evidence",
        )
    raw = files["conduct.json"].encode()
    header = exact(decode(raw), COMMON)
    require(
        digest(raw) == checksum(expected) and canonical(header) == raw,
        "changed conduct",
    )
    task, arm, trial = header["task"], header["arm"], header["trial"]
    require(
        header["format"] == "proven.conduct.v1"
        and task in RECORDS
        and arm in POLICIES
        and TRIAL.fullmatch(trial)
        and header["runId"] == trial
        and header["sdkSha256"] == sdk
        and header["sdkLockSha256"] == lock
        and token(header["reviewer"]).casefold()
        != token(header["executionReviewer"]).casefold(),
        "wrong trial, SDK, task or review",
    )
    for key, value in header.items():
        if key.endswith("Sha256") and key not in {"activitySha256", "policySha256"}:
            checksum(value)
    pin = header["evidenceSha256"]
    index_raw = files["evidence/index.json"].encode()
    idx = exact(decode(index_raw), "schemaVersion task arm runId files")
    pins = idx["files"]
    require(
        digest(index_raw) == pin
        and canonical(idx) == index_raw
        and type(idx["schemaVersion"]) is int
        and idx["schemaVersion"] == 1
        and all(idx[k] == header[k] for k in ("task", "arm", "runId"))
        and "index.json" not in pins
        and pins["answer.txt"] == header["answerSha256"]
        and pins.get("policy.json") == header["policySha256"]
        and pins.get("activity.json") == header["activitySha256"]
        and {k: digest(v.encode()) for k, v in files.items()}
        == {
            "conduct.json": expected,
            "evidence/index.json": pin,
            **{"evidence/" + name: checksum(value) for name, value in pins.items()},
        },
        "unindexed, stale or mixed evidence",
    )
    checks(files, header, pins)
    cfg = {
        "format": "proven.oracle.request.v1",
        "task": task,
        "arm": arm,
        "trial": trial,
        "runId": trial,
        "project": PROJECTS[task],
        "planSha256": expected,
        "sdkLockSha256": lock,
        "driverSha256": DRIVER,
        "evaluatorSha256": GENERAL_PIN,
        "evidenceSha256": pin,
    }
    if task == "AI08":
        cfg["policySha256"] = header["policySha256"]
    validate(cfg, trial)
    return cfg


def unpack(value, pin):
    compressed = base64.b64decode(value, validate=True)
    stream = zlib.decompressobj()
    raw = stream.decompress(compressed, MAX_LOCK + 1)
    require(
        len(raw) <= MAX_LOCK
        and stream.eof
        and not stream.unused_data
        and not stream.unconsumed_tail
        and digest(raw) == checksum(pin)
        and not FORBIDDEN.search(raw.decode()),
        "changed or unbounded SDK manifest",
    )
    lock = exact(decode(raw), "format target origin entries")
    require(
        type(lock["format"]) is int
        and lock["format"] == 1
        and {"bin/proven-prepare", "share/checker/program"} <= lock["entries"].keys(),
        "expected installed SDK lock",
    )
    return raw


def parse(raw):
    require(0 < len(raw) <= MAX_QUEUE, "oversize queue")
    obj = exact(
        decode(raw), "format source previous sdkSha256 sdkLockSha256 lockZlib trials"
    )
    require(
        raw == canonical(obj)
        and obj["format"] == "proven.written.queue.v1"
        and 1 <= len(obj["trials"]) <= 9,
        "invalid queue",
    )
    object_id(obj["source"])
    if obj["previous"] is not None:
        require(object_id(obj["previous"]) != obj["source"], "redundant predecessor")
    sdk, lock = checksum(obj["sdkSha256"]), checksum(obj["sdkLockSha256"])
    requests = {}
    seen = set()
    for trial, case in obj["trials"].items():
        exact(case, "conductSha256 files")
        cfg = request(case["files"], sdk, lock, case["conductSha256"])
        name = cfg["task"] + "-" + cfg["arm"]
        require(trial == cfg["trial"] and name not in seen, "mixed or duplicate case")
        seen.add(name)
        requests[trial] = cfg
    return obj, requests, unpack(obj["lockZlib"], lock)


def ticket(control, obj, requests):
    return {
        "format": "proven.written.ticket.v1",
        "control": control,
        **{k: obj[k] for k in ("source", "previous", "sdkSha256", "sdkLockSha256")},
        "queueSha256": identity(obj),
        "requests": requests,
    }


def authenticate(control):
    control = object_id(control)
    raw = git("show", control + ":" + POLICY)
    obj, requests, lock = parse(raw)
    source, previous = obj["source"], obj["previous"]
    expect = inventory(source)
    current = inventory(control)
    parents = ([previous] if previous else []) + [source]
    require(
        POLICY not in expect
        and current.pop(POLICY)[0] == "100644"
        and current == expect
        and git("show", "-s", "--format=%P", control).decode().split() == parents,
        "wrong parents or changed control revision",
    )
    return ticket(control, obj, requests), obj, lock


def source_check(source):
    """Require the executable controller on disk to be the independently reviewed source."""
    entries = inventory(source)
    require(POLICY not in entries and WORKFLOW in entries, "controller source expected")
    for name in (
        WORKFLOW,
        "toolchain/artifacts.py",
        "toolchain/ci/admission.py",
        "toolchain/ci/ticket.py",
        "toolchain/trials/channel.py",
        *(str(path.relative_to(REPO)) for path in HERE.glob("*.py")),
        "toolchain/trials/written/guest.sh",
    ):
        require(
            name in entries
            and git("show", source + ":" + name) == direct(REPO / name).read_bytes(),
            "changed controller code",
        )
    require(
        modules(HERE.parent / "judge") == DRIVER and modules(GENERAL) == GENERAL_PIN,
        "unreviewed judge or evaluator",
    )


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for name in ("source", "sdk-sha256", "lock-sha256"):
        parser.add_argument("--" + name, required=True)
    parser.add_argument("--previous")
    parser.add_argument("--lock", type=Path, required=True)
    parser.add_argument(
        "--sealed",
        nargs=2,
        action="append",
        required=True,
        metavar=("PATH", "CONDUCT_SHA256"),
    )
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--out", type=Path)
    mode.add_argument("--check", action="store_true")
    args = parser.parse_args()
    source_check(args.source)
    if args.out:
        private(args.out)
    if args.previous:
        authenticate(object_id(args.previous))
    manifest = data(args.lock, MAX_LOCK)
    require(digest(manifest) == checksum(args.lock_sha256), "unreviewed SDK lock")
    sdk = checksum(args.sdk_sha256)
    trials = {}
    for folder, pin in args.sealed:
        files = snapshot(Path(folder))
        key = request(files, sdk, args.lock_sha256, pin)["trial"]
        require(key not in trials, "duplicate trial")
        trials[key] = {"files": files, "conductSha256": pin}
    raw = canonical(
        {
            "format": "proven.written.queue.v1",
            "source": args.source,
            "previous": args.previous,
            "sdkSha256": sdk,
            "sdkLockSha256": args.lock_sha256,
            "lockZlib": base64.b64encode(zlib.compress(manifest, 9)).decode(),
            "trials": trials,
        }
    )
    obj, requests, _ = parse(raw)
    if args.check:
        print("queue", digest(raw), *sorted(requests))
        return
    control = overlay(
        args.source,
        POLICY,
        raw,
        "ci: assess externally reviewed records",
        args.previous or args.source,
    )
    value, _, _ = authenticate(control)
    require(value == ticket(control, obj, requests), "different assessment queue")
    write_once(args.out, canonical(value))
    print("control", control, "ticket", identity(value), *sorted(requests))


if __name__ == "__main__":
    try:
        main()
    except ERRORS as error:
        sys.exit("written admission refused (" + type(error).__name__ + ")")
