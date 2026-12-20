"""Controller-only T13 freeze, execution admission and independent replay.

The subject and approval are commitments in the operator ticket. They are
unavailable in the command-facing workspace. None of the candidate's paths
or text become executable by the controller.
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

from toolchain.trials.channel import PIN, decode, digest, require, write_once

ROOT = Path(__file__).absolute().parents[2]
ADAPTER = "toolchain/trials/t13/adapter.py"
BASE = "examples/inventory"
SHARED = {
    "tests/contract/reference/base.openapi.json",
    "tests/contract/reference/extension.openapi.json",
}
READS = frozenset({"describe", "contracts", "goals", "read-report", "explain"})
OPERATIONS = READS | {"openapi", "check", "prove", "test", "mutate", "report"}


def pinned(path, pin):
    require(
        PIN.fullmatch(pin)
        and path.resolve(strict=True) == path
        and path.is_file()
        and digest(path.read_bytes()) == pin,
        "T13 digest or path",
    )


def fixed(config):
    require(
        config["task"] == "T13"
        and config["arm"] == "T13"
        and config["profile"] in {"t13", "t13-freeze", "t13-replay"}
        and config["project"] == "inventory"
        and config["start"] == "supplied"
        and config["budget"]["iterations"] == 30
        and config["budget"]["activeSeconds"] == 7200,
        "different approved study",
    )
    relative = Path(config["approvalPath"])
    path = ROOT / relative
    require(
        not relative.is_absolute()
        and relative.as_posix() == config["approvalPath"]
        and ".." not in relative.parts
        and len(relative.parts) > 2
        and path.is_relative_to(ROOT / "docs/trials")
        and path.resolve(strict=True) == path
        and path.is_dir(),
        "foreign approval",
    )
    pinned(path / "prerequisites/subject.json", config["subjectSha256"])
    if config["profile"] != "t13-freeze":
        pinned(path / "policy/policy.json", config["policySha256"])
        pinned(path / "review/review.json", config["reviewSha256"])
    return path


def provision(config, base, state):
    """Only invoked by the hosted operator from a clean, reviewed input tree."""
    target = fixed(config)
    root = base / "readonly"
    op = state / "operator"
    sys.path.insert(0, str(Path(__file__).absolute().with_name("t13")))
    try:
        import authority
        import storage
    finally:
        sys.path.pop(0)

    # The controller already installed its guest modules. Neither those nor
    # any pre-existing tree may be overwritten or extended by the projection.
    trees = [BASE, *authority.CHECKERS, "toolchain/trials/t13"]
    storage.disjoint(root, op, target, *(ROOT / storage.name(k) for k in trees))
    storage.directory(op)
    original = storage.tree(root)
    require(
        all(
            Path(k).parent == Path("toolchain/trials")
            and k.endswith(".py")
            and storage.file(ROOT / k) == data
            for k, data in original.items()
        ),
        "unexpected files in T13 staging area",
    )
    refs = {
        storage.name(k): storage.file(ROOT / k) for k in sorted(authority.REFERENCES)
    }
    require(
        all(digest(refs[k]) == pin for k, pin in authority.PINS.items()),
        "T13 reference drift",
    )
    groups = {k: storage.tree(ROOT / k) for k in trees}
    files = {f"{k}/{p}": data for k, tree in groups.items() for p, data in tree.items()}
    # Each OpenAPI document has two roles. Read it through both paths and
    # stage one authenticated copy. All other overlaps are errors.
    require(
        refs.keys() & files.keys() == SHARED
        and all(refs[k] == files[k] for k in SHARED)
        and not original.keys() & (refs.keys() | files.keys()),
        "T13 reference overlap",
    )
    files.update(refs)
    require(
        not any("__pycache__" in Path(k).parts or k.endswith(".pyc") for k in files),
        "unclean T13 input",
    )
    inputs = [("prerequisites", "subject.json", "subjectSha256")]
    if config["profile"] != "t13-freeze":
        inputs.extend(
            [
                ("policy", "policy.json", "policySha256"),
                ("review", "review.json", "reviewSha256"),
            ]
        )
    if config["profile"] == "t13-replay":
        inputs.append(("original", "receipt.json", "originalSha256"))
    private = {"base": groups[BASE]}
    for folder, key, pin in inputs:
        private[folder] = storage.tree(target / folder)
        require(digest(private[folder][key]) == config[pin], "T13 private input drift")
    for k in private:
        path = op / k
        require(
            not path.is_symlink() and not path.exists(), "occupied private destination"
        )

    for k, data in sorted(files.items()):
        storage.put(root, k, data)
    require(storage.tree(root) == original | files, "T13 staged bytes differ")
    for k, tree in private.items():
        storage.write_tree(op / k, tree)


def arguments(repo, sdk, op):
    return [
        "--repo",
        repo,
        "--sdk",
        sdk,
        "--base",
        op / "base",
        "--evidence",
        op / "prerequisites",
    ]


def freeze(config, base, sdk, state):
    """Static unreviewed digest only. No trial client, grant, compiler or source execution."""
    require(config["profile"] == "t13-freeze", "different stage")
    repo = base / "readonly"
    op = state / "operator"
    cmd = [
        sys.executable,
        "-IBS",
        repo / ADAPTER,
        "freeze",
        *arguments(repo, sdk, op),
        "--out",
        op / "policy",
    ]
    completed = subprocess.run(
        cmd,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        env={},
        timeout=120,
        check=False,
    )
    for name in ["stdout", "stderr"]:
        write_once(base / "evidence" / ("freeze." + name), getattr(completed, name))
    doc = decode(completed.stdout)
    require(
        completed.returncode == 0
        and doc["exit"] == 0
        and doc["decision"] == "UNREVIEWED"
        and doc["grant"] is None,
        "cannot freeze prerequisites",
    )
    pinned(op / "policy/policy.json", doc["policySha256"])
    print("Unreviewed T13 policy", doc["policySha256"], flush=True)


def permit(packet, operation, base):
    require(
        "argv" in packet["request"] and operation in (READS if base else OPERATIONS),
        "unchanged base has read access only" if base else "not a T13 command",
    )


def admit(ex, config, packet, files, operation):
    """Run only inside the network-isolated worker with an immutable SDK and adapter."""
    op = ex.OP
    guest, source = ex.rehome(config["project"], files)
    out = op / "issued" / source
    pinned(op / "prerequisites/subject.json", config["subjectSha256"])
    pinned(op / "policy/policy.json", config["policySha256"])
    pinned(op / "review/review.json", config["reviewSha256"])
    started = ex.read(op / "active.json")
    require(
        started["trial"] == config["trial"] and type(started["start"]) is int,
        "missing trial start",
    )
    mode = "replay" if config["profile"] == "t13-replay" else "issue"
    origin = ["--guest", guest]
    if mode == "replay":
        origin = [
            "--original",
            op / "original",
            "--original-sha256",
            config["originalSha256"],
        ]
    result = ex.launch(
        "issue",
        [
            sys.executable,
            "-IBS",
            ex.REPO / ADAPTER,
            mode,
            *arguments(ex.REPO, ex.SDK, op),
            "--policy",
            op / "policy",
            "--review",
            op / "review",
            "--review-sha256",
            config["reviewSha256"],
            "--trial-id",
            config["trial"],
            "--start-ns",
            str(started["start"]),
            *origin,
            "--out",
            out,
        ],
        ex.DATA,
        ex.ENV,
        420,
    )
    reply = decode(result["stdout"].encode())
    require(reply["exit"] == result["code"], "operator status mismatch")
    if result["code"] != 0:
        require(reply["grant"] is None, "denial carried a grant")
        return (
            {"layer": "static-review", "answer": result, "source": source},
            None,
            None,
            None,
        )
    pinned(out / "receipt.json", reply["receiptSha256"])
    record = ex.read(out / "receipt.json")
    grant = reply["grant"]
    app = out / "project"
    auth = out / "grant/authority.json"
    pinned(auth, grant["authoritySha256"])
    require(
        reply["decision"] == "ISSUED"
        and grant["application"] == str(app)
        and grant["authority"] == str(auth)
        and record["trialId"] == config["trial"]
        and record["mode"] == mode
        and record["startNs"] == started["start"]
        and record["policySha256"] == config["policySha256"]
        and record["reviewSha256"] == config["reviewSha256"]
        and record["authoritySha256"] == grant["authoritySha256"]
        and type(reply["readOnlyBase"]) is bool
        and reply["readOnlyBase"] is record["readOnlyBase"],
        "unauthorized T13 projection",
    )
    permit(packet, operation, reply["readOnlyBase"])
    env = dict(
        ex.ENV,
        PROVEN_AUTHORITY=str(auth),
        PROVEN_AUTHORITY_SHA256=grant["authoritySha256"],
    )
    trusted = ex.snapshot(app, operator_outputs=True)
    require(
        ex.fingerprint(trusted) == ex.read(auth)["reviewed"], "mismatched projection"
    )
    return None, env, (app, source), trusted
