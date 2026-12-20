"""Derive the offline trust profile from a separately authorized tag, before acquiring any SDK."""

import os
import re
import subprocess
import sys
import tomllib
from pathlib import Path

HERE = Path(__file__).absolute().parent
sys.path.insert(0, str(HERE.parent / "install-checks"))
from common import (
    PLATFORM,
    REPO,
    checksum,
    digest,
    direct,
    fresh,
    hosted,
    parse,
    read,
    require,
    sha,
    tree,
    write,
)

NAME = "hculap/Proven"
WORKFLOW = ".github/workflows/release.yml"
REF = "refs/tags/"
REV = re.compile("[0-9a-f]{40}")
VERSION = re.compile(r"(?:0|[1-9][0-9]{0,8})(?:\.(?:0|[1-9][0-9]{0,8})){2}")


def number(n):
    return type(n) is int and 0 < n < 2**53


def semver(text):
    require(VERSION.fullmatch(text), "noncanonical version")
    return tuple(map(int, text.split(".")))


def tag(version, sequence):
    semver(version)
    require(number(sequence), "noncanonical sequence")
    return f"sdk-v{version}-r{sequence}"


def policy_fields(policy):
    require(policy["format"] == "proven.verification.v1", "unknown policy")
    version = policy["compatibility"]["proven"]
    require(
        REV.fullmatch(policy["sourceRevision"])
        and policy["sourceRevision"] == policy["signerRevision"]
        and policy["sourceRef"] == REF + tag(version, policy["sequence"])
        and policy["compatibility"]["target"] == PLATFORM
        and policy["compatibility"]["sdkFormat"] == 1
        and policy["compatibility"]["rattleRevision"] == policy["compatibility"]["anttRevision"]
        and REV.fullmatch(policy["compatibility"]["rattleRevision"]),
        "incompatible trusted profile",
    )
    for field in ("trustedRootSha256", "compilerSha256", "bootstrapLockSha256", "bazelSha256"):
        checksum(policy[field])
    return version


def profile(revision, version, sequence, roots):
    # All source files below belong to the independently reviewed checkout.
    def pin(file, pattern):
        matches = re.findall(pattern, (REPO / file).read_text(), re.MULTILINE)
        require(len(matches) == 1, "missing or duplicate host pin")
        return matches[0]

    name = "toolchain/pins.env"
    lock = REPO / "toolchain/compiler.lock.json"
    provenance = read(lock)
    upstream = pin(name, r"^RATTLE_REV=([0-9a-f]{40})$")
    require(
        upstream == provenance["upstream"]
        and version == tomllib.loads((REPO / "tools/proven/Cargo.toml").read_text())["package"]["version"],
        "wrong source or product version",
    )
    return {
        "format": "proven.verification.v1",
        "trustedRootSha256": checksum(roots),
        "sourceRef": REF + tag(version, sequence),
        "sourceRevision": revision,
        "signerRevision": revision,
        "sequence": sequence,
        "compilerSha256": checksum(provenance["compilerSha256"]),
        "bootstrapLockSha256": sha(lock),
        "bazelSha256": checksum(pin(name, r"^BAZEL_SHA256=(\w+)$")),
        "compatibility": {
            "sdkFormat": 1,
            "target": PLATFORM,
            "proven": version,
            "rattleRevision": upstream,
            "anttRevision": upstream,
            "bazel": pin(name, r"^BAZEL=([0-9.]+)$"),
            "rust": pin(name, r"^RUST=(nightly-\d{4}-\d\d-\d\d)$"),
            "llvm": "23.1.0",
            "zig": pin(
                "toolchain/sdk/zig.env",
                r"^ZIG_URL=https://ziglang\.org/download/([0-9.]+)/zig-x86_64-linux-[0-9.]+\.tar\.xz$",
            ),
        },
    }


def pair(plan, revision, ref, roots):
    require(
        set(plan)
        == {
            "format",
            "intent",
            "version",
            "sequence",
            "revision",
            "workflowSha256",
            "trustedRootSha256",
            "reviewer",
            "reviewSha256",
            "previousPolicy",
        }
        and plan["format"] == "proven.release.plan.v1"
        and plan["intent"] == "candidate"
        and plan["revision"] == revision
        and plan["workflowSha256"] == sha(REPO / WORKFLOW)
        and plan["trustedRootSha256"] == roots
        and plan["reviewer"].strip()
        and plan["reviewer"].isprintable()
        and checksum(plan["reviewSha256"]),
        "unapproved release inputs",
    )
    active = profile(revision, plan["version"], plan["sequence"], roots)
    version = policy_fields(active)
    require(ref == active["sourceRef"], "wrong release ref")
    old = plan["previousPolicy"]
    if old is not None:
        before = policy_fields(old)
        require(
            old["sequence"] < active["sequence"]
            and semver(before) < semver(version)
            and old["sourceRevision"] != revision
            and set(old) == set(active)
            and set(old["compatibility"]) == set(active["compatibility"]),
            "unrelated upgrade",
        )
        # A fresh import uses the current revocation and trust material for both generations.
        old = {**old, "trustedRootSha256": roots}
    else:
        require(plan["sequence"] == 1, "missing prior authenticated version")
    return active, old


def other_authority(raw):
    # gh emits both public-good and private GitHub instances. Preserve the
    # latter's authentic row byte-for-byte as the unrelated-authority control.
    issuers = {}
    certificates = set()
    for line in raw.splitlines(keepends=True):
        row = parse(line)
        cas = row["certificateAuthorities"]
        hosts = {x["uri"] for x in cas}
        require("trustedroot" in row["mediaType"].lower() and len(hosts) == 1, "wrong authority")
        host = hosts.pop()
        keys = {cert["rawBytes"] for ca in cas for cert in ca["certChain"]["certificates"]}
        require(host not in issuers and keys and not certificates.intersection(keys), "overlapping roots")
        certificates.update(keys)
        issuers[host] = line
    private = "fulcio.githubapp.com"
    require(set(issuers) == {"https://fulcio.sigstore.dev", private}, "missing distinct public trust sources")
    return issuers[private]


def identity():
    context = hosted()
    env = os.environ
    source = context["controller"]
    ref = env["GITHUB_REF"]
    require(
        env["GITHUB_REPOSITORY"] == NAME
        and env["GITHUB_REPOSITORY_ID"] == "1503483368"
        and env["GITHUB_REPOSITORY_OWNER_ID"] == "2321124"
        and env["GITHUB_EVENT_NAME"] == "push"
        and env["GITHUB_REF_TYPE"] == "tag"
        and env["GITHUB_ACTOR"] == env["GITHUB_TRIGGERING_ACTOR"] == "hculap"
        and env["GITHUB_WORKFLOW_REF"] == f"{NAME}/{WORKFLOW}@{ref}"
        and env["GITHUB_WORKFLOW_SHA"] == source
        and subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=REPO, text=True).strip() == source
        and not subprocess.check_output(["git", "status", "--porcelain"], cwd=REPO),
        "unexpected controller or checkout",
    )
    return {"runId": context["runId"], "revision": source, "ref": ref, "workflowSha256": sha(REPO / WORKFLOW)}


def preflight(root_file, out):
    info = identity()
    approved = os.environ["PROVEN_RELEASE_PLAN"].encode()
    raw = direct(root_file).read_bytes()
    plan = parse(approved)
    active, old = pair(plan, info["revision"], info["ref"], digest(raw))
    fresh(out)
    (out / "trusted_root.jsonl").write_bytes(raw)
    (out / "other.jsonl").write_bytes(other_authority(raw))
    write(out / "policy.json", active)
    if old is not None:
        write(out / "previous.json", old)
    receipt = {
        **info,
        "format": "proven.release.anchor.v1",
        "intent": "candidate",
        "reviewer": plan["reviewer"],
        "reviewSha256": plan["reviewSha256"],
        "planSha256": digest(approved),
        "trustedScripts": {name: sha(REPO / "release" / name) for name in ("download.sh", "install.sh")},
        "files": tree(out),
    }
    pin = write(out / "anchor.json", receipt)
    print("Approved candidate input digest", pin)
    return pin


def verify(anchor, pin, *, context=None):
    info = identity() if context is None else context
    receipt = read(anchor / "anchor.json", pin)
    require(
        receipt["format"] == "proven.release.anchor.v1"
        and receipt["intent"] == "candidate"
        and all(receipt[key] == value for key, value in info.items())
        and receipt["trustedScripts"]
        == {key: sha(REPO / "release" / key) for key in ("download.sh", "install.sh")}
        and tree(anchor) == {"anchor.json": pin, **receipt["files"]},
        "unrelated or changed trusted inputs",
    )
    active = read(anchor / "policy.json")
    require(
        active["sourceRevision"] == info["revision"]
        and active["sourceRef"] == info["ref"]
        and active["trustedRootSha256"] == sha(anchor / "trusted_root.jsonl"),
        "policy drift",
    )
    policy_fields(active)
    return active


if __name__ == "__main__":
    os.umask(0o077)
    require(len(sys.argv) == 3, "supply the independently fetched root file and a new trust directory")
    preflight(Path(sys.argv[1]), Path(sys.argv[2]))
