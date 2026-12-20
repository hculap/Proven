"""Bind a clean extraction or signed installation to the controller's measured release inputs."""

import os
import shutil
import stat

from common import (
    COMPILER,
    HERE,
    PLATFORM,
    REPO,
    capture,
    checksum,
    digest,
    direct,
    local,
    read,
    require,
    sha,
    tree,
    write,
)


def operator_binding(record, *, refs=None, entries=None):
    """Reconcile the operator with the measured build, SDK inventory and component bill."""
    steps = [s["name"] for s in record["steps"]]
    required = ("compile-proven-prepare", "abi-proven-prepare", "seal", "compile-proven")
    key = "bin/proven-prepare"
    if (
        record["mode"] == "preflight"
        and "operatorSha256" not in record
        and "operator" not in (refs or {})
        and key not in (entries or {})
        and not set(steps).intersection(required[:2])
    ):
        return  # Historical unsigned rehearsal before this component existed.
    pin = checksum(record.get("operatorSha256"))
    require(
        tuple(step for step in steps if step in required) == required
        and pin not in (record["cliSha256"], record["compilerSha256"]),
        "unbound operator build",
    )
    if refs is not None:
        require(
            refs.get("operator", {}).get("hashes") == [{"alg": "SHA-256", "content": pin}],
            "unbound operator bill",
        )
    if entries is not None:
        row = entries.get(key, {})
        require(
            row == {"kind": "file", "executable": True, "sha256": pin} and row["executable"] is True,
            "unbound operator installation",
        )


def metadata(assets, receipt, pin, signed):
    """Validate the independently acquired build record, manifest and SBOM only."""
    record = read(receipt, pin)
    build = record["identity"]
    require(
        record["status"] == "ASSEMBLED"
        and record["signed"] is False
        and record["mode"] == ("release" if signed else "preflight")
        and build["runId"] == f"gh-{build['run']}-{build['attempt']}"
        and all(s["exit"] == s["expectedExit"] for s in record["steps"]),
        "incomplete build receipt",
    )
    names = [s["name"] for s in record["steps"]]
    require(
        len(names) == len(set(names))
        and {
            "compile-measure",
            "seal",
            "compile-proven",
            "sealed",
            "measure-refusal",
            "compiler-refusal",
            "restored",
            "assemble",
            "archive-replay",
            "replayed",
            "create-starter",
            "after-creation",
        }
        <= set(names),
        "missing assembly controls",
    )
    expected = record["assets"]
    require(set(expected) == {"manifest", "archive", "sbom"}, "incomplete package")
    for entry in (expected["manifest"], expected["sbom"]):
        file = local(assets, entry["file"])
        require(
            sha(file) == checksum(entry["sha256"]) and file.stat().st_size == entry["bytes"],
            f"changed package asset {file}",
        )
    manifest = local(assets, expected["manifest"]["file"])
    release = read(manifest, expected["manifest"]["sha256"])
    version = release["compatibility"]["proven"]
    rev = build["revision"]
    sequence = record["sequence"]
    if signed:
        require(
            type(sequence) is int
            and sequence > 0
            and release["sequence"] == sequence
            and build["ref"] == f"refs/tags/sdk-v{version}-r{sequence}"
            and release["format"] == "proven.release.v1"
            and release["source"]["workflow"] == "hculap/Proven/.github/workflows/release.yml",
            "wrong release identity",
        )
        stem = f"proven-{version}-r{sequence}-{PLATFORM}"
    else:
        require(
            sequence is None
            and release["format"] == "proven.preflight.v1"
            and "sequence" not in release
            and "workflow" not in release["source"],
            "unexpected release credentials on a preflight",
        )
        stem = f"proven-{version}+build.{build['run']}-{PLATFORM}"
    compiler = read(REPO / "toolchain/compiler.lock.json")
    require(
        release["source"]["repository"] == "hculap/Proven"
        and all(release["source"][field] == build[field] for field in ("run", "attempt", "revision", "ref"))
        and release["origin"]["sourceRevision"] == rev
        and release["origin"]["version"] == version
        and release["compatibility"]["target"] == PLATFORM
        and release["origin"]["compilerSha256"] == compiler["compilerSha256"] == record["compilerSha256"]
        and release["origin"]["bootstrapLockSha256"] == sha(REPO / "toolchain/compiler.lock.json")
        and release["origin"]["rattleRevision"] == compiler["upstream"]
        and release["sdkLockSha256"] == record["sdkLockSha256"]
        and release["cliSha256"] == record["cliSha256"]
        and release["package"] == stem
        and manifest.name == f"{stem}.manifest.json"
        and release["archive"] == expected["archive"]
        and release["archive"]["file"] == f"{stem}.tar.zst"
        and release["sbom"] == expected["sbom"]
        and release["sbom"]["file"] == f"{stem}.sbom.json",
        "unrelated package inputs",
    )
    bill = read(assets / release["sbom"]["file"], release["sbom"]["sha256"])
    refs = {component["bom-ref"]: component for component in bill["components"]}
    require(
        len(refs) == len(bill["components"])
        and bill["bomFormat"] == "CycloneDX"
        and bill["specVersion"] == "1.6"
        and bill["metadata"]["component"]["version"] == version
        and {
            "cli",
            "starter",
            "runtime",
            "checker",
            "registry",
            "upstream-cache",
            "framework",
            "antt",
            "rattle",
            "zig",
            "bazel",
            "llvm",
            "musl",
            "notices",
        }
        <= refs.keys(),
        "incomplete component bill",
    )
    for key, value in (("cli", record["cliSha256"]), ("rattle", compiler["compilerSha256"])):
        require(refs[key]["hashes"] == [{"alg": "SHA-256", "content": value}], "unbound SBOM identity")
    operator_binding(record, refs=refs)
    return release


def identify(assets, receipt, pin, signed):
    release = metadata(assets, receipt, pin, signed)
    archive = release["archive"]
    path = local(assets, archive["file"])
    require(
        sha(path) == checksum(archive["sha256"]) and path.stat().st_size == archive["bytes"],
        "changed distribution archive",
    )
    return release


def install(args):
    signed = args.policy is not None
    require(signed == (args.roots is not None), "supply both signed release inputs")
    direct(args.assets, True)
    release = identify(args.assets, args.receipt, args.receipt_sha256, signed)
    stem = release["package"]
    manifest = args.assets / f"{stem}.manifest.json"
    for src, name in [
        (manifest, "manifest.json"),
        (args.assets / release["sbom"]["file"], "sbom.json"),
        (args.receipt, "build.json"),
    ]:
        shutil.copyfile(src, args.out / name)
        require(sha(args.out / name) == sha(src), "different package record")
    if signed:
        policy = read(args.policy)
        require(
            policy["trustedRootSha256"] == sha(args.roots)
            and policy["sourceRevision"] == release["source"]["revision"]
            and policy["sourceRef"] == release["source"]["ref"],
            "different external trust input",
        )
        prefix = args.work / "prefix"
        capture(
            args.out,
            "install",
            [HERE / "offline.sh", "signed", args.policy, args.roots, args.assets, prefix],
            markers=True,
        )
        installation = prefix / "releases" / stem
        require(
            (prefix / "current").is_symlink() and (prefix / "current").resolve() == installation / "sdk",
            "unexpected active release",
        )
        for name in ("manifest.json", "sbom.json", "sigstore.json", "verification.json", "policy.sha256"):
            shutil.copyfile(direct(installation / name), args.out / ("installed-" + name))
        require(
            sha(installation / "manifest.json") == sha(manifest)
            and (installation / "policy.sha256").read_text().strip() == sha(args.policy),
            "different installed release",
        )
    else:
        installation = args.work / "extraction"
        capture(
            args.out,
            "extract-preflight",
            [HERE / "offline.sh", "preflight", manifest, sha(manifest), stem, installation],
            markers=True,
        )
    require(
        identify(args.assets, args.receipt, args.receipt_sha256, signed) == release,
        "package changed during installation",
    )
    sdk = direct(installation / "sdk", True)
    shutil.copyfile(direct(sdk / "sdk.lock.json"), args.out / "sdk.lock.json")
    operator_binding(
        read(args.out / "build.json", args.receipt_sha256),
        entries=read(args.out / "sdk.lock.json", release["sdkLockSha256"])["entries"],
    )
    return sdk, release


def locks(release, locked):
    """Authenticate the closed inventory and notice set before traversing the SDK."""
    record = read(locked, release["sdkLockSha256"])
    require(
        record["format"] == 1 and record["target"] == PLATFORM and record["origin"] == release["origin"],
        "inconsistent SDK origin",
    )
    entries = record["entries"]
    for path, digest_value in [
        ("bin/proven", release["cliSha256"]),
        ("sdk.lock.json", release["sdkLockSha256"]),
    ]:
        require(path not in entries, "cyclic identity")
        entries[path] = {"kind": "file", "sha256": digest_value, "executable": path.startswith("bin/")}
    notices = {
        key: row["sha256"]
        for key, row in entries.items()
        if row["kind"] == "file" and (key.startswith("share/notices/") or key in {"NOTICE", "LICENSE"})
    }
    locks = {
        key: row["sha256"]
        for key, row in entries.items()
        if row["kind"] == "file"
        and key != "sdk.lock.json"
        and (key.startswith("share/locks/") or key.endswith((".lock", ".lock.json")))
    }
    require(
        notices == release["notices"] and locks == release["locks"], "incorrect release metadata projection"
    )
    for key, expected in {
        COMPILER: release["origin"]["compilerSha256"],
        "share/checker/program": read(REPO / "toolchain/cycle/acceptance.lock.json")["programSha256"],
        "share/locks/library.lock.json": sha(REPO / "toolchain/library.lock.json"),
        "share/locks/acceptance.lock.json": sha(REPO / "toolchain/cycle/acceptance.lock.json"),
    }.items():
        require(entries[key]["sha256"] == expected, f"unbound installed record {key}")
    require(len(entries) == release["archive"]["members"], "incomplete inventory")
    return entries


def inspect(sdk, release, locked):
    """Match every direct file, mode and internal link before and after tests."""
    entries = locks(release, locked)
    pending = [sdk]
    seen = set()
    while pending:
        for path in pending.pop().iterdir():
            key = path.relative_to(sdk).as_posix()
            require(key in entries and key not in seen, f"unapproved installed path {key}")
            seen.add(key)
            row = entries[key]
            meta = path.lstat()
            if stat.S_ISDIR(meta.st_mode):
                pending.append(path)
                valid = row == {"kind": "directory"} and stat.S_IMODE(meta.st_mode) == 0o755
            elif stat.S_ISLNK(meta.st_mode):
                target = os.readlink(path)
                valid = (
                    row == {"kind": "link", "target": target}
                    and not target.startswith("/")
                    and (path.resolve(strict=True).is_relative_to(sdk))
                )
            else:
                valid = (
                    stat.S_ISREG(meta.st_mode)
                    and meta.st_nlink == 1
                    and row["kind"] == "file"
                    and (
                        stat.S_IMODE(meta.st_mode) == (0o555 if row["executable"] else 0o444)
                        and sha(path) == row["sha256"]
                    )
                )
            require(valid, f"installed file mismatch for {key}")
    require(seen == entries.keys() and len(seen) == release["archive"]["members"], "incomplete installation")
    return {
        "sourceRevision": release["origin"]["sourceRevision"],
        "members": len(seen),
        "sdkLockSha256": release["sdkLockSha256"],
        "cliSha256": release["cliSha256"],
        "compilerSha256": entries[COMPILER]["sha256"],
    }


def fixture(starter, edits):
    expected = tree(starter)
    for name in ("edit", "broken"):
        changes = edits[name]
        require(changes and changes.keys() <= expected.keys(), f"{name} outside reviewed starter")
        for key, change in changes.items():
            require(
                change.keys() == {"text", "before"} and expected[key] == change["before"],
                f"unreviewed {name} preimage for {key}",
            )
            after = digest(change["text"].encode())
            require(after != change["before"], f"ineffective {name} for {key}")
            expected[key] = after
    require(
        edits["editedMessage"] and edits["editedMessage"] != "Hello, world!" and edits["goal"],
        "missing independently changed response or rejected goal",
    )


def plan(args, sdk, release):
    edits = read(args.fixture, args.fixture_sha256)
    require({"edit", "editedMessage", "broken", "goal"} <= edits.keys(), "missing controlled edit")
    template = sdk / "share/templates/hello"
    fixture(template, edits)
    require(tree(template) == tree(sdk / "share/examples/hello"), "different installed template")
    # Restrict the catalog to direct known SDK ELF images. Interpreters and
    # dynamic build products remain subject to independent purpose review.
    observed = {}
    for key in ["bin/bazel", COMPILER, "share/checker/program", "lib/zig/zig", "lib/llvm/bin/llvm-ar"]:
        path = direct(sdk / key)
        with path.open("rb") as stream:
            require(stream.read(4) == b"\x7fELF", "expected a native tool")
        observed["/sdk/" + key] = {"kind": "native", "sha256": sha(path)}
    index = edits.get("diagnosticIndex", 0)
    require(type(index) is int and index >= 0, "bad diagnostic index")
    out = args.out / "plan.json"
    revision = release["source"]["revision"]
    write(
        out,
        {
            "release": {
                "version": release["origin"]["version"],
                "revision": revision,
                "archiveSha256": release["archive"]["sha256"],
                "compilerSha256": release["origin"]["compilerSha256"],
                "cliSha256": release["cliSha256"],
            },
            "fields": {
                "buildText": r"(?m)^ELF  (?P<elf>out/[^\r\n]+)$",
                "buildElf": "/elf",
                "buildSha256": "/sha256",
                "proveElf": "/elf",
                "runId": "/runId",
                "goal": f"/diagnostics/{index}/goal",
            },
            "devElf": "$live",
            "receipt": "$dir/publication.json",
            "publications": ["out"],
            "oas": "out/openapi.json",
            "collisionToken": "COLLISION",
            "refusalTokens": {"receipt": "RECEIPT_MISMATCH", "devElf": "ELF_MISMATCH"},
            "observerImages": observed,
            **{key: edits[key] for key in ("edit", "editedMessage", "broken", "goal")},
        },
    )
    return out
