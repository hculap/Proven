"""Operator-only, offline SI04 observations against two actual signed releases.

Run in a disposable supported guest after authenticating the installer, root
material and both policies. No release script or SDK program is executed.
"""

import argparse
import base64
import hashlib
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import time
from pathlib import Path

INSTALLER = Path(__file__).resolve().with_name("install.sh")
TARGET = "x86_64-linux-v3"


def require(ok, message):
    if not ok:
        raise ValueError(message)


def sha(path):
    if not path.is_file() or path.is_symlink():
        raise ValueError(f"missing or indirect input {path}")
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def read(path):
    return json.loads(path.read_bytes())


def write(path, obj):
    with path.open("x", encoding="utf-8") as file:
        print(json.dumps(obj, sort_keys=True, indent=2), file=file)


def snapshot(prefix):
    """Include the active link and every retained generation, mode and byte."""
    digest = hashlib.sha256()
    count = 0
    for folder, dirs, names in os.walk(prefix, followlinks=False, onerror=raise_error):
        dirs.sort()
        for name in sorted(dirs + names):
            path = Path(folder) / name
            mode = path.lstat().st_mode
            if stat.S_ISLNK(mode):
                value = os.readlink(path)
                require(path.resolve(strict=True).is_relative_to(prefix), f"link outside prefix {path}")
            elif stat.S_ISDIR(mode):
                value = None
            else:
                value = sha(path)
            line = (path.relative_to(prefix).as_posix(), mode, value)
            digest.update(json.dumps(line).encode() + b"\n")
            count += 1
    return {
        "treeSha256": digest.hexdigest(),
        "members": count,
        "active": os.readlink(prefix / "current"),
        "cliSha256": sha(prefix / "current/bin/proven"),
        "lockSha256": sha(prefix / "current/sdk.lock.json"),
    }


def raise_error(error):
    raise error


def stem(policy):
    record = read(policy)
    version = record["compatibility"]["proven"]
    generation = record["sequence"]
    if not all(c.isdigit() or c == "." for c in version) or type(generation) is not int:
        raise ValueError("unexpected policy")
    return f"proven-{version}-r{generation}-{TARGET}"


def call(args, case, mode, policy, roots, downloads, reason=None, before=None):
    work = args.output / case
    work.mkdir()
    command = [
        "/bin/bash",
        "-p",
        str(INSTALLER),
        mode,
        str(policy),
        str(roots),
        str(downloads),
        str(args.prefix),
    ]
    write(
        work / "invocation.json",
        {
            "argv": command,
            "clock": "CLOCK_MONOTONIC",
            "installerSha256": sha(INSTALLER),
            "policySha256": sha(policy),
            "trustedRootsSha256": sha(roots),
            "before": before,
        },
    )
    env = {"HOME": str(work), "PATH": "/usr/local/bin:/usr/bin:/bin", "LC_ALL": "C.UTF-8"}
    start = time.monotonic_ns()
    with (work / "stdout").open("xb") as stdout, (work / "stderr").open("xb") as stderr:
        status = subprocess.run(
            command, cwd=work, env=env, stdin=subprocess.DEVNULL, stdout=stdout, stderr=stderr, check=False
        ).returncode
    end = time.monotonic_ns()
    write(
        work / "process.json",
        {
            "status": status,
            "startNs": start,
            "endNs": end,
            "stdoutSha256": sha(work / "stdout"),
            "stderrSha256": sha(work / "stderr"),
        },
    )
    if reason is None:
        require(status == 0, f"{case} failed, inspect {work}/stderr")
        expected = stem(policy)
        state = snapshot(args.prefix)
        require(state["active"] == f"releases/{expected}/sdk", "different active version")
        record = read(args.prefix / "releases" / expected / "manifest.json")
        require(
            state["cliSha256"] == record["cliSha256"] and state["lockSha256"] == record["sdkLockSha256"],
            "different installed identity",
        )
    else:
        state = snapshot(args.prefix)
        require(before == state, f"{case} changed the installation")
        errors = (work / "stderr").read_text(errors="replace")
        require(
            status == 3 and errors.rstrip().endswith("REFUSED " + reason),
            f"{case} missing required refusal, inspect {work}/stderr",
        )
        if reason == "signature or signer identity":
            # Never count setup, flag, parser or availability failures as
            # identity checks. The release reviewer also checks raw diagnostics.
            text = errors.removesuffix("REFUSED signature or signer identity\n").lower()
            require(
                bool(text.strip())
                and not any(
                    word in text
                    for word in [
                        "error creating sigstore verifier",
                        "failed to build verification policy",
                        "invalid verification policy",
                        "decoding",
                        "no such file",
                        "unknown flag",
                        "permission denied",
                        "timed out",
                        "failed to parse",
                        "invalid character",
                        "failed to load",
                        "error loading",
                        "invalid bundle",
                        "unsupported trustedroot",
                    ]
                ),
                f"{case} ambiguous signature failure",
            )
    write(work / "after.json", state)
    return state


def corrupt_signature(original):
    data = json.loads(original)
    signatures = data["dsseEnvelope"]["signatures"]
    require(len(signatures) == 1, "expected one detached signature")
    signature = bytearray(base64.b64decode(signatures[0]["sig"], validate=True))
    require(len(signature) > 16, "incomplete signature")
    signature[-1] ^= 1
    signatures[0]["sig"] = base64.b64encode(signature).decode()
    return json.dumps(data, separators=(",", ":")).encode() + b"\n"


def root_check(path):
    rows = [json.loads(line) for line in path.read_bytes().splitlines() if line.strip()]
    require(
        rows
        and all("trustedroot" in row["mediaType"].lower() and row["certificateAuthorities"] for row in rows),
        "supply genuine Sigstore public root material",
    )
    return sha(path)


def exercise(args):
    require(not args.prefix.exists() and not args.prefix.is_symlink(), "expected absent install prefix")
    require(
        root_check(args.roots) != root_check(args.other_roots),
        "need an independently obtained unrelated root",
    )
    require(args.output.is_absolute() and args.prefix.is_absolute(), "use absolute operator paths")
    args.output.mkdir(mode=0o700)
    original = call(args, "initial", "install", args.old_policy, args.roots, args.old_downloads)
    candidate = stem(args.policy)
    require(candidate != stem(args.old_policy), "independent version required")
    require(
        read(args.old_policy)["compatibility"]["proven"] != read(args.policy)["compatibility"]["proven"],
        "supply two actual versions",
    )

    def refuse(case, reason, *, policy=args.policy, roots=args.roots, folder=args.downloads):
        call(args, case, "update", policy, roots, folder, reason, original)

    for case, reason in [
        ("other-key", "signature or signer identity"),
        ("wrong-signer", "signature or signer identity"),
        ("wrong-tools", "manifest identity or compatibility"),
        ("wrong-target", "unsupported target"),
    ]:
        invalid = read(args.policy)
        roots = args.roots
        if case == "other-key":
            roots = args.other_roots
            invalid["trustedRootSha256"] = sha(roots)
        elif case == "wrong-signer":
            expected = invalid["signerRevision"]
            invalid["signerRevision"] = ("0" if expected[0] != "0" else "1") + expected[1:]
        elif case == "wrong-target":
            invalid["compatibility"]["target"] = "aarch64-linux"
        else:
            invalid["compatibility"]["bazel"] = "0.0.0"
        changed = args.output / f"{case}.policy.json"
        write(changed, invalid)
        refuse(case, reason, policy=changed, roots=roots)

    # Work on independent regular copies. Never modify a download, an
    # installed SDK or the policy used on either successful invocation.
    with tempfile.TemporaryDirectory(dir=args.output, prefix="adversarial-") as tmp:
        folder = Path(tmp)
        for suffix in ["manifest.json", "sigstore.json", "sbom.json", "tar.zst"]:
            path = args.downloads / f"{candidate}.{suffix}"
            require(path.is_file() and not path.is_symlink(), f"invalid asset {path}")
            shutil.copyfile(path, folder / path.name)
        signature = folder / f"{candidate}.sigstore.json"
        saved = signature.read_bytes()
        signature.write_bytes(corrupt_signature(saved))
        shutil.copyfile(signature, args.output / "invalid-signature.sigstore.json")
        refuse("invalid-signature", "signature or signer identity", folder=folder)
        signature.write_bytes(saved)
        manifest = folder / f"{candidate}.manifest.json"
        saved = manifest.read_bytes()
        manifest.write_bytes(saved + b"\n")
        shutil.copyfile(manifest, args.output / "modified.manifest.json")
        refuse("modified-manifest", "signature or signer identity", folder=folder)
        manifest.write_bytes(saved)
        for case, suffix, reason in [
            ("corrupt-sbom", "sbom.json", "sbom bytes"),
            ("corrupt-archive", "tar.zst", "archive bytes"),
        ]:
            path = folder / f"{candidate}.{suffix}"
            offset = path.stat().st_size // 2
            with path.open("r+b") as output:
                output.seek(offset)
                previous = output.read(1)
                value = bytes([previous[0] ^ 1])
                output.seek(offset)
                output.write(value)
            write(
                args.output / f"{case}.mutation.json",
                {
                    "file": path.name,
                    "beforeSha256": sha(args.downloads / path.name),
                    "afterSha256": sha(path),
                    "offset": offset,
                    "originalByte": previous.hex(),
                    "replacementByte": value.hex(),
                },
            )
            refuse(case, reason, folder=folder)
            with path.open("r+b") as output:
                output.seek(offset)
                output.write(previous)
            require(sha(args.downloads / path.name) == sha(path), "fixture restoration mismatch")

    current = call(args, "update", "update", args.policy, args.roots, args.downloads, before=original)
    require(
        original["active"] != current["active"] and original["cliSha256"] != current["cliSha256"],
        "update did not replace the implementation",
    )
    call(
        args,
        "rollback",
        "update",
        args.old_policy,
        args.roots,
        args.old_downloads,
        "downgrade or stale update",
        current,
    )
    write(
        args.output / "observations.json",
        {
            "initial": original,
            "updated": current,
            "status": "OBSERVED",
            "reviewRequired": [
                "signature diagnostics and trust roots",
                "SDK launch and HTTP evidence",
                "clean reproduction",
            ],
        },
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for name in [
        "old-policy",
        "old-downloads",
        "policy",
        "downloads",
        "roots",
        "other-roots",
        "prefix",
        "output",
    ]:
        parser.add_argument("--" + name, type=Path, required=True)
    try:
        exercise(parser.parse_args())
    except (OSError, ValueError, TypeError, KeyError, IndexError) as error:
        print(f"Observation incomplete. {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
