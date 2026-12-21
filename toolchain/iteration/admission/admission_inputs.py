"""Admission preflight bindings. The operator supplies all three external pins."""

import os
import re
import stat

from admission_review import approved
from fixtures import Fixtures
from probes import require, sha
from subjects import APP, checksum, direct, encode, files, identity, local, read

TARGET = "x86_64-linux-v3"
COMPILER = "lib/upstream/rattle/build/rattle"
MODES = ("engineering", "installed")
FLAGS = {
    "avx",
    "avx2",
    "bmi1",
    "bmi2",
    "f16c",
    "fma",
    "movbe",
    "abm",
    "sse4_2",
    "popcnt",
    "cx16",
    "lahf_lm",
}
ERRORS = (
    OSError,
    ValueError,
    TypeError,
    IndexError,
    KeyError,
    AttributeError,
    RuntimeError,
    ImportError,
    ArithmeticError,
    StopIteration,
)


def origin(mode, manifest, lock, lock_pin):
    """Distinguish the distribution rehearsal from installed release metadata.

    An installed manifest is no evidence of a signature on its own. Authentication
    of the manifest and its provenance remains outside this observer.
    """
    s = manifest["source"]
    o = manifest["origin"]
    compat = manifest["compatibility"]
    version = o["version"]
    base = {"repository", "ref", "revision", "run", "attempt"}
    require(
        mode in MODES
        and s["repository"] == "hculap/Proven"
        and re.fullmatch(r"[0-9a-f]{40}", s["revision"])
        and all(type(s[k]) is int and s[k] > 0 for k in ("run", "attempt"))
        and s["revision"] == o["sourceRevision"]
        and encode(o) == encode(lock["origin"])
        and re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", version)
        and version == compat["proven"]
        and compat["anttRevision"] == compat["rattleRevision"] == o["rattleRevision"]
        and lock["target"] == compat["target"] == TARGET
        and type(lock["format"]) is type(compat["sdkFormat"]) is int
        and lock["format"] == compat["sdkFormat"] == 1
        and manifest["sdkLockSha256"] == checksum(lock_pin)
        and checksum(manifest["cliSha256"])
        and manifest["starter"] == "share/templates/hello"
        and manifest["runtime"] == "share/runtime",
        "different package source, target or lock",
    )
    if mode == "engineering":
        require(
            manifest["format"] == "proven.preflight.v1"
            and set(s) == base
            and "sequence" not in manifest
            and re.fullmatch("refs/(heads|tags)/[A-Za-z0-9_./-]+", s["ref"]),
            "expected unsigned distribution preflight",
        )
        suffix = "+build." + str(s["run"])
    else:
        sequence = manifest.get("sequence")
        require(
            manifest["format"] == "proven.release.v1"
            and set(s) == base | {"workflow"}
            and type(sequence) is int
            and sequence > 0
            and s["ref"] == f"refs/tags/sdk-v{version}-r{sequence}"
            and s["workflow"] == "hculap/Proven/.github/workflows/release.yml",
            "expected installed release metadata",
        )
        suffix = "-r" + str(sequence)
    stem = f"proven-{version}{suffix}-{TARGET}"
    require(
        manifest["package"] == stem
        and manifest["archive"]["file"] == stem + ".tar.zst"
        and manifest["sbom"]["file"] == stem + ".sbom.json"
        and checksum(manifest["archive"]["sha256"])
        and checksum(manifest["sbom"]["sha256"]),
        "different package identifiers",
    )
    entries = dict(lock["entries"])
    require(
        not {"bin/proven", "sdk.lock.json"}.intersection(entries)
        and len(entries) + 2 == manifest["archive"]["members"]
        and entries[COMPILER]["sha256"] == checksum(o["compilerSha256"]),
        "incomplete or cyclic SDK inventory",
    )
    entries["bin/proven"] = {
        "kind": "file",
        "executable": True,
        "sha256": manifest["cliSha256"],
    }
    entries["sdk.lock.json"] = {"kind": "file", "executable": False, "sha256": lock_pin}
    return entries


def inspect(sdk, entries):
    """Check the complete read-only installed tree, including modes and internal links."""
    require(sdk.is_dir() and not sdk.is_symlink(), "indirect SDK root")
    pending, missing = [sdk], set(entries)
    while pending:
        for path in pending.pop().iterdir():
            key = path.relative_to(sdk).as_posix()
            require(key in missing, "unexpected SDK member " + key)
            missing.remove(key)
            row, meta = entries[key], path.lstat()
            mode = stat.S_IMODE(meta.st_mode)
            if stat.S_ISDIR(meta.st_mode):
                require(
                    row == {"kind": "directory"} and mode == 0o755,
                    "different directory " + key,
                )
                pending.append(path)
            elif stat.S_ISLNK(meta.st_mode):
                target = os.readlink(path)
                require(
                    row == {"kind": "link", "target": target}
                    and not target.startswith("/")
                    and path.resolve(strict=True).is_relative_to(sdk),
                    "indirect SDK member " + key,
                )
            else:
                require(
                    stat.S_ISREG(meta.st_mode)
                    and meta.st_nlink == 1
                    and mode in (0o444, 0o555)
                    and encode(row)
                    == encode(
                        {
                            "kind": "file",
                            "executable": mode == 0o555,
                            "sha256": sha(path),
                        }
                    ),
                    "different SDK bytes, type or mode " + key,
                )
    require(not missing, "incomplete SDK tree")


def bind(
    mode,
    controls,
    plan_pin,
    manifest,
    manifest_pin,
    lock,
    lock_pin,
    modules,
    documents,
    *,
    sdk=None,
):
    """Remeasure both original operator fixtures. Only admission will be executed."""
    release = read(manifest, checksum(manifest_pin))
    entries = origin(mode, release, read(lock, checksum(lock_pin)), lock_pin)
    plan = read(direct(controls, "plan.json"), checksum(plan_pin))
    require(
        set(plan["projects"]) == {"domain", "endpoint"}
        and plan["revision"] == release["source"]["revision"]
        and plan["cliSha256"] == release["cliSha256"]
        and plan["sdkLockSha256"] == lock_pin
        and plan["oracleSha256"] == identity(modules)
        and re.fullmatch("gh-[1-9][0-9]*-1", plan["session"]),
        "plan, source, operator or deployment mismatch",
    )
    if sdk is not None:
        inspect(sdk, entries)
    domain = Fixtures(controls, plan_pin, lock, documents, "domain")
    hello = Fixtures(controls, plan_pin, lock, documents, "endpoint")
    approved(domain)
    require(
        domain.compiler == release["origin"]["compilerSha256"]
        and domain.release == hello.release
        and domain.bundle == hello.bundle,
        "different installed compiler or applications",
    )
    return domain, {
        "mode": mode,
        "session": domain.session,
        **domain.release,
        "compilerSha256": domain.compiler,
        "manifestSha256": manifest_pin,
        "manifestFormat": release["format"],
        "package": release["package"],
        "source": release["source"],
        "members": len(entries),
        "inventorySha256": identity(entries),
        "upstreamCacheFilesSha256": identity(domain.upstream),
        "planSha256": plan_pin,
        "controls": files(controls),
        "documents": domain.documents | hello.documents,
        "operatorFiles": modules,
        "oracleSha256": domain.oracle,
    }


def retained(state, fixture):
    """Retain the application, actual saved inputs and closed private evidence only."""
    guest = local(state, "guest")
    private = local(guest, "cache/proven/" + identity([str(APP), fixture.lock]))
    controller = local(state, "controller")
    require(
        not controller.exists() or not list(controller.iterdir()),
        "unexpected external authority",
    )
    paths = {
        "application": local(guest, "my-api"),
        "previous": local(guest, "previous"),
        "policyControls": local(guest, "admission-controls"),
        "checkerRequests": local(private, "checker/requests"),
        "records": local(private, "records"),
        "latest": local(private, "latest"),
    }
    result = {k: files(path) for k, path in paths.items()}
    require(all(result.values()), "missing application, controls or private evidence")
    for folder in paths["checkerRequests"].iterdir():
        record = read(direct(folder, "final.json"))
        require(
            record["status"] == "consumed"
            and str(record["challenge"]["request"]) == folder.name
            and record["failure"] is None
            and files(folder)
            == record["files"] | {"final.json": sha(direct(folder, "final.json"))},
            "unclosed checker record",
        )
    return result | {"controller": {}}
