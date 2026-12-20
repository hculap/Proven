"""Copy only protected SDK inputs into the staged distribution."""

import json
import os
import re
import sys
from pathlib import Path

REPO = Path(__file__).absolute().parents[2]
sys.path.insert(0, str(REPO))
from toolchain.cli.prepare import (
    checker,
    checksums,
    copy,
    direct,
    put,
    relative,
    require,
    sha,
    snapshot,
    verified_cache,
)
from toolchain.invoke import write
from toolchain.m0.library import controller_inputs, unpack
from toolchain.m0.warm import provenance


def unique(pairs):
    record = dict(pairs)
    require(len(pairs) == len(record), "duplicate JSON key")
    return record


def read(path):
    return json.loads(direct(path).read_bytes(), object_pairs_hook=unique)


def runner(work):
    evidence = work / "evidence"
    revision, run, attempt, image, version = direct(evidence / "runner.txt").read_text().splitlines()
    (ref,) = direct(evidence / "ref").read_text().splitlines()
    run_id = f"gh-{run}-{attempt}"
    require(
        re.fullmatch("[a-f0-9]{40}", revision)
        and all(re.fullmatch("[1-9][0-9]*", i) and int(i) < 2**53 for i in [run, attempt])
        and direct(evidence / "run-id").read_text().splitlines() == [run_id]
        and re.fullmatch("refs/(?:heads|tags)/[A-Za-z0-9_./-]+", relative(ref))
        and image
        and version,
        "missing or stale build identity",
    )
    guest = sha(evidence / "guest-image.jsonl")
    require(
        checksums(evidence / "guest-image.sha256") == {"evidence/guest-image.jsonl": guest},
        "changed guest image",
    )
    return {
        "revision": revision,
        "ref": ref,
        "run": int(run),
        "attempt": int(attempt),
        "runId": run_id,
        "image": f"{image}/{version}@sha256:{guest}",
        "sourcesSha256": sha(evidence / "proven.sha256"),
    }


def projects(share, files, revision):
    """Check direct review pointers before the native CLI reads their meanings."""
    project = read(share / "projects.json")
    starter = "examples/hello"
    policies = project["policies"]
    require(
        set(project) == {"revision", "image", "starter", "policies"}
        and project["revision"] == revision
        and project["starter"] == starter
        and isinstance(project["image"], str)
        and project["image"]
        and isinstance(policies, list)
        and policies
        and len(set(policies)) == len(policies),
        "unbound project registry",
    )
    for name in files:
        require(
            not set(name.split("/")) & {".git", ".env", ".secrets", "__pycache__", "out", "target"}
            and not name.startswith("examples/inventory/"),
            f"inadmissible SDK input {name}",
        )
    seen = set()
    for path in policies:
        require(relative(path) in files, f"missing review {path}")
        review = read(share / path)
        baseline = relative(review["baseline"])
        require(
            baseline not in seen and review["b15"] is False,
            f"ambiguous or demo-specific SDK review {path}",
        )
        seen.add(baseline)
        for directory in [baseline, *review.get("parents", [])]:
            for field in (
                "api.toml",
                "policy/bindings.json",
                "policy/catalogue.json",
                "policy/unit.json",
            ):
                require(
                    relative(directory) + "/" + field in files,
                    f"missing {field} in {directory}",
                )
        for key in ("reference", "claims", "tests", "mutations"):
            require(relative(review[key]) in files, f"missing {key} for {path}")
        relative(review["publication"])
    require(starter in seen, "missing starter review")
    return starter


def install(source, dest, digest, execute=False):
    """Overlapping operator inputs must agree with the trusted source bytes."""
    if dest.exists():
        require(
            sha(dest) == digest and bool(dest.stat().st_mode & 0o111) == execute,
            f"conflicting protected input {dest}",
        )
    else:
        copy(source, dest, digest, 0o555 if execute else 0o444)


def assumptions(repository, identity):
    path = repository / "Proven-PRD.md"
    section = (
        path.read_text()
        .split("## 10 Trusted computing base and limits\n")[1]
        .split("## 11 Agent workflow and specification protection\n")[0]
    )
    require(
        re.findall(r"^\| (A\d+) \|", section, re.MULTILINE) == [f"A0{i}" for i in range(1, 7)],
        "review changed trust assumptions",
    )
    return (
        "# Trusted computing base and limits\n\n"
        f"From Proven-PRD.md §10 at revision `{identity['revision']}`. "
        f"The source file has SHA-256 `{sha(path)}`.\n\n"
        "The original Rattle, AnTT and x86 model sources are in `lib/upstream`. "
        "Check the upstream revision and the full premise list in `share/locks/pins.env` "
        "and `share/locks/premises.sha256`. The verified runtime excludes C FFI. "
        "Formal claims require the exact verified application and a matching verdict. "
        "The wire behavior, availability and response delivery have no formal guarantee.\n" + section
    ).encode()


def cold_library(repository, work, sdk):
    """Use only the authenticated upstream-only archive, never the warmed directory."""
    evidence = work / "evidence"
    pins = repository / "toolchain"
    lock = pins / "library.lock.json"
    library = read(lock)
    require(controller_inputs() == library["provenInputs"], "stale upstream configuration")
    replay = provenance(library, evidence / "upstream/spawns.json")
    replay["lockSha256"] = sha(lock)
    require(replay == read(evidence / "upstream/reuse.json"), "changed upstream replay")
    archive = repository / "out/stdlib/library.tar.zst"
    digest = library["cacheSha256"]
    require(sha(archive) == digest, "changed upstream-only archive")
    scratch = work / "distribution/imported"
    unpack(archive, scratch, ("library-cache",))
    source = scratch / "library-cache"
    cache = verified_cache(archive, digest, source)
    destination = sdk / "lib/upstream-cache"
    require(
        not destination.exists() and not destination.is_symlink(),
        "cache already present",
    )
    source.rename(destination)
    descriptor = sdk / "share/locks/cache.json"
    write(descriptor, {"archiveSha256": digest, "files": cache})
    return {
        "sourceRun": library["runId"],
        "archiveSha256": digest,
        "files": len(cache),
        "lockSha256": sha(descriptor),
        "replaySha256": sha(evidence / "upstream/reuse.json"),
    }


def stage(work):
    evidence = work / "evidence"
    sdk = direct(work / "distribution/sdk", True)
    source = direct(work / "distribution/share", True)
    share = direct(sdk / "share", True)
    identity = runner(work)
    tracked = checksums(evidence / "proven.sha256")
    compiler = read(REPO / "toolchain/compiler.lock.json")
    lock = read(REPO / "toolchain/cycle/acceptance.lock.json")
    for name in ("compiler.lock.json", "library.lock.json", "pins.env"):
        require(sha(evidence / name) == tracked["toolchain/" + name], f"different {name}")
    require(
        sha(sdk / "lib/upstream/rattle/build/rattle")
        == compiler["compilerSha256"]
        == read(evidence / "library.lock.json")["compilerSha256"],
        "compiler and upstream library do not match",
    )
    checked = checker(work / "checker", lock, compiler["compilerSha256"])
    for name, digest in checked.items():
        install(work / "checker" / name, share / "checker" / name, digest, name == "program")

    runtime = {
        name: digest
        for name, digest in tracked.items()
        if name == "runtime/BUILD.bazel"
        or name.startswith(("runtime/src/", "runtime/specs/", "runtime/proofs/"))
    }
    for path in (
        "runtime/BUILD.bazel",
        "runtime/src/lib.rt",
        "runtime/specs/Lib.antt",
        "runtime/proofs/Lib.antt",
    ):
        require(path in runtime, f"missing protected runtime input {path}")
    for path, digest in runtime.items():
        install(REPO / path, share / path, digest)
    for path in ("framework/runtime-tests.json", "framework/specs/Generality.antt"):
        install(REPO / path, share / path, tracked[path])
    for path in (
        "toolchain/library.lock.json",
        "toolchain/cycle/acceptance.lock.json",
        "toolchain/stdlib.json",
        "toolchain/edges.json",
        "toolchain/distribution/notices.sha256",
        "MODULE.bazel.lock",
        "MODULE.bazel",
        ".bazelrc",
        ".bazelversion",
        "tools/proven/Cargo.toml",
    ):
        install(REPO / path, share / "locks" / Path(path).name, tracked[path])
    notices = checksums(REPO / "toolchain/distribution/notices.sha256")
    install(
        evidence / "notices.tar.gz",
        share / "notices/notices.tar.gz",
        notices["evidence/notices.tar.gz"],
    )
    put(share / "notices/ASSUMPTIONS.md", assumptions(REPO, identity), 0o444)

    files = snapshot(source)
    starter = projects(source, files, identity["revision"])
    for path, digest in sorted(files.items()):
        install(
            source / path,
            share / path,
            digest,
            bool((source / path).stat().st_mode & 0o111),
        )
    for path, digest in sorted(snapshot(source / starter).items()):
        original = source / starter / path
        install(original, share / "templates/hello" / path, digest, bool(original.stat().st_mode & 0o111))
    require(
        snapshot(share / starter) == snapshot(share / "templates/hello") == snapshot(source / starter),
        "different starter or template",
    )
    require(
        snapshot(share / "checker") == checked
        and snapshot(share / "runtime") == {name.removeprefix("runtime/"): h for name, h in runtime.items()},
        "different checker or runtime",
    )
    require(snapshot(source) == files, "operator inputs changed during assembly")
    cache = cold_library(REPO, work, sdk)
    staged = snapshot(share)
    require(
        all(staged.get(name) == digest for name, digest in files.items()),
        "unbound policy inputs",
    )
    write(
        evidence / "distribution/payload.json",
        {
            "identity": identity,
            "operator": files,
            "checker": checked,
            "cache": cache,
            "starter": starter,
            "template": "templates/hello",
            "staged": staged,
        },
    )
    print(
        json.dumps(
            {"shareFiles": len(staged), "cache": cache, "checker": checked},
            sort_keys=True,
        )
    )


if __name__ == "__main__":
    require(
        Path.cwd() == REPO / "out/build" and os.geteuid() != 0,
        "expected operator guest",
    )
    stage(Path.cwd())
