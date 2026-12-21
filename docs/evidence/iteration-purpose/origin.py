"""Reconcile supplied public identities, retained installation bytes and reviewed inputs."""
import hashlib
import re
import stat
from pathlib import Path
import subprocess
import tarfile
import zipfile

from records import (BAZEL, BASE, CTRL, E, INDEX, INST, OBS, RULES, TOOLS,
                     below, digest, identity, need, one, raw, read, regular, relative,
                     same, sha, tree, unique)


def archive(pins):
    run, attempt, revision = (pins[k] for k in ("run", "attempt", "revision"))
    api = read(BASE / "run.json")
    repo = api["repository"]
    need(repo["full_name"] == pins["repository"] == "hculap/Proven" and repo["id"] == 1503483368
         and api["id"] == run and api["run_attempt"] == attempt and api["head_sha"] == revision
         and api["path"] == ".github/workflows/distribution.yml" and api["event"] == "push"
         and api["status"] == "completed" and api["conclusion"] == "failure", "run-identity")
    job = one((v for v in read(BASE / "jobs.json")["jobs"] if v["name"] == "installed"), "installed-job")
    need(job["run_id"] == run and job["run_attempt"] == attempt and job["head_sha"] == revision
         and job["status"] == "completed" and job["conclusion"] == "failure", "job-identity")
    artifact = one((v for v in read(BASE / "artifacts.json")["artifacts"] if v["name"] == f"installed-{attempt}"),
                   "installed-artifact")
    same(artifact["workflow_run"], dict(id=run, repository_id=repo["id"], head_repository_id=repo["id"],
         head_branch=api["head_branch"], head_sha=revision), "artifact-origin")
    wrapper, payload = BASE / "installed.zip", BASE / "installed.tar.zst"
    need(artifact["id"] == pins["artifact"] and artifact["digest"] == "sha256:" + pins["installedSha256"]
         and regular(wrapper, 256 << 20) == artifact["size_in_bytes"]
         and sha(wrapper) == pins["installedSha256"], "archive-identity")
    payload_sha = sha(payload)
    with zipfile.ZipFile(wrapper) as zipped:
        entry = one(zipped.infolist(), "zip-inventory")
        need(entry.filename == payload.name and entry.file_size == payload.stat().st_size, "zip-member")
        with zipped.open(entry) as src:
            need(hashlib.file_digest(src, "sha256").hexdigest() == payload_sha, "payload-identity")
    # Read as a stream. No extraction, path rewriting or target invocation.
    files, seen, size = {}, set(), 0
    args = ["/usr/bin/zstd", "-M192MB", "-dc", "--", str(payload)]
    with subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL) as child:
        with tarfile.open(fileobj=child.stdout, mode="r|", bufsize=1 << 20) as tar:
            for info in tar:
                name = relative(info.name)
                need(name not in seen and len(seen) < 30000, "tar-inventory")
                seen.add(name)
                if info.isdir():
                    need(info.size == 0 and stat.S_ISDIR((INST / name).lstat().st_mode), "tar-dir")
                    continue
                size += info.size
                need(info.isfile() and not info.issparse() and 0 <= info.size <= 64 << 20
                     and size < 2400 << 20, "tar-member")
                with tar.extractfile(info) as member:
                    files[name] = hashlib.file_digest(member, "sha256").hexdigest()
            need(not tar.fileobj.buf.strip(b"\0") and not child.stdout.read(1 << 20).strip(b"\0")
                 and not child.stdout.read(1), "tar-tail")
        need(child.wait(timeout=15) == 0, "payload-decode")
    same(tree(INST), files, "unpacked-bytes")
    files.pop("checksums.txt")
    checks = unique((relative(s[66:]), s[:64]) for s in raw(INST / "checksums.txt").decode().splitlines())
    same(checks, files, "installation-checksums")
    return dict(payloadSha256=payload_sha, files=len(files), job=job["id"])


def bazel_archive(expected, pin):
    need(expected["bazelSha256"] == pin == sha(BAZEL), "bazel-file")
    with zipfile.ZipFile(BAZEL) as tools:
        need(len(set(tools.namelist())) == len(tools.namelist()) and
             tools.read("install_base_key").decode() == expected["installBaseKey"], "bazel-installation")
        names = TOOLS | {"daemonize", "embedded_tools/tools/test/generate-xml.sh",
                         "embedded_tools/tools/test/test-setup.sh"}
        need(names == expected["members"].keys(), "embedded-inventory")
        for key in names:
            need(tools.getinfo(key).file_size < 1_000_000, "embedded-size")
            content = tools.read(key)
            same(expected["members"][key], dict(bytes=len(content), sha256=digest(content)), "embedded-bytes")
            need(key.endswith(".sh") or content.startswith(b"\x7fELF\x02\x01"), "embedded-native")
        return digest(tools.read("embedded_tools/tools/genrule/genrule-setup.sh"))


def trial_sources(files):
    # The reviewed compiler path argument -> theorem selection -> trial result.
    paths = ("cli/src/arguments.rt", "cli/rattle/src/main.rt", "cli/rattle/src/proofs.rt",
             "proving/prover/src/theorem.rt", "proving/prover/src/theorem/checking.rt")
    locked = {k: files["lib/upstream/rattle/compiler/" + k] for k in paths}
    need(identity(locked) == "e42cfd23a824ebb89c13f8de6922babfcd718b8a4ceafedeb25da4a8c34985ca" and
         all(sha(Path("/compiler") / k) == v for k, v in locked.items()), "trial-implementation")
    return locked


def protected(index, pins):
    result, build, manifest, controller = (read(E / (k + ".json"))
                                           for k in ("result", "build", "manifest", "controller"))
    src, origin, assets = index["source"], manifest["origin"], build["assets"]
    revision = pins["revision"]
    session = f"gh-{pins['run']}-{pins['attempt']}"
    need(sha(INDEX) == pins["indexSha256"] and
         pins["buildReceiptSha256"] == sha(E / "build.json") == result["buildReceiptSha256"] ==
         src["buildReceiptSha256"] and result["actionsSha256"] == sha(E / "actions.json"),
         "receipt-digests")
    need(build["identity"]["runId"] == result["job"]["runId"] == session
         and build["identity"]["run"] == pins["run"] and build["identity"]["attempt"] == pins["attempt"]
         and index["session"] == controller["session"] == result["session"] == session + "-installed"
         and controller["job"] == result["job"] and result["job"]["job"] == "installed"
         and src["revision"] == origin["sourceRevision"] == result["sourceRevision"] ==
         result["job"]["controller"] == build["identity"]["revision"] == revision, "revision-binding")
    need(build["mode"] == "preflight" and build["signed"] is False and build["status"] == "ASSEMBLED"
         and result["signedInstall"] is False and assets["archive"] == manifest["archive"]
         and src["archiveSha256"] == result["archive"] == manifest["archive"]["sha256"] == pins["sdkArchiveSha256"]
         and src["package"] == result["package"] == manifest["package"], "unsigned-artifact")
    for kind in ("manifest", "sbom"):
        file = E / (kind + ".json")
        need(assets[kind]["sha256"] == sha(file) and assets[kind]["bytes"] == regular(file), "asset-hash")

    need(identity(src["sourceBlobs"]) == pins["sourceBlobsSha256"] and
         identity(controller["sources"]) == pins["controllerSourcesSha256"], "controller-inventory")
    for table in (src["sourceBlobs"], controller["sources"]):
        for name, value in table.items():
            need(not name.startswith(".git/") and sha(CTRL / relative(name)) == value, "controller-source")
    need(index["indexerSha256"] == sha(CTRL / "toolchain/install-checks/purpose.py")
         and origin["cargoLockSha256"] == sha(CTRL / "tools/proven/Cargo.lock"), "controller-indexer")
    observer = CTRL / "tests/sdk/observer"
    observed = {}
    for line in raw(OBS / "source.sha256").decode().splitlines():
        value, name = line.split("  ")
        need(name not in observed and re.fullmatch(r"\.(?:/[\w.]+|\./(?:quickstart|probes|audit)\.py)", name)
             and sha(observer / name) == value, "observer-source")
        observed[name] = value
    need({"./decode.py", "./collect.c", "./inspect_exec.py", "./controller.sh", "../quickstart.py"} <=
         observed.keys(), "observer-coverage")

    lock = read(E / "sdk.lock.json")
    need(lock["origin"] == origin and lock["format"] == 1 and lock["target"] == "x86_64-linux-v3"
         and pins["sdkLockSha256"] == sha(E / "sdk.lock.json"), "sdk-lock")
    installed = read(E / "installed.json")
    same(installed, read(E / "installed-after.json"), "install-changed")
    entries = lock["entries"]
    need(installed["members"] == len(entries) + 2 == manifest["archive"]["members"] and
         installed["sourceRevision"] == revision and not {"bin/proven", "sdk.lock.json"} & entries.keys(),
         "sdk-roster")
    for key in ("sdkLockSha256", "compilerSha256", "cliSha256"):
        need(pins[key] == installed[key] == src[key] == build[key] ==
             (origin if key == "compilerSha256" else manifest)[key], "installed-identity")
    entries["bin/proven"] = dict(kind="file", executable=True, sha256=pins["cliSha256"])
    entries["sdk.lock.json"] = dict(kind="file", executable=False, sha256=pins["sdkLockSha256"])
    files = {k: v["sha256"] for k, v in entries.items() if v["kind"] == "file"}
    for kind, place in (("compiler", ""), ("library", ""), ("acceptance", "cycle/")):
        name = kind + ".lock.json"
        need(files["share/locks/" + name] == sha(CTRL / "toolchain" / place / name),
             "protected-lock")
    compiler = read(CTRL / "toolchain/compiler.lock.json")
    library = read(CTRL / "toolchain/library.lock.json")
    need(origin["bootstrapRun"] == compiler["run"] and origin["bootstrapLockSha256"] ==
         files["share/locks/compiler.lock.json"] and pins["rattleRevision"] == origin["rattleRevision"] ==
         src["rattleRevision"] == compiler["upstream"] and pins["compilerSha256"] ==
         library["compilerSha256"] == compiler["compilerSha256"] == files["lib/upstream/rattle/build/rattle"]
         and entries["lib/upstream/rattle/build/rattle"]["executable"] is True, "bootstrap-pin")
    need(files["bin/bazel"] == origin["bazelSha256"] == pins["bazelSha256"], "bazel-pin")
    setup = bazel_archive(src["expectedBazel"], pins["bazelSha256"])
    rules = {k: v for k, v in below(files, "lib/upstream/rattle/bazel/").items()
             if "/" not in k and k.endswith(".bzl")}
    # This audited Starlark profile and template syntax require a fresh review on change.
    need(identity(rules) == "f01caf10bb0592f95483ae0a91987a4144b37819b522bfd846ad9548dd141275" and
         all(sha(RULES / relative(k)) == v for k, v in rules.items()), "rule-profile")
    return files, library, setup, identity(rules)

