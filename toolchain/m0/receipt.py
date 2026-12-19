"""Rebind downstream M0 steps to the externally retained tools receipt."""

import json
import re
from pathlib import Path

from toolchain.actions import audit, require
from toolchain.invoke import sha, write


def manifest(root):
    files = {}
    for path in sorted(root.rglob("*")):
        require(not path.is_symlink(), f"indirect input {path.name}")
        if path.is_file():
            files[path.relative_to(root).as_posix()] = sha(path)
    return files


def tools_record(work: Path, run_id: str, compiler_sha: str):
    evidence = work / "evidence"
    tools = evidence / "tools"
    external = tools / "outside"
    require((tools / "status").read_text() == "PASS\n", "incomplete B01")
    require((tools / "cat/output").read_bytes() == b"hello\n", "missing cat response")
    require(
        (external / "execute.exit").read_text().strip() == "0",
        "external execution missing",
    )
    require((evidence / "run-id").read_text().strip() == run_id, "M0 identity mismatch")
    require(
        sha(work / "upstream/rattle/build/rattle") == compiler_sha, "wrong compiler"
    )
    binding = json.loads((external / "binding.json").read_bytes())
    require(
        binding == audit(work / "external", external, "//:program", compiler_sha),
        "stale proof-to-ELF binding",
    )
    hosted = (
        (
            "compiler.lock.json",
            "packages.txt",
            "guest.host",
            "image-components.sha256",
            "guest-image.jsonl",
            "guest-image.sha256",
        )
        if run_id.startswith("gh-")
        else tuple(
            name
            for name in ("image.sha256", "image.unverified")
            if (evidence / name).is_file()
        )
    )
    return {
        "runId": run_id,
        "compilerSha256": compiler_sha,
        "externalSha256": binding["archivedSha256"],
        "bazelInvocation": binding["invocationId"],
        "tools": manifest(tools),
        "inputs": {
            p: sha(evidence / p)
            for p in (
                "external.sha256",
                "proven.sha256",
                "bazel.sha256",
                "crates.sha256",
                "repository-cache.sha256",
                "wheels.sha256",
                "environment.json",
                *hosted,
                "machine.txt",
                "runner.txt",
                "pins.env",
                "upstream.sha256",
                "premises.sha256",
                "premises.log",
                "permissions.json",
                "MODULE.bazel.lock",
                "notices.tar.gz",
            )
        },
    }


def seal(work, run_id, compiler_sha):
    path = work / "evidence/tools.json"
    write(path, tools_record(work, run_id, compiler_sha))
    return sha(path)


def verify(work, run_id, compiler_sha, expected):
    require(
        expected and re.fullmatch("[0-9a-f]{64}", expected),
        "missing controller receipt digest",
    )
    path = work / "evidence/tools.json"
    require(not path.is_symlink() and sha(path) == expected, "wrong B01 receipt")
    require(
        json.loads(path.read_bytes()) == tools_record(work, run_id, compiler_sha),
        "B01 inputs or artifacts changed",
    )
