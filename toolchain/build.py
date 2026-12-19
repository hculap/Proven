"""Small full-program build driver, shared by M0 and the trusted controller."""

from __future__ import annotations

import shutil
import uuid
from pathlib import Path

from .actions import Plan, audit, require
from .invoke import run, write

BAZEL = ["bazel", "--nosystem_rc", "--nohome_rc", "--batch"]
LOCK = ["--define", "checked=off", "--lockfile_mode=error", "--jobs=4"]


def logging(folder):
    return [
        "--invocation_id=" + str(uuid.uuid4()),
        "--execution_log_json_file=" + str(folder / "spawns.json"),
        "--build_event_json_file=" + str(folder / "events.jsonl"),
    ]


def analyze(root, folder, label):
    import json

    graph = folder / "aquery.json"
    status = run(
        root,
        folder,
        "analysis",
        [
            *BAZEL,
            "aquery",
            *LOCK,
            "--include_commandline",
            "--include_param_files",
            "--output=jsonproto",
            f"deps({label})",
        ],
        stdout=graph,
        seconds=300,
    )
    require(status.code == 0, "aquery failed")
    return Plan(json.loads(graph.read_bytes()), label)


def build(root: Path, folder: Path, label: str, compiler_sha: str):
    """Build after static approval. A nonzero result has no executable consumer."""
    folder.mkdir(parents=True, exist_ok=False)
    plan = analyze(root, folder, label)
    before = plan.sources(root)
    write(folder / "sources.json", before)
    status = run(
        root, folder, "build", [*BAZEL, "build", *LOCK, *logging(folder), label]
    )
    require(before == plan.sources(root), "input changed during build")
    if status.code:
        return status
    for suffix in (".verdict", "", ".verdict.axioms"):
        source = root / "bazel-bin" / plan.package / (plan.name + suffix)
        if suffix.endswith(".axioms") and not source.exists():
            continue
        require(
            source.is_file() and not source.is_symlink(),
            "missing/indirect build result " + str(source),
        )
        shutil.copyfile(source, folder / ("program" + suffix))
    write(folder / "binding.json", audit(root, folder, label, compiler_sha))
    return status


def runnable(bundle):
    """Revalidate the archive at use, then enable only this verified copy."""
    import json

    from .invoke import sha

    binding = json.loads((bundle / "binding.json").read_bytes())
    program = bundle / "program"
    require(
        sha(program) == binding["archivedSha256"] == sha(bundle / "program.verdict"),
        "ELF mismatch",
    )
    program.chmod(0o500)
    return program
