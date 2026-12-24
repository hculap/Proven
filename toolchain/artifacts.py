"""Pin and fetch audited GitHub bootstrap products. No code runs from an archive.

The caller supplies the reviewed Git revision independently of the run. The
importer has two distinct uses. 'pin' is an operator step after inspection.
'fetch' only accepts the already pinned run, artifact and content digests.
"""

import argparse
import hashlib
import json
import re
import shutil
import stat
import subprocess
import tarfile
import tempfile
import zipfile
from pathlib import Path

# The locks and other records made before the move name the repository this way.
REPO = "hculap/Proven"
# Its address since the move. GitHub kept the number, so the number identifies it.
ADDRESS = "proven-api/Proven"
REPO_ID = 1503483368
MOVED = "2026-12-22T15:15:00Z"

# GitHub deletes the files of a run after a while. A release keeps the same ZIP
# files of these two. The table holds what GitHub listed for them in their runs,
# read on 24 December 2026. A lock must agree with it, as it must agree with the
# live list for every other file.
KEPT = "build-inputs-1"
COPIES = {
    (50527820481, "handoff-finish"): {
        "name": "handoff-finish",
        "id": 17334178672,
        "digest": "sha256:49d6db53fb178114b4724d704883e54ddbf6cdb36fe94df20110381fed7a0a6e",
        "size_in_bytes": 111872136,
    },
    (50549998132, "library-1"): {
        "name": "library-1",
        "id": 17336206909,
        "digest": "sha256:12958947fd24383c101b62d475f12cbf9cfcf259501c7f75bf952f8513ded997",
        "size_in_bytes": 1563233383,
    },
}

UPSTREAM = "3237c1496bb7566637d2bacf51c67d8c984d4e56"


def require(condition, message):
    if not condition:
        raise ValueError(message)


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def api(endpoint):
    return json.loads(
        subprocess.check_output(["gh", "api", f"repos/{ADDRESS}/actions/{endpoint}"])
    )


def run_info(number, commit, workflow):
    require(
        type(number) is int and number > 0 and re.fullmatch("[0-9a-f]{40}", commit),
        "invalid run or commit",
    )
    job = api(f"runs/{number}")
    require(job["id"] == number and job["head_sha"] == commit, "wrong revision")
    require(
        job["head_repository"]["id"] == job["repository"]["id"] == REPO_ID,
        "foreign source",
    )
    require(
        job["event"] == "push" and job["actor"]["login"] == "hculap", "untrusted event"
    )
    require(job["path"] == f".github/workflows/{workflow}.yml", "wrong workflow")
    require(
        job["status"] == "completed" and job["conclusion"] == "success",
        "run not successful",
    )
    return {
        "run": number,
        "attempt": job["run_attempt"],
        "commit": commit,
        "repository": REPO if job["created_at"] < MOVED else ADDRESS,
        "branch": job["head_branch"],
        "workflow": job["path"],
    }


def lookup(number, name):
    matches = [
        x
        for x in api(f"runs/{number}/artifacts?per_page=100")["artifacts"]
        if x["name"] == name
    ]
    require(
        len(matches) == 1 and not matches[0]["expired"], "missing or expired " + name
    )
    record = matches[0]
    require(
        re.fullmatch("sha256:[0-9a-f]{64}", record["digest"]), "missing artifact digest"
    )
    return {k: record[k] for k in ("name", "id", "digest", "size_in_bytes")}


def download(artifact, directory):
    artifact_id = artifact["id"]
    require(type(artifact_id) is int and artifact_id > 0, "invalid artifact id")
    receive(
        ["gh", "api", f"repos/{ADDRESS}/actions/artifacts/{artifact_id}/zip"],
        artifact,
        directory,
    )


def acquire(number, name, pinned, directory):
    """Fetch what a lock pins, from the kept copy or, without one, from the run."""
    kept = COPIES.get((number, name))
    listed = kept or lookup(number, name)
    require(listed == pinned, "artifact substitution of " + name)
    if not kept:
        return download(pinned, directory)
    command = ["gh", "release", "download", KEPT, "--repo", ADDRESS]
    receive(
        command + ["--pattern", name + ".zip", "--output", "-"],
        pinned,
        directory,
    )


def receive(command, artifact, directory):
    """Unpack what the command sends, once its size and digest match the record."""
    directory.mkdir(exist_ok=False, parents=True)
    with tempfile.TemporaryDirectory(dir=directory.parent) as temp:
        path = Path(temp) / "bundle.zip"
        with path.open("xb") as file:
            subprocess.run(command, stdout=file, check=True)
        require(path.stat().st_size == artifact["size_in_bytes"], "wrong archive size")
        require("sha256:" + digest(path) == artifact["digest"], "wrong archive digest")
        with zipfile.ZipFile(path) as archive:
            for item in archive.infolist():
                rel = Path(item.filename)
                mode = item.external_attr >> 16
                require(
                    not rel.is_absolute()
                    and ".." not in rel.parts
                    and not stat.S_ISLNK(mode),
                    "unsafe entry",
                )
                if item.is_dir():
                    continue
                target = directory / rel
                target.parent.mkdir(exist_ok=True, parents=True)
                with archive.open(item) as source, target.open("xb") as dest:
                    shutil.copyfileobj(source, dest)


def compiler_file(archive, dest):
    with tarfile.open(archive, mode="r:") as tar:
        files = [f for f in tar if not (f.isdir() and f.name == ".")]
        require(
            len(files) == 1
            and files[0].isreg()
            and files[0].name in ("./rattle", "rattle"),
            "wrong handoff members",
        )
        with tar.extractfile(files[0]) as src, dest.open("xb") as dst:
            shutil.copyfileobj(src, dst)
    with dest.open("rb") as stream:
        head = stream.read(20)
    require(
        head[:6] == b"\x7fELF\x02\x01" and head[18:] == b"\x3e\x00", "not x86-64 ELF"
    )
    return digest(dest)


def read_sum(folder, filename, path):
    entries = {}
    for line in (folder / filename).read_text().splitlines():
        checksum, key = line.split("  ", 1)
        require(
            re.fullmatch("[0-9a-f]{64}", checksum) and key not in entries,
            "invalid sha256 record",
        )
        entries[key] = checksum
    return entries[path]


PHASES = {
    "bootstrap": ("first", "resume", "finish"),
    "repeat": ("first", "mir0", "mir1", "mir2", "mir3", "resume", "stage2", "finish"),
}


def check_stage(folder, phase, workflow):
    """Reconcile the operator's pins with files from the actual execution."""
    for file in ("pins.env", "upstream.sha256"):
        require(
            (folder / file).read_bytes() == Path(__file__).with_name(file).read_bytes(),
            "changed bootstrap inputs in " + phase,
        )
    if workflow != "repeat":
        return
    require(
        digest(folder / "guest-image.jsonl")
        == read_sum(folder, "guest-image.sha256", "evidence/guest-image.jsonl"),
        "guest digest mismatch",
    )
    process = json.loads((folder / f"{phase}.command.json").read_bytes())
    stats = json.loads((folder / f"{phase}.metrics.json").read_bytes())
    repo = "/home/runner/work/Proven/Proven"
    require(
        process["argv"] == [repo + "/toolchain/reference.sh", phase]
        and process["cwd"] == repo + "/out/build"
        and stats["exitCode"] == 0
        and not stats["timeout"]
        and stats["logSha256"] == digest(folder / f"{phase}.log"),
        "failed or unbound reference step " + phase,
    )


def reference_calls(file):
    calls = file.read_bytes().splitlines()
    require(calls, "no MIR calls")
    endpoint = 0
    for call in calls:
        start, end, crate = call.split()
        require(
            int(start) == endpoint < int(end)
            and re.fullmatch(rb"[A-Za-z0-9_]+", crate),
            "incomplete or overlapping MIR intervals",
        )
        endpoint = int(end)
    return calls


def compare_references(folder, phase_hashes):
    """Check all independent translation batches, incoming tar and stage digests."""
    full = reference_calls(folder / "first/mir.calls")
    for idx in range(4):
        phase = f"mir{idx}"
        calls = (folder / phase / "part").read_bytes().splitlines()
        require(calls == full[idx::4], "missing MIR call")
        hashes = (folder / phase / "digest").read_bytes()
        require(
            hashes == (folder / f"resume/{phase}.sha256").read_bytes(),
            "changed MIR artifact",
        )
        names = [b"Mir" + call.split()[0] for call in calls]
        require(
            [line.split()[1] for line in hashes.splitlines()] == names,
            "missing MIR value",
        )
    for phase in PHASES["repeat"]:
        directory = folder / phase
        if phase == "first":
            continue
        parents = (
            ["first"]
            if phase.startswith("mir")
            else {
                "resume": PHASES["repeat"][:5],
                "stage2": ["resume"],
                "finish": ["stage2"],
            }[phase]
        )
        for parent in parents:
            path = f"incoming/{parent}/checkpoint.tar.zst"
            require(
                read_sum(directory, "incoming.sha256", path) == phase_hashes[parent],
                "mixed checkpoint",
            )
    for a, b, filename in [
        ("resume", "stage2", "stage1.sha256"),
        ("stage2", "finish", "stage2.sha256"),
    ]:
        require(
            (folder / a / filename).read_bytes()
            == (folder / b / filename).read_bytes(),
            "different " + filename,
        )


def pin(number, head, folder, workflow):
    info = run_info(number, head, workflow)
    require(
        info["branch"]
        == {"bootstrap": "ci/proven-m0", "repeat": "ci/proven-repeat"}[workflow],
        "unexpected branch",
    )
    metadata = {}
    phase_hashes = {}
    for phase in PHASES[workflow]:
        name = f"evidence-{phase}-{info['attempt']}"
        artifact = lookup(number, name)
        evidence = folder / phase
        download(artifact, evidence)
        metadata[name] = artifact
        file = (
            "out/handoff.tar"
            if workflow == "bootstrap" or phase == "finish"
            else "handoff/checkpoint.tar.zst"
        )
        phase_hashes[phase] = read_sum(evidence, "handoff.sha256", file)
        if phase == "resume" and (evidence / "continuation.log").is_file():
            require((folder / "first/stage1.sha256").is_file(), "stage 1 missing")
            continue
        require((evidence / f"{phase}.exit").read_text().strip() == "0", "failed phase")
        check_stage(evidence, phase, workflow)
        require(
            (evidence / "runner.txt").read_text().splitlines()[:3]
            == [head, str(number), str(info["attempt"])],
            "mixed run",
        )
        require(
            "RATTLE_REV=" + UPSTREAM
            in (evidence / "pins.env").read_text().splitlines(),
            "different pin",
        )
        require(
            (evidence / "generated.sha256").read_bytes()
            == (folder / "first/generated.sha256").read_bytes(),
            "different generator",
        )
    if workflow == "repeat":
        compare_references(folder, phase_hashes)
    final = folder / "finish"
    require(
        "Stages 4 and 5 are equal." in (final / "finish.log").read_text(),
        "self-host comparison missing",
    )
    product = lookup(number, "handoff-finish")
    download(product, folder / "handoff")
    archive = folder / "handoff/handoff.tar"
    require(digest(archive) == phase_hashes["finish"], "handoff checksum mismatch")
    compiler = compiler_file(archive, folder / "rattle")
    for path in ("build/stage4/rattle", "build/stage5/rattle", "build/rattle"):
        require(
            compiler == read_sum(final, "compiler.sha256", path),
            "compiler digest mismatch",
        )
    return {
        **info,
        "upstream": UPSTREAM,
        "evidence": metadata,
        "handoffs": phase_hashes,
        "product": product,
        "compilerSha256": compiler,
    }


def fetch(lock, destination):
    item = json.loads(lock.read_bytes())
    require(item["upstream"] == UPSTREAM, "wrong upstream")
    workflow = Path(item["workflow"]).stem
    require(workflow in PHASES, "wrong compiler workflow")
    info = run_info(item["run"], item["commit"], workflow)
    require(
        all(item[key] == value for key, value in info.items()),
        "changed bootstrap identity",
    )
    acquire(info["run"], "handoff-finish", item["product"], destination)
    archive = destination / "handoff.tar"
    require(digest(archive) == item["handoffs"]["finish"], "product tampered")
    binary = destination / "rattle"
    require(
        compiler_file(archive, binary) == item["compilerSha256"],
        "unexpected compiler bytes",
    )
    binary.chmod(0o500)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    command = cli.add_subparsers(dest="action", required=True)
    capture = command.add_parser("pin")
    capture.add_argument("--workflow", choices=list(PHASES), default="bootstrap")
    capture.add_argument("run", type=int)
    capture.add_argument("reviewed_commit")
    capture.add_argument("folder", type=Path)
    restore = command.add_parser("fetch")
    restore.add_argument("lock", type=Path)
    restore.add_argument("folder", type=Path)
    opts = cli.parse_args()
    if opts.action == "pin":
        print(
            json.dumps(
                pin(opts.run, opts.reviewed_commit, opts.folder, opts.workflow),
                indent=2,
                sort_keys=True,
            )
        )
    else:
        fetch(opts.lock, opts.folder)
